# Plan: M18a — 1-RTT Optimistic `Execute` & Negotiated `512 KiB` / `2 MiB` Inline Input Cap

## Summary

Milestone M18a eliminates avoidable WAN round-trips on cold builds and uncached workspace crates without changing `PROTOCOL_VERSION = 1` or breaking mixed-version clients, coordinators, or workers. Updated coordinators advertise a higher client-to-coordinator inline input cap (`512 KiB` per blob / `2 MiB` total wire & decoded) on `ClusterStatus`, validate and ingest `Execute` and `ExecuteShards` inline inputs up to that cap into Coordinator CAS, and strip any blob exceeding the legacy worker cap (`64 KiB` / `512 KiB`) before dispatching `AssignJob` across all 4 worker dispatch paths. On the client daemon, thin-target stubs and coordinator-fetchable `crates_io_hints` digests no longer force a pre-flight `PrepareAction` / `FindMissingBlobs` round-trip, allowing crates whose remaining local inputs fit the client-clamped negotiated inline cap to go straight to 1-RTT `Execute` (with an independent 1-shot pre-accept stale-channel reconnect budget, sound `known_remote_digests` recording that never poisons on short-circuited `Execute` AC hits, and a per-request `client.optimistic_execute` toggle).

---

## Prerequisites

- Base commit: `main` at `v1.0.0` (`115bed7`) or later, clean working tree.
- Design doc: `docs/DESIGN_M18_WAN_RTT_COLLAPSE.md` (M18a approved with Option 1: `512 KiB` / `2 MiB`).
- Existing Rust toolchain and `protoc` installed (verified by `cargo test --no-run`).

---

## Read First

- `docs/DESIGN_M18_WAN_RTT_COLLAPSE.md` (§1–§3.1, §4 D1–D2, §5 Resolved M18a, §6 M18a)
- `proto/shardc.proto` (`InlineBlob` L84–89, `ClusterStatus` L265–285)
- `src/proto.rs` (L1–21)
- `src/config.rs` (`ClientConfig` L86–180, `Config::load_with_env` L790–825)
- `src/coordinator/validate.rs` (`validate_execute_request_args_and_env` L193–233, `validate_inline_inputs` L285–372, `validate_execute_shards_request` L375–386)
- `src/coordinator/state.rs` (`cluster_status_filtered` L4530–4555, `cluster_status_for_principal` L4965–4986)
- `src/coordinator/service.rs` (`ingest_inline_inputs_blocking` L745–779, `execute` L4620–4659, `execute_shards` L4663–4715, `run_execute_shards_task` L4779–4922, `run_execute_task` L6994–7125, `service.rs` inline cap tests L24125–24420)
- `src/client/daemon.rs` (`DaemonRequest::ExecuteRemote` L444–457, `ClusterHostSnapshot` L1405–1443, `classify_inline_inputs_blocking` L6884–6931, `read_inline_inputs_blocking` L6990–7010, `reconnect_pipeline_channels` / `handle_pipeline_rpc_error` L7270–7348, `execute_remote_pipeline` L7351–8365, `run_execute_shards_uds` L8392–8500, `DaemonClient` L11194–11418 & L11564–11625)
- `tests/m8a_wan_latency_and_prewarm_e2e.rs` (`write_large_asset_workspace` L1050–1091)

---

## What It Is, and What It Is Not

**What works when done:**
- Cold `crates.io` crates (when coordinator advertises `supports_crates_io_fetch = true`), thin-target stub-dependent crates, and workspace crates with local inputs up to `512 KiB` per blob / `2 MiB` total bypass `PrepareAction` / `FindMissingBlobs` and run in **1-RTT `Execute`** (for both normal and `--no-cache` builds).
- `ExecuteShards` also uses the negotiated `512 KiB` / `2 MiB` inline input cap.
- Updated coordinators ingest inline inputs up to `512 KiB` / `2 MiB` into Coordinator CAS and strip blobs exceeding legacy `64 KiB` / `512 KiB` caps before forwarding `AssignJob` across all 4 worker dispatch paths, preserving 100% mixed-version compatibility with legacy coordinators and legacy workers.
- Direct `Execute` recovers cleanly from an idle stale HTTP/2 channel via a 1-shot pre-accept reconnect independent of the 1-shot `MissingBlobsEvent` upload-and-retry budget.
- `known_remote_digests` never marks `input_manifest` or `inline_inputs` as known on short-circuited `Execute` AC hits (`Completed` without `AcceptedJobId`), preventing cache-miss poisoning of later crates sharing those digests.
- `client.optimistic_execute` (`SHARDC_CLIENT_OPTIMISTIC_EXECUTE`, default `true`) is propagated per-request through `DaemonClient` so warm daemons honor overrides immediately without restart.

**Out of scope (deferred to M18b or non-goals):**
- Zero-RTT persistent local Action Cache (`local_ac.db`), `cache_epoch`, `VerifyAndPinOutputs`, `matched_action_key`, and `RenewSessionLeaseResponse.lease_created` (M18b).
- `ExecuteCRequest` (`shardc-cc`) inline preprocessed limits (remains at `64 KiB`).
- Non-daemon fallback `src/client/remote_exec.rs` (never sends `inline_inputs`).
- Local fast-path compilation of tiny crates and remote Cargo orchestration.

---

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D1** | Treat thin-target stubs and coordinator-fetchable `crates_io_hints` as optimistically resident so `Execute` runs in 1 RTT without `PrepareAction` (with 1-shot pre-accept stale-channel reconnect independent of `MissingBlobsEvent` retry), and only mark inputs in `known_remote_digests` once coordinator passes input ingest/pinning (never on short-circuited `Execute` AC hits). |
| **D2** | Negotiate `512 KiB` / `2 MiB` client-to-coordinator inline input caps via additive `ClusterStatus` fields (client-clamped to `<= 512 KiB` / `<= 2 MiB`, falling back to legacy `64 KiB` / `512 KiB` when omitted/0), validate/ingest up to the higher cap on Coordinator for both `Execute` and `ExecuteShards`, and strip blobs exceeding legacy `64 KiB` / `512 KiB` wire & decoded caps before all 4 `AssignJob` worker dispatch paths. |
| **User Decision 1** | Inline input ceiling: Option 1 (`512 KiB` per blob / `2 MiB` total wire & decoded). |

---

## Versions

None — no new crate dependencies.

---

## Dependency Graph

```
Phase 1 (Proto, constants, config, ClusterStatus advertisement)
   │
   ├──▶ Phase 2 (Coordinator parameterized validation, ingest, AssignJob stripping)
   │
   └──▶ Phase 3 (Client optimistic 1-RTT Execute, negotiated cap, sound known_remote_digests, reconnect, E2E)
```

- **Phase 2** and **Phase 3** have disjoint **Edit** lists (`validate.rs` + `service.rs` vs `daemon.rs` + `tests/m8a_...` + `tests/m18a_...`), EXCEPT Phase 3's E2E tests (`tests/m18a_optimistic_execute_e2e.rs` and `tests/m8a_wan_latency_and_prewarm_e2e.rs`) exercise Phase 2's coordinator behavior at runtime! Therefore run **Phase 1 → Phase 2 → Phase 3 sequentially** (small 3-phase plan; linear history avoids re-running tests after merging).

---

## Phase 1: Proto, Constants, Config & `ClusterStatus` Inline-Cap Advertisement

- **Goal:** Add coordinator inline-input cap constants, additive `ClusterStatus` proto fields (tags 15–16), and `ClientConfig.optimistic_execute` (`SHARDC_CLIENT_OPTIMISTIC_EXECUTE`), updating all exhaustive `ClusterStatus` literals so the full workspace compiles cleanly.
- **Edit:**
  - `proto/shardc.proto`
  - `src/proto.rs`
  - `src/config.rs`
  - `src/coordinator/state.rs`
  - `src/client/cargo_cmd.rs`
  - `src/client/daemon.rs`
  - `src/client/wrap.rs`

### Contracts

1. **`proto/shardc.proto` (`ClusterStatus`, after `optional string latest_client_version = 14;`):**
```protobuf
  // Coordinator-accepted client inline input caps (0/omitted on legacy coordinators -> 64 KiB / 512 KiB).
  uint64 max_inline_input_file_bytes = 15;
  uint64 max_inline_input_total_bytes = 16;
```

2. **`src/proto.rs` (keep `MAX_INLINE_INPUT_FILE_BYTES = 64 * 1024` and `MAX_INLINE_INPUT_TOTAL_BYTES = 512 * 1024` unchanged for legacy/worker/`ExecuteC` bounds; add coordinator caps directly beneath `MAX_INLINE_INPUT_BLOBS`):**
```rust
pub const MAX_INLINE_INPUT_FILE_BYTES: usize = 64 * 1024;
pub const MAX_INLINE_INPUT_TOTAL_BYTES: usize = 512 * 1024;
pub const MAX_INLINE_INPUT_BLOBS: usize = 256;
pub const MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES: usize = 512 * 1024;
pub const MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES: usize = 2 * 1024 * 1024;
```

3. **`src/config.rs` (`ClientConfig`):**
- Field: `pub optimistic_execute: bool,`
- Default in `ClientConfig::default()`: `optimistic_execute: true,`
- Env override in `Config::load_with_env`:
```rust
if let Some(val) = env("SHARDC_CLIENT_OPTIMISTIC_EXECUTE") {
    config.client.optimistic_execute =
        parse_env_bool("SHARDC_CLIENT_OPTIMISTIC_EXECUTE", &val)?;
}
```

### Steps

1. Add `uint64 max_inline_input_file_bytes = 15;` and `uint64 max_inline_input_total_bytes = 16;` to `message ClusterStatus` in `proto/shardc.proto`.
2. Add `MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES` (`512 * 1024`) and `MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES` (`2 * 1024 * 1024`) to `src/proto.rs`, leaving `MAX_INLINE_INPUT_FILE_BYTES` and `MAX_INLINE_INPUT_TOTAL_BYTES` unchanged.
3. Add `pub optimistic_execute: bool` to `ClientConfig` (default `true`) and wire `SHARDC_CLIENT_OPTIMISTIC_EXECUTE` via `parse_env_bool` in `Config::load_with_env` in `src/config.rs`.
4. Populate both new `ClusterStatus` fields in `src/coordinator/state.rs` at BOTH `ClusterStatus {` construction sites (`cluster_status_filtered` around L4535 and `cluster_status_for_principal` Tenant/Prewarmer branch around L4968) with:
   ```rust
   max_inline_input_file_bytes: crate::proto::MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES as u64,
   max_inline_input_total_bytes: crate::proto::MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES as u64,
   ```
5. Update all exhaustive `ClusterStatus {` test/helper literals (those without `..Default::default()`) to include `max_inline_input_file_bytes: 0, max_inline_input_total_bytes: 0,` (preserving legacy-0 behavior in existing mock tests):
   - `src/client/cargo_cmd.rs` (L1793, L2035)
   - `src/client/daemon.rs` (13 test literals: L14488, L14641, L17164, L19764, L20231, L20255, L20313, L20627, L20756, L22400, L22676, L23010, L30060)
   - `src/client/wrap.rs` (10 test literals: L8867, L8892, L8982, L9026, L9142, L9469, L9573, L9985, L15913, L16434)
   *(Check compiler output in case any additional literal exists; do not touch any behavior in `daemon.rs` or `wrap.rs` yet.)*
6. Add unit tests in `src/config.rs` and `src/coordinator/state.rs`.

### Tests

- `config::tests::client_optimistic_execute_default_toml_and_env_override`: verifies default `true`, TOML `[client] optimistic_execute = false`, `SHARDC_CLIENT_OPTIMISTIC_EXECUTE=0` / `1`, and invalid env value error.
- `coordinator::state::tests::cluster_status_advertises_coordinator_inline_input_caps`: verifies both `cluster_status_filtered` (Admin/Legacy) and `cluster_status_for_principal` (Tenant/Prewarmer) return `max_inline_input_file_bytes == 512 * 1024` and `max_inline_input_total_bytes == 2 * 1024 * 1024`.

### Done When

```bash
cargo test --lib config::tests::client_optimistic_execute
cargo test --lib coordinator::state::tests::cluster_status_advertises_coordinator_inline_input_caps
cargo check --tests
```

### Commit

`feat(m18a): add ClusterStatus inline input cap fields and optimistic_execute config`

---

## Phase 2: Coordinator Parameterized Inline Validation, Ingest & Worker `AssignJob` Stripping

- **Goal:** Allow coordinator `Execute` and `ExecuteShards` to validate and ingest `inline_inputs` up to `512 KiB` / `2 MiB` while keeping worker validation/decoding at legacy `64 KiB` / `512 KiB` and stripping blobs exceeding legacy worker caps from `AssignJob` across all 4 worker dispatch paths.
- **Edit:**
  - `src/coordinator/validate.rs`
  - `src/coordinator/service.rs`

### Contracts

1. **`src/coordinator/validate.rs`:**
```rust
/// Validates untrusted `inline_inputs` on `ExecuteRequest` / `ExecuteShardsRequest`
/// against explicit per-blob and cumulative wire/decoded caps.
pub fn validate_inline_inputs_with_limits(
    manifest: &[InputFile],
    inline_inputs: &[InlineBlob],
    max_file_bytes: usize,
    max_total_bytes: usize,
) -> Result<(), String>

/// Legacy/worker default wrapper enforcing `MAX_INLINE_INPUT_FILE_BYTES` (64 KiB)
/// and `MAX_INLINE_INPUT_TOTAL_BYTES` (512 KiB). Used by workers and existing callers.
pub fn validate_inline_inputs(
    manifest: &[InputFile],
    inline_inputs: &[InlineBlob],
) -> Result<(), String> {
    validate_inline_inputs_with_limits(
        manifest,
        inline_inputs,
        MAX_INLINE_INPUT_FILE_BYTES,
        MAX_INLINE_INPUT_TOTAL_BYTES,
    )
}

pub fn validate_execute_request_args_and_env_with_inline_limits(
    req: &ExecuteRequest,
    max_file_bytes: usize,
    max_total_bytes: usize,
) -> Result<(), String>

/// Legacy/worker wrapper (kept verbatim for `src/worker/runner.rs:6530` and tests).
pub fn validate_execute_request_args_and_env(req: &ExecuteRequest) -> Result<(), String> {
    validate_execute_request_args_and_env_with_inline_limits(
        req,
        MAX_INLINE_INPUT_FILE_BYTES,
        MAX_INLINE_INPUT_TOTAL_BYTES,
    )
}

pub fn validate_execute_shards_request_with_inline_limits(
    req: &ExecuteShardsRequest,
    max_file_bytes: usize,
    max_total_bytes: usize,
) -> Result<(), String>

pub fn validate_execute_shards_request(req: &ExecuteShardsRequest) -> Result<(), String> {
    validate_execute_shards_request_with_inline_limits(
        req,
        MAX_INLINE_INPUT_FILE_BYTES,
        MAX_INLINE_INPUT_TOTAL_BYTES,
    )
}
```
*(Important: keep `"MAX_INLINE_INPUT_FILE_BYTES"` and `"MAX_INLINE_INPUT_TOTAL_BYTES"` in the error messages of `validate_inline_inputs_with_limits` formatted with the active `max_file_bytes` / `max_total_bytes` value so existing error-message assertions stay consistent.)*

2. **`src/coordinator/service.rs` — Worker `AssignJob` stripping helper (delicate body in full):**
```rust
/// Drops inline input blobs that exceed legacy worker caps (`MAX_INLINE_INPUT_FILE_BYTES`
/// / `MAX_INLINE_INPUT_TOTAL_BYTES` on wire OR declared decoded bytes, or `MAX_INLINE_INPUT_BLOBS`)
/// after Coordinator CAS ingestion and manifest pinning have succeeded. Stripped blobs are
/// already resident and pinned in Coordinator CAS so workers (legacy or current) fetch them
/// over LAN CAS, while small `<= 64 KiB` blobs keep the 0-RTT worker fast path.
fn strip_oversized_inline_inputs_for_worker(inline_inputs: &mut Vec<InlineBlob>) {
    if inline_inputs.is_empty() {
        return;
    }
    let mut kept_count = 0usize;
    let mut kept_wire_bytes = 0usize;
    let mut kept_raw_bytes = 0usize;
    inline_inputs.retain(|blob| {
        if kept_count >= MAX_INLINE_INPUT_BLOBS {
            return false;
        }
        let wire_len = blob.data.len();
        let raw_len = if blob.is_zstd {
            match usize::try_from(blob.raw_len) {
                Ok(n) => n,
                Err(_) => return false,
            }
        } else {
            wire_len
        };
        if wire_len > MAX_INLINE_INPUT_FILE_BYTES || raw_len > MAX_INLINE_INPUT_FILE_BYTES {
            return false;
        }
        let Some(next_wire) = kept_wire_bytes.checked_add(wire_len) else {
            return false;
        };
        let Some(next_raw) = kept_raw_bytes.checked_add(raw_len) else {
            return false;
        };
        if next_wire > MAX_INLINE_INPUT_TOTAL_BYTES || next_raw > MAX_INLINE_INPUT_TOTAL_BYTES {
            return false;
        }
        kept_count += 1;
        kept_wire_bytes = next_wire;
        kept_raw_bytes = next_raw;
        true
    });
}
```

### Steps

1. In `src/coordinator/validate.rs`:
   - Refactor `validate_inline_inputs` into `validate_inline_inputs_with_limits(manifest, inline_inputs, max_file_bytes, max_total_bytes)` enforcing `max_file_bytes` and `max_total_bytes` on BOTH wire bytes (`blob.data.len()`) and declared decoded bytes (`raw_len` when `is_zstd`, else `data.len()`), and keep `validate_inline_inputs` delegating with `MAX_INLINE_INPUT_FILE_BYTES` / `MAX_INLINE_INPUT_TOTAL_BYTES`.
   - Refactor `validate_execute_request_args_and_env` and `validate_execute_shards_request` into `_with_inline_limits` variants with thin legacy wrappers so `src/worker/runner.rs:6530` stays strictly on legacy `64 KiB` / `512 KiB` limits.
2. In `src/coordinator/service.rs`:
   - Import `MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES` and `MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES` from `crate::proto`.
   - Update `ExecutionServiceImpl::execute` (L4633) to call `validate_execute_request_args_and_env_with_inline_limits(&req, MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES, MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES)`.
   - Update `ExecutionServiceImpl::execute_shards` (L4694) to call `validate_execute_shards_request_with_inline_limits(&req, MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES, MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES)`.
   - Update `ingest_inline_inputs_blocking` (L750–759) to call `decode_inline_blobs_bounded(blobs, MAX_INLINE_INPUT_BLOBS, MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES, MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES)`. (Note: `execute_c` at L4059 stays on legacy `MAX_INLINE_INPUT_FILE_BYTES`.)
   - Add `strip_oversized_inline_inputs_for_worker(&mut Vec<InlineBlob>)` per the contract above.
   - In `run_execute_shards_task`: make `mut base_req: ExecuteRequest`, and call `strip_oversized_inline_inputs_for_worker(&mut base_req.inline_inputs);` immediately after `pin_manifest_inputs_with_crates_io_fallback` + `drop(_inline_input_pins)` (around L4854, before `AssignJob` dispatch at L4905).
   - In `run_execute_task`: make `mut req: ExecuteRequest`, and call `strip_oversized_inline_inputs_for_worker(&mut req.inline_inputs);` immediately after `pin_manifest_inputs_with_crates_io_fallback` + `pin_digests_for_session_in` (around L7118, BEFORE `run_bitcode_sharded_attempt` at L5735, `run_sharded_attempt` at L6480, and unsharded `AssignJob` at L7550).
   - Update the two existing coordinator inline-cap unit tests in `src/coordinator/service.rs`:
     - `ingest_inline_inputs_and_outputs_enforce_strict_caps` (L24125–24273): update input-side loops/bounds at L24136–24164 to use `MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES` (`4` blobs of `512 KiB` = `2 MiB` exact cap, updating `pins.len()` / `meta.len()` assertions from `8` to `4`; 5th blob rejected; `512 KiB + 1` rejected), while **keeping** output-side bounds and part 7's `good_raw` at L24273 (`MAX_INLINE_INPUT_FILE_BYTES`, since `ingest_inline_outputs_blocking` has a `256 KiB` per-file cap) unchanged.
     - `execute_and_execute_shards_reject_inline_input_zip_bomb_before_cas` (L24346–24410): build `5` zstd-compressed `512 KiB` blobs (`2.5 MiB > 2 MiB` cap) so both `Execute` and `ExecuteShards` reject with `InvalidArgument` before touching CAS.
3. Add new unit tests in `src/coordinator/validate.rs` and `src/coordinator/service.rs`.

### Tests

- `coordinator::validate::tests::validate_inline_inputs_with_coordinator_limits`: verifies a `512 KiB` blob and `4 × 512 KiB` (`2 MiB`) total pass coordinator limits, while `512 KiB + 1` and `5 × 512 KiB` (`2.5 MiB`) fail; and verifies default `validate_inline_inputs` still rejects `64 KiB + 1` (protecting worker validation).
- `coordinator::service::tests::strip_oversized_inline_inputs_for_worker_enforces_legacy_wire_and_raw_caps`: verifies (a) blobs `<= 64 KiB` are preserved up to `512 KiB` cumulative, (b) a single `128 KiB` blob (both raw and zstd-compressed with `data.len() < 64 KiB` but `raw_len == 128 KiB`) is stripped, (c) 9 blobs of `64 KiB` keep the first 8 (`512 KiB`) and strip the 9th, (d) output always passes worker `validate_inline_inputs`.
- `coordinator::service::tests::execute_and_execute_shards_accept_512k_inline_ingest_to_cas_and_strip_from_assign_job`: end-to-end mock-worker test verifying a `200 KiB` inline input + a `32 B` inline input on `Execute` (and `ExecuteShards`) is accepted, persisted in Coordinator CAS, and the worker's `AssignJob.request.inline_inputs` contains ONLY the `32 B` blob (passes worker `validate_execute_request_args_and_env`), while the `200 KiB` blob is present in Coordinator CAS.

### Done When

```bash
cargo test --lib coordinator::validate::tests
cargo test --lib coordinator::service::tests::ingest_inline_inputs
cargo test --lib coordinator::service::tests::execute_and_execute_shards
cargo test --lib coordinator::service::tests::strip_oversized_inline_inputs
cargo test --lib coordinator::service::tests::coordinator_inline_inputs_and_outputs_and_hot_cache_hit
```

### Commit

`feat(m18a): accept 512 KiB / 2 MiB inline inputs on coordinator and strip oversized blobs for workers`

---

## Phase 3: Client 1-RTT Optimistic `Execute`, Negotiated Inline Cap, Sound `known_remote_digests`, Reconnect & E2E

- **Goal:** Implement client-side 1-RTT optimistic `Execute` (treating stubs and coordinator-fetchable `crates_io_hints` as optimistically remote), negotiate client-clamped inline input caps from `ClusterHostSnapshot` for `Execute` and `ExecuteShards`, fix `known_remote_digests` non-poisoning on short-circuited `Execute` AC hits, add an independent 1-shot pre-accept stale-channel reconnect on direct `Execute`, propagate `optimistic_execute` per-request via `DaemonClient`, and add unit + E2E tests.
- **Edit:**
  - `src/client/daemon.rs`
  - `tests/m8a_wan_latency_and_prewarm_e2e.rs`
  - `tests/m18a_optimistic_execute_e2e.rs` (new)

### Contracts

1. **`src/client/daemon.rs` — `InlineInputCaps` & clamping helper:**
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InlineInputCaps {
    max_file_bytes: usize,
    max_total_bytes: usize,
}

impl Default for InlineInputCaps {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_INLINE_INPUT_FILE_BYTES,
            max_total_bytes: MAX_INLINE_INPUT_TOTAL_BYTES,
        }
    }
}

fn clamp_negotiated_inline_input_caps(file_bytes: u64, total_bytes: u64) -> InlineInputCaps {
    if file_bytes == 0 || total_bytes == 0 {
        return InlineInputCaps::default();
    }
    let clamped_total = usize::try_from(total_bytes)
        .unwrap_or(MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES)
        .min(MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES);
    let clamped_file = usize::try_from(file_bytes)
        .unwrap_or(MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES)
        .min(MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES)
        .min(clamped_total);
    InlineInputCaps {
        max_file_bytes: clamped_file,
        max_total_bytes: clamped_total,
    }
}
```
- Add `inline_input_caps: InlineInputCaps` to `ClusterHostSnapshot` (populated in `ClusterHostSnapshot::from_status` via `clamp_negotiated_inline_input_caps(status.max_inline_input_file_bytes, status.max_inline_input_total_bytes)`).
- Add `DaemonState::cached_inline_input_caps(&self, coordinator_url: &str) -> InlineInputCaps` and `DaemonState::cached_supports_crates_io_fetch(&self, coordinator_url: &str) -> bool` (both non-blocking reads of `self.cluster_host_snapshots`, returning `InlineInputCaps::default()` / `false` if no snapshot is cached yet).

2. **`src/client/daemon.rs` — `DaemonRequest::ExecuteRemote` & `DaemonClient` per-request `optimistic_execute`:**
```rust
fn default_true() -> bool {
    true
}

// On DaemonRequest::ExecuteRemote:
#[serde(default = "default_true")]
optimistic_execute: bool,
```
```rust
#[derive(Debug, Clone)]
pub struct DaemonClient {
    socket_path: PathBuf,
    optimistic_execute: bool,
}
```
- Add `pub fn with_optimistic_execute(mut self, enabled: bool) -> Self { self.optimistic_execute = enabled; self }` on `DaemonClient`.
- `DaemonClient::connect_or_spawn(config)` initializes `optimistic_execute` from `config.client.optimistic_execute` (via `.with_optimistic_execute(config.client.optimistic_execute)`).
- `DaemonClient::connect_or_spawn_with` and `DaemonClient::for_socket` default `optimistic_execute: true`.
- `DaemonClient::execute_remote_streaming` writes `optimistic_execute: self.optimistic_execute` in `DaemonRequest::ExecuteRemote`.
- Update the 16 `DaemonClient { socket_path }` test literals in `src/client/daemon.rs` to use `DaemonClient::for_socket(...)` or add `optimistic_execute: true`.

3. **`src/client/daemon.rs` — `ClassifiedInlineInputs` & `classify_inline_inputs_blocking`:**
```rust
struct ClassifiedInlineInputs {
    small_sources: Vec<(String, InputSource)>,
    /// Digests expected to already be remote (Stub, or coordinator-fetchable crates.io hint)
    /// when `optimistic_execute` is enabled — do NOT force `PrepareAction` on their own,
    /// but ARE included in `PrepareAction` / `FindMissingBlobs` if `preflight_digests` is non-empty.
    optimistic_remote_digests: Vec<String>,
    /// Local non-stub, non-optimistically-hinted digests exceeding inline caps (or all non-inlined
    /// digests when `optimistic_execute == false`). Non-empty forces Branch B (`PrepareAction`).
    preflight_digests: Vec<String>,
}

fn classify_inline_inputs_blocking(
    entries: Vec<(String, InputSource)>,
    skip_inline_digests: &HashSet<String>,
    caps: InlineInputCaps,
    optimistic_execute: bool,
    coordinator_supports_crates_io_fetch: bool,
) -> Result<ClassifiedInlineInputs, String>
```
- Classification rules per `(digest, source)`:
  - `InputSource::Stub`:
    - If `optimistic_execute`: push to `optimistic_remote_digests`.
    - Else: push to `preflight_digests`.
  - `skip_inline_digests.contains(&digest)` (i.e., covered by `req.crates_io_hints`):
    - If `optimistic_execute && coordinator_supports_crates_io_fetch`: push to `optimistic_remote_digests`.
    - Else: push to `preflight_digests`.
  - Otherwise compute `size`:
    - If `small_sources.len() < MAX_INLINE_INPUT_BLOBS && size <= caps.max_file_bytes as u64 && inline_total.saturating_add(size) <= caps.max_total_bytes as u64`: add `size` to `inline_total` and push to `small_sources`.
    - Else: push to `preflight_digests`.
- `read_inline_inputs_blocking(small_sources, tree_cache, caps: InlineInputCaps)` uses `caps.max_file_bytes` and `caps.max_total_bytes`.

4. **`src/client/daemon.rs` — `execute_remote_pipeline` signature:**
- Keep `execute_remote_pipeline(...)` signature backward-compatible with its 30 unit-test callers by adding `execute_remote_pipeline_with_options(..., optimistic_execute: bool)` and having `execute_remote_pipeline(...)` delegate with `optimistic_execute = true` (while `DaemonRequest::ExecuteRemote` dispatch at L4826 calls `execute_remote_pipeline_with_options(..., optimistic_execute)`!).

### Steps

1. Import `MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES` and `MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES` into `src/client/daemon.rs` (L42–55), and add `InlineInputCaps`, `clamp_negotiated_inline_input_caps`, `ClusterHostSnapshot.inline_input_caps`, `DaemonState::cached_inline_input_caps`, and `DaemonState::cached_supports_crates_io_fetch`.
2. Add `optimistic_execute: bool` to `DaemonRequest::ExecuteRemote` (`#[serde(default = "default_true")]`) and `DaemonClient`, wiring `config.client.optimistic_execute` in `DaemonClient::connect_or_spawn`, updating the 4 internal `Self { socket_path }` literals in `impl DaemonClient` (`connect_or_spawn_with` at L11326, L11376, L11397 and `for_socket` at L11410) to include `optimistic_execute: true`, and updating the 16 `DaemonClient {` test literals in `src/client/daemon.rs` — specifically updating `stub_input_never_inlined_or_uploaded_and_missing_stub_returns_missing_stubs` (L17673) to `DaemonClient::for_socket(sock_path).with_optimistic_execute(false)` so it continues testing the `optimistic_execute = false` `FindMissingBlobs` preflight path, while the remaining 15 test literals use `DaemonClient::for_socket(...)` or add `optimistic_execute: true`.
3. Update `classify_inline_inputs_blocking` and `read_inline_inputs_blocking` per Contract 3 above. Update the 2 direct unit-test callers of `classify_inline_inputs_blocking` (`daemon.rs:21308`, `daemon.rs:32480`), renaming their `classified.non_inlined_digests` assertions (`L21311`, `L32482`) to `classified.preflight_digests`.
4. In `run_execute_shards_uds` (`daemon.rs:8422-8475`):
   - Read `let inline_caps = state.cached_inline_input_caps(coordinator_url);` and `let supports_crates_io = state.cached_supports_crates_io_fetch(coordinator_url);` before `spawn_blocking`.
   - Pass `inline_caps` to `classify_inline_inputs_blocking` and `read_inline_inputs_blocking` (note `ExecuteShards` already skips `PrepareAction` and only uses `classified.small_sources`).
5. In `execute_remote_pipeline_with_options` (`daemon.rs:7351-8365`):
   - Read `let inline_caps = state.cached_inline_input_caps(coordinator_url);` and `let supports_crates_io = state.cached_supports_crates_io_fetch(coordinator_url);`.
   - Call `classify_inline_inputs_blocking(unique_entries, &hinted_digests, inline_caps, optimistic_execute, supports_crates_io)`.
   - Determine `let ran_preflight = !preflight_digests.is_empty();`.
   - **Branch A (`!ran_preflight`):** 1-RTT fast path — read `small_sources` into `req.inline_inputs` using `inline_caps` and skip `PrepareAction` / `GetActionResult` / `FindMissingBlobs` / `UploadBlob`.
   - **Branch B (`ran_preflight`):** Combine `non_inlined_digests = preflight_digests` + `optimistic_remote_digests` so `PrepareAction` / `FindMissingBlobs` checks all non-inlined digests together (identical to existing Branch B!), and pass `inline_caps` to `read_inline_inputs_blocking` at L7683.
   - **Step 4 — `Execute` loop (labeled outer loop, independent retry budgets, sound `known_remote_digests`):**
     - Replace `for attempt in 0..2` with a labeled outer loop `'exec_attempt: loop` with two independent counters:
       - `let mut transport_reconnects = 0usize;` (max 1, only when `!ran_preflight && !saw_accepted && !saw_any_event`)
       - `let mut missing_blobs_retries = 0usize;` (max 1)
     - Defer accounting `inline_bytes` into `stats.bytes_uploaded` until either (a) the first event arrives on the stream (when `!saw_any_event` transitions to `true`) or (b) the RPC/stream fails without reconnecting — so neither an `exec_client.execute(...)` reconnect nor a first-`stream.message().await` reconnect double-counts `inline_bytes`.
     - On error from `exec_client.execute(req.clone()).await` (before stream opens) OR from `stream.message().await`:
       - If `!ran_preflight && !saw_accepted && !saw_any_event && transport_reconnects == 0 && is_transport_status(&status)`:
         - Call existing `reconnect_pipeline_channels(state, coordinator_url, &mut channel_gen, &mut lease_cas_client, &mut exec_client, &mut session_id, &mut cas_pool, &mut req).await`.
         - If reconnect fails: call `state.maybe_emit_trial_notice(&status)` (matching `handle_pipeline_rpc_error` at L7324–7333) and return `RemotePipelineOutcome::Fallback` with `reason: format!("Execute RPC failed: {status}; reconnect failed: {err:#}")` (on the `exec_client.execute` arm) or `reason: format!("Execute stream error: {status}; reconnect failed: {err:#}")` (on the `stream.message` arm).
         - If reconnect succeeds: increment `transport_reconnects += 1` and `continue 'exec_attempt;` (never bare `continue`, which would re-poll the dead stream inside the inner loop, and never consuming `missing_blobs_retries`).
       - Otherwise (non-reconnecting error): account `inline_bytes` if `!saw_any_event`, retain `if is_transport_status(&status) { state.evict_channel(coordinator_url, channel_gen).await; }`, preserve `maybe_emit_trial_notice` + `retry_without_tree_bundles`, and return `RemotePipelineOutcome::Fallback`.
     - Track `let mut saw_any_event = false;` (set `true` on the first non-`None` event from `stream.message()`, accounting `inline_bytes` into `stats.bytes_uploaded` at that transition) and `let mut manifest_inputs_marked = false;`.
     - **Sound `known_remote_digests` rule (fixes latent AC-hit poisoning bug!):**
       - On `AcceptedJobId(_)` or `PipelinedMetadata(_)`: if `!manifest_inputs_marked`, mark BOTH `req.inline_inputs` digests AND `optimistic_remote_digests` (when `!ran_preflight`) into `known_remote_digests`, and set `manifest_inputs_marked = true`.
       - On `Completed(result)`: compute `is_ac_hit = !req.no_cache && !saw_accepted && !ev.was_sharded && ev.remote_duration_ms == 0 && result.exit_code == 0`. ONLY if `!is_ac_hit && !manifest_inputs_marked`, mark `req.inline_inputs` + `optimistic_remote_digests` (when `!ran_preflight`) into `known_remote_digests`, and set `manifest_inputs_marked = true`. **NEVER** mark `inline_inputs` or `optimistic_remote_digests` when `is_ac_hit == true`!
       - On `MissingBlobs(missing)`: forget `missing.digests` from `known_remote_digests`, check `find_missing_stub_inputs` (returning `MissingStubs` immediately if any stub is missing), and if `!ran_preflight`, mark any digest in `optimistic_remote_digests` NOT present in `missing.digests` into `known_remote_digests` (confirmed present by coordinator!).
     - On `retry_missing` after inner stream loop breaks: check `missing_blobs_retries == 0`, upload `missing_digests`, mark `missing_digests` and `req.inline_inputs` known, clear `req.inline_inputs` and `req.crates_io_hints`, increment `missing_blobs_retries += 1`, and `continue 'exec_attempt;`.
     - Update `ac_lookup_ms` attribution (L8123): change `if non_inlined_digests.is_empty() && is_ac_hit` to `if !ran_preflight && is_ac_hit`.
6. Update `tests/m8a_wan_latency_and_prewarm_e2e.rs`:
   - Replace `MAX_INLINE_INPUT_FILE_BYTES` with `MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES` in the import at L29 (avoiding an unused-import warning) and at L1060 (`let asset_len = MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES + 16 * 1024;`) so M8a's large-asset `PrepareAction` test still exceeds the negotiated `512 KiB` inline cap and exercises Branch B (`PrepareAction`), and add `"SHARDC_CLIENT_OPTIMISTIC_EXECUTE"` to `SANITIZED_ENV_VARS` (L51–104).
7. Add unit tests in `src/client/daemon.rs` and E2E tests in `tests/m18a_optimistic_execute_e2e.rs`.

### Tests

**Unit tests in `src/client/daemon.rs`:**
- `clamp_negotiated_inline_input_caps_handles_legacy_zero_valid_and_excessive_values`: verifies `(0, 0)` -> `(64 KiB, 512 KiB)`, `(512 KiB, 2 MiB)` -> `(512 KiB, 2 MiB)`, `(32 KiB, 128 KiB)` -> `(32 KiB, 128 KiB)` (stricter coordinator honored, never clamped up), `(10 MiB, 100 MiB)` -> clamped to `(512 KiB, 2 MiB)`, and `(512 KiB, 256 KiB)` -> `(256 KiB, 256 KiB)` (`file <= total`).
- `classify_inline_inputs_optimistic_routes_stubs_and_crates_io_hints_to_1rtt`: verifies:
  1. `optimistic_execute = true, supports_crates_io_fetch = true`: `Stub` + `crates_io_hints` + `200 KiB` file (under `512 KiB` cap) all avoid `preflight_digests` (`preflight_digests.is_empty()`).
  2. `optimistic_execute = true, supports_crates_io_fetch = false`: `crates_io_hints` goes to `preflight_digests` (airgapped coordinator), while `Stub` still goes to `optimistic_remote_digests`.
  3. `optimistic_execute = false`: both `Stub` and `crates_io_hints` go to `preflight_digests` (legacy Branch B behavior).
- `execute_ac_hit_does_not_poison_known_remote_digests`: mock coordinator returns `ExecuteEvent::Completed` (`remote_duration_ms = 0`, no `AcceptedJobId`) for an optimistic 1-RTT `Execute` with `inline_inputs` + `Stub`; asserts NEITHER the inline input digest NOR the stub digest is marked in `state.known_remote_digests`.
- `execute_accepted_marks_inline_and_optimistic_digests_known`: mock coordinator sends `AcceptedJobId` then `Completed`; asserts both `inline_inputs` and `optimistic_remote_digests` ARE marked in `state.known_remote_digests`.
- `optimistic_execute_direct_reconnects_once_and_still_has_missing_blobs_retry_budget`: mock coordinator fails attempt 1 with `Code::Unavailable` (stale channel), succeeds reconnect, emits `MissingBlobsEvent` on attempt 2 (e.g., failed `crates.io` fetch), accepts upload, and completes on attempt 3 — proving independent retry budgets and non-double-counted `stats.bytes_uploaded`.
- `optimistic_execute_missing_stub_returns_missing_stubs_without_upload`: mock coordinator emits `MissingBlobsEvent` containing a `Stub` digest on direct `Execute`; asserts `RemotePipelineOutcome::MissingStubs` is returned with zero upload calls.

**E2E tests in `tests/m18a_optimistic_execute_e2e.rs`:** *(Include `"SHARDC_CLIENT_OPTIMISTIC_EXECUTE"` in `SANITIZED_ENV_VARS` so ambient host env cannot interfere.)*
- `m18a_cold_200k_workspace_and_unseen_stub_dep_use_1rtt_execute_zero_prepare_action`: real coordinator + real worker + counting gRPC proxy over a 3-crate workspace (`lib_dep` with a `200 KiB` `include_bytes!` asset -> `lib_consumer` rlib depending on `lib_dep` -> `app_bin` depending on `lib_consumer`):
  1. On daemon `env1`, build `lib_dep` (`cargo build -p lib_dep --lib`) cold (`--no-cache` and cached); assert **0 `PrepareAction`** calls and **0 non-sysroot `FindMissingBlobs`** calls (filtering out the background `PrewarmSysroot` base-sysroot digest, matching `tests/m8a_wan_latency_and_prewarm_e2e.rs:1210-1216`) — proving the `200 KiB` bundle goes inline via the negotiated `512 KiB` cap and is stripped before the real worker (`src/worker/runner.rs:6530` enforces legacy `64 KiB` cap).
  2. Shut down `env1` and start a fresh daemon `env2` (empty `known_remote_digests`) against the same `target/` (containing `lib_dep`'s on-disk thin-target stub), reset proxy counters, and build `lib_consumer` (`cargo build -p lib_consumer --lib`, rlib — no `5.6 MiB` `ClientVirtualSysroot` link race); assert **0 `PrepareAction`** calls and **0 non-sysroot `FindMissingBlobs`** calls — genuinely exercising unseen `InputSource::Stub` -> `optimistic_remote_digests` -> 1-RTT `Execute`.
  3. Build and run `app_bin` (`cargo build -p app_bin`), executing the resulting binary and asserting its expected checksum output (without asserting `prepare_action_calls == 0` on the async `ClientVirtualSysroot` link).
- `m18a_optimistic_execute_disabled_on_warm_daemon_uses_prepare_action`: pre-build two stub dependencies (`lib_dep_a`, `lib_dep_b`) with `env1` and shut down `env1`. Against a single running warm daemon `env2` (empty `known_remote_digests`):
  1. Build `consumer_a` (`--lib`, depends on `lib_dep_a`'s unseen on-disk stub) with default `optimistic_execute = true` -> assert **0 `PrepareAction`** calls.
  2. Reset proxy counters and against the **same** warm daemon `env2`, build `consumer_b` (`--lib`, depends on `lib_dep_b`'s unseen on-disk stub, NOT in `env2`'s `known_remote_digests`) with `SHARDC_CLIENT_OPTIMISTIC_EXECUTE=0` -> assert `PrepareAction` IS invoked and its requested digests include `lib_dep_b`'s stub digest (proving per-request warm-daemon propagation).
- `m18a_legacy_coordinator_zero_caps_falls_back_to_64k_prepare_action`: proxy zeros `max_inline_input_file_bytes` and `max_inline_input_total_bytes` on `ClusterStatus` (simulating a pre-M18a coordinator) and records the maximum `ExecuteRequest.inline_inputs` wire/raw blob size observed; builds the `200 KiB` `lib_dep` crate and asserts `PrepareAction` + `BatchUploadBlobs` ARE invoked and NO `ExecuteRequest` sent through the proxy contains an inline blob exceeding `MAX_INLINE_INPUT_FILE_BYTES` (`64 KiB`).

### Done When

```bash
cargo test --lib client::daemon::tests::clamp_negotiated_inline_input_caps
cargo test --lib client::daemon::tests::classify_inline_inputs
cargo test --lib client::daemon::tests::execute_ac_hit_does_not_poison
cargo test --lib client::daemon::tests::execute_accepted_marks_inline
cargo test --lib client::daemon::tests::optimistic_execute_
cargo test --test m8a_wan_latency_and_prewarm_e2e
cargo test --test m18a_optimistic_execute_e2e
cargo test --lib
```

### Commit

`feat(m18a): enable 1-RTT optimistic Execute with negotiated inline caps and sound known_remote_digests`
