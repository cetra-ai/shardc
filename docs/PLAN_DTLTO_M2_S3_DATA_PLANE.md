# Plan: Milestone 2 (M2) — S3 Presigned Data Plane for DTLTO (Standard S3 + Small-Blob Packing)

## Summary

Milestone 2 removes the coordinator host NIC (Lightsail) from the Distributed ThinLTO bulk data plane (~55 GiB on cold `databend-query`) by routing both transient `.bc` / `.thinlto.bc` inputs and `.o` outputs directly between AWS workers and Standard S3 (via the free `us-east-1` S3 VPC Gateway Endpoint). Missing small transient inputs (`< 1 MiB`) are deterministically planned by the coordinator into Zstd-1 compressed multi-file packs (`MRDP0001`, ~16 MiB raw target) under strictly batch-scoped `{s3_prefix}/dtlto-transient/{ns}/{batch_id}/...` keys, reducing ~16,000 tiny inputs to ~50–150 S3 objects (verified via a compact 64-hex `pack_manifest_digest` so `ThinLtoBackendTask` stays tiny). Peer `.o` outputs above a lowered 32 KiB compressed inline cap upload directly to S3 via dedicated task-scoped DTLTO presigned PUT/confirm RPCs (with same-tenant dedup and non-promoted batch-scoped transient fallback for other-tenant private duplicates, kept alive until the parent link job ends), supporting both LinuxNs and KVM leaders while falling back transparently to coordinator `DtltoTransientStore` whenever S3 is unconfigured.

## Prerequisites
- `main` branch with M1 + M3 merged (`0f3ff0e` or later).
- Local Cargo checks MUST run with `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent`.

## Read first
- Design doc: `/home/sebastien/.gemini/antigravity/brain/42138922-a82d-4ac0-9c8f-a508b258668b/DESIGN_DTLTO_SCALE_AND_SPEED.md` (§3.3, D1–D4, §6 M2)
- `proto/shardc.proto` (lines 912–1045: DTLTO messages & `DtltoService`)
- `src/s3_cas.rs` (lines 130–160, 280–340, 360–775: `s3_object_key`, `presign_s3_url`, `S3CasStore`)
- `src/cas.rs` (lines 210–230, 455–480, 718–745: `CasStore::begin_write`, `CasWriter::commit_and_pin`, `CasStore::pin`)
- `src/dtlto_validate.rs` (lines 1–390: `validate_dtlto_id`, `validate_dtlto_batch_submit`, `validate_dtlto_backend_task`)
- `src/coordinator/state.rs` (lines 785–875, 1105–1130: `DtltoBatchState`, `InFlightDtltoTask`, `InFlightJob`, `DtltoCleanupWork`; lines 5450–6770: `execute_dtlto_cleanup`, `submit_dtlto_batch`, `mark_dtlto_batch_inputs_ready`, `cancel_dtlto_batch`, `complete_dtlto_backend_task`, `pump_dtlto_scheduler`; lines 10440–10520: `cleanup_in_flight_job_dtlto_locked`, `mark_dtlto_job_finished_locked`)
- `src/coordinator/service.rs` (lines 590–630: `spawn_s3_delete_guards`; lines 2224–2450: `RequestPresignedUploadUrls`, `ConfirmPresignedUploads`; lines 9710–9760 & 10040–10140: DTLTO worker stream handlers; lines 11220–11470: `DtltoService`)
- `src/worker/executor.rs` (lines 215–315: `DtltoCancelToken`, `DtltoHostBridge`; lines 1720–2050: `parse_and_validate_dist_file`; lines 2420–2660: pipelined `handle_dtlto_ipc_connection`)
- `src/worker/guest_client.rs` (lines 1905–1995 & 2770–2835: KVM host `ThinLtoRequestBlobs` forwarding & `upload_missing_blobs`)
- `src/worker/runner.rs` (lines 230–275: `WorkerCasPool`; lines 835–875: `validate_presigned_url`; lines 2260–3050: `GrpcDtltoHostBridge`, `resolve_dtlto_job_result`, `HostGuestDtltoBridge`, `DtltoHostBridge`; lines 5920–5945 & 7375–7860: `run_dtlto_backend_task`; lines 9815–9900 & 10480–10660: `ensure_blob_in_cas_singleflight`, `download_target_from_presigned_url`)

## What it is, and what it is not
- **What works when done:**
  - When coordinator has `S3CasStore` configured and leader sends full `input_sizes` on `ThinLtoBatchSubmit`:
    - Coordinator deterministically plans missing inputs into ~16 MiB raw packs (`< 1 MiB` members) + standalone objects (`>= 1 MiB`) under `{s3_prefix}/dtlto-transient/{ns}/{batch_id}/...`, returning presigned PUT URLs in `ThinLtoRequestBlobs`.
    - LinuxNs and KVM host leaders Zstd-1 compress and PUT all packs/objects directly to S3 concurrently (`Semaphore(16)` + `JoinSet`, zero bytes through coordinator, never leaking presigned URLs into KVM guests!).
    - Coordinator transitions `AwaitingBlobs -> VerifyingS3Inputs` atomically under lock, runs S3 `HEAD`s concurrently (`Semaphore(32)` + `JoinSet`), pre-signs and caches per-item presigned GET URLs (outside `inner.lock()`), transitions `VerifyingS3Inputs -> Running`, and attaches compact per-task `s3_download_plans` (using 64-hex `pack_manifest_digest` instead of repeating ~160 member digests per task!).
    - Peers singleflight-download & unpack missing packs concurrently via `WorkerCasPool`'s `watch::channel` singleflight + `CAS_PIN_GRACE` (each pack downloaded once per worker).
    - Peer `.o` outputs `> 32 KiB` compressed upload directly to S3 via `RequestDtltoOutputUploadUrl` + `ConfirmDtltoOutputUpload` (task-scoped by `task_id`; same-tenant dedup skips upload while remaining cacheable; other-tenant private duplicates upload to `dtlto-transient/{ns}/{batch_id}/out/{job_index}-{task_id}.zst` and transfer to `parent_job.dtlto_transient_s3_output_keys` so they stay alive until the parent link job finishes!).
    - Existing `CasService/ConfirmPresignedUploads` runs S3 `HEAD`s concurrently (`Semaphore(32)` + `JoinSet`).
  - When S3 is unconfigured (or legacy leaders omit `input_sizes`), DTLTO transparently uses existing coordinator `DtltoTransientStore` gRPC with zero regressions.
- **Out of scope:**
  - S3 Express One Zone `s3express:CreateSession` auth (deferred per Design D2).
  - Client-authenticated M6b two-step signed-`Content-Length` presign (M6b).
  - Worker unpacked `.rlib` cache (M5) and sticky leader routing / `zstdmt` (M4).

## Decisions this plan relies on
| ID | Summary |
|---|---|
| Design D1–D2 | Standard S3 / S3-compatible presigned URLs + deterministic small-blob packing (`MRDP0001`), zero new Cargo deps (`tokio::sync::Semaphore` + `JoinSet`, NOT `futures`). |
| Design D3 | Strictly `(tenant_namespace, batch_id, ...)` scoped S3 keys under `{s3_prefix}/dtlto-transient/` (disjoint from `{s3_prefix}/blobs/...` and `s3_cas_index.db`). Input keys delete on batch finish/cancel; winning transient `.o` keys transfer to `parent_job` and delete on parent link job finish/cancel. |
| Design D4 | Lower DTLTO `.o` inline threshold to `<= 32 KiB` compressed when S3 presign is active (still respecting `BITCODE_INLINE_MAX_RAW_BYTES`); task-scoped concurrent `HEAD` confirm; same-tenant dedup vs other-tenant private transient fallback; compact `pack_manifest_digest` + cached GET URLs to avoid coordinator lock/gRPC amplification. |

## Versions
No new dependencies are added in Milestone 2 (`tokio`, `tokio-stream`, `reqwest`, `zstd`, `blake3` are already in `Cargo.toml`; do NOT use `futures` or `tokio-util`).

## Phase Dependency Graph

```text
Phase 1 (s3_cas transient helpers + src/dtlto_pack.rs MRDP0001 + proto extensions & all literal/proxy updates)
   ├──▶ Phase 2 (Coordinator S3 transient packing, VerifyingS3Inputs HEADs, cached GETs, & DTLTO .o presign RPCs)
   └──▶ Phase 3 (Worker LinuxNs+KVM leader/peer S3 pack transport, peer .o S3 upload & transient .o streaming fetch)
          └──▶ Phase 4 (End-to-end mock-S3 DTLTO integration tests covering packs, .o bypass, private-dup & cleanup)
```

| Phase | Files Edited |
|---|---|
| Phase 1 | `proto/shardc.proto`, `src/lib.rs`, `src/dtlto_pack.rs` (new), `src/s3_cas.rs`, `src/dtlto_validate.rs`, plus additive proto literals / `DtltoService` trait stubs in: `src/guest_proto.rs`, `src/worker/guest_client.rs`, `src/worker/executor.rs`, `src/worker/runner.rs`, `src/coordinator/state.rs`, `src/coordinator/service.rs`, `src/guest/worker.rs`, `tests/m2a1_dtlto_peer_backend_e2e.rs`, `tests/m2a2_dtlto_coordinator_and_peer_e2e.rs`, `tests/m2b_dtlto_link_leader_e2e.rs`, `tests/m3_dtlto_cloud_cache_and_telemetry_e2e.rs`, `tests/m4_transparent_thinlto_e2e.rs`, `tests/m5_kvm_dtlto_e2e.rs` |
| Phase 2 | `src/coordinator/state.rs`, `src/coordinator/service.rs` |
| Phase 3 | `src/worker/executor.rs`, `src/worker/guest_client.rs`, `src/worker/runner.rs` |
| Phase 4 | `tests/m2_dtlto_s3_data_plane_e2e.rs` (new) |

Note: Phase 2 (`src/coordinator/{state,service}.rs`) and Phase 3 (`src/worker/{executor,guest_client,runner}.rs`) have **completely disjoint Edit lists** and run in parallel in separate worktrees cut from Phase 1's commit!

---

## Phase 1: S3 Transient Key Helpers, `MRDP0001` Pack Module & Proto Extensions

**Goal:** Add disjoint `{s3_prefix}/dtlto-transient/` key/presign/head/delete helpers and `prefix()` on `S3CasStore`, implement `src/dtlto_pack.rs` (`MRDP0001` planner, encoder, decoder with `pack_manifest_digest`), and extend `proto/shardc.proto`, `dtlto_validate.rs`, and all existing literals/test proxies cleanly.

**Edit:**
- `proto/shardc.proto`
- `src/lib.rs`
- `src/dtlto_pack.rs` (new)
- `src/s3_cas.rs`
- `src/dtlto_validate.rs`
- Additive proto struct literals & `DtltoService` proxy/stub impls only: `src/guest_proto.rs`, `src/worker/guest_client.rs`, `src/worker/executor.rs`, `src/worker/runner.rs`, `src/coordinator/state.rs`, `src/coordinator/service.rs`, `src/guest/worker.rs`, `tests/m2a1_dtlto_peer_backend_e2e.rs`, `tests/m2a2_dtlto_coordinator_and_peer_e2e.rs`, `tests/m2b_dtlto_link_leader_e2e.rs`, `tests/m3_dtlto_cloud_cache_and_telemetry_e2e.rs`, `tests/m4_transparent_thinlto_e2e.rs`, `tests/m5_kvm_dtlto_e2e.rs`

### Contracts

1. **Protobuf extensions (`proto/shardc.proto`):**
```protobuf
message DtltoInputSize {
  string digest = 1;
  uint64 raw_size = 2;
}

message DtltoS3UploadPlan {
  string item_id = 1;                // "p0", "p1", ... for packs; "<digest>" for standalone >= 1 MiB blob
  bool is_pack = 2;
  repeated string member_digests = 3; // exact ordered member digests (len 1 if !is_pack)
  string presigned_put_url = 4;
  uint64 expires_at_unix_secs = 5;
}

message DtltoS3DownloadPlan {
  string item_id = 1;
  bool is_pack = 2;
  // For !is_pack: single digest ([digest]). For is_pack: empty (verified via pack_manifest_digest
  // to avoid cloning ~160 member digests onto every ThinLtoBackendTask!).
  repeated string member_digests = 3;
  string presigned_get_url = 4;
  uint64 expires_at_unix_secs = 5;
  // For !is_pack: exact raw size of the single blob (0 for packs).
  uint64 raw_size = 6;
  // For is_pack: 64-hex BLAKE3 digest of ordered pack member list (empty for !is_pack).
  string pack_manifest_digest = 7;
}
```
- Additive fields on existing messages (100% wire-compatible):
  - `ThinLtoBatchSubmit`: `repeated DtltoInputSize input_sizes = 7;`
  - `ThinLtoRequestBlobs`: `repeated DtltoS3UploadPlan s3_upload_plans = 5;`
  - `ThinLtoBackendTask`: `repeated DtltoS3DownloadPlan s3_download_plans = 15;`
  - `ThinLtoBackendDone`: `bool obj_is_transient_s3 = 13;`
  - `ThinLtoJobResult`: `string transient_obj_presigned_get_url = 10;`
- New RPCs on `service DtltoService` (task-scoped by `task_id` for retry safety and O(1) lookup!):
```protobuf
message RequestDtltoOutputUploadUrlRequest {
  string batch_id = 1;
  string parent_job_id = 2;
  uint32 job_index = 3;
  string obj_digest = 4;
  uint64 obj_raw_size = 5;
  string task_id = 6;
}

message RequestDtltoOutputUploadUrlResponse {
  bool already_present = 1;
  bool is_transient_fallback = 2;
  string presigned_put_url = 3;
  uint64 expires_at_unix_secs = 4;
}

message ConfirmDtltoOutputUploadRequest {
  string batch_id = 1;
  string parent_job_id = 2;
  uint32 job_index = 3;
  string obj_digest = 4;
  uint64 obj_raw_size = 5;
  bool is_transient_fallback = 6;
  string task_id = 7;
}

message ConfirmDtltoOutputUploadResponse {
  bool confirmed = 1;
  string error = 2;
}

service DtltoService {
  rpc UploadTransientBlobs(stream DtltoTransientChunk) returns (DtltoTransientUploadResponse);
  rpc RequestDtltoOutputUploadUrl(RequestDtltoOutputUploadUrlRequest) returns (RequestDtltoOutputUploadUrlResponse);
  rpc ConfirmDtltoOutputUpload(ConfirmDtltoOutputUploadRequest) returns (ConfirmDtltoOutputUploadResponse);
}
```

2. **Disjoint S3 transient key helpers (`src/s3_cas.rs`):**
```rust
/// Builds `{norm_prefix}/dtlto-transient/{ns_seg}/{batch_id}/{kind}/{item_name}` (or
/// `dtlto-transient/...` when `prefix` is empty), strictly disjoint from `{norm_prefix}/blobs/...`.
/// Maps empty legacy `namespace` to `"__legacy__"`. Validates every segment is non-empty,
/// length <= 128, not `"."` or `".."`, and contains only ASCII `[A-Za-z0-9._-]`.
pub fn dtlto_transient_s3_key(
    prefix: &str,
    namespace: &str,
    batch_id: &str,
    kind: &str,
    item_name: &str,
) -> anyhow::Result<String>
```
- On `S3CasStore`, add:
  - `pub fn prefix(&self) -> &str { &self.config.prefix }`
  - `pub fn presign_put_key(&self, key: &str) -> anyhow::Result<PresignedUrl>`
  - `pub fn presign_get_key(&self, key: &str) -> anyhow::Result<PresignedUrl>`
  - `pub async fn head_key(&self, key: &str) -> anyhow::Result<Option<u64>>` (shares SigV4 `HEAD` logic with `head_object`, NEVER touching `s3_cas_index.db`)
  - `pub async fn delete_key(&self, key: &str) -> anyhow::Result<()>` (shares SigV4 `DELETE` logic with `delete_object`, NEVER touching `s3_cas_index.db`)

3. **Self-verifying pack module (`src/dtlto_pack.rs`, exported `pub mod dtlto_pack;` in `src/lib.rs`):**
```rust
pub const DTLTO_S3_PACK_MAGIC: &[u8; 8] = b"MRDP0001";
pub const DTLTO_S3_PACK_MAX_MEMBER_BYTES: u64 = 1024 * 1024; // 1 MiB
pub const DTLTO_S3_PACK_TARGET_RAW_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
pub const DTLTO_S3_PACK_MAX_RAW_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB
pub const DTLTO_S3_PACK_MAX_MEMBERS: usize = 4096;
pub const DTLTO_S3_INLINE_MAX_COMPRESSED_BYTES: usize = 32 * 1024; // 32 KiB
pub const DTLTO_S3_PACK_ZSTD_WINDOW_LOG_MAX: u32 = 25; // 32 MiB (safe for <=32 MiB packs)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDtltoS3Item {
    pub item_id: String,              // "p0", "p1", ... for packs; "<digest>" for standalone
    pub is_pack: bool,
    pub member_digests: Vec<String>,
    pub total_raw_bytes: u64,
    pub pack_manifest_digest: String, // 64-hex BLAKE3 of ordered member_digests (empty if !is_pack)
}

/// Computes canonical 64-hex BLAKE3 digest of ordered pack member digests:
/// domain `b"MRDP0001:manifest\0"`, `member_digests.len() as u32 LE`, then each 32-byte raw digest.
pub fn compute_pack_manifest_digest(member_digests: &[String]) -> anyhow::Result<String>

/// Deterministically groups `(digest, raw_size)` entries:
/// - `raw_size >= DTLTO_S3_PACK_MAX_MEMBER_BYTES` -> standalone (`is_pack = false`, `item_id = digest`).
/// - `raw_size < DTLTO_S3_PACK_MAX_MEMBER_BYTES` -> sorted by `(Reverse(raw_size), digest)` and
///   greedily packed into packs of `<= DTLTO_S3_PACK_TARGET_RAW_BYTES` and `<= DTLTO_S3_PACK_MAX_MEMBERS`.
pub fn plan_dtlto_s3_items(items: &[(String, u64)]) -> anyhow::Result<Vec<PlannedDtltoS3Item>>
```
- Binary wire format inside Zstd-1 stream (`MRDP0001`):
  - `8 bytes`: `b"MRDP0001"`
  - `4 bytes`: `member_count: u32 LE` (`1..=DTLTO_S3_PACK_MAX_MEMBERS`)
  - Repeated `member_count` times:
    - `32 bytes`: raw BLAKE3 digest bytes
    - `8 bytes`: `raw_len: u64 LE`
    - `raw_len bytes`: raw member payload
- Exact encode/decode signatures:
```rust
/// Encodes `member_digests` into a Zstd-1 compressed `MRDP0001` pack.
/// Rejects empty `member_digests`, `len > DTLTO_S3_PACK_MAX_MEMBERS`, checked raw sum >
/// `DTLTO_S3_PACK_MAX_RAW_BYTES`, reader truncation/extra bytes past `raw_len`, or BLAKE3 mismatch.
pub fn encode_dtlto_pack_zstd_from_readers<F>(
    member_digests: &[String],
    open_member: F,
) -> anyhow::Result<Vec<u8>>
where
    F: FnMut(&str) -> anyhow::Result<(Box<dyn std::io::Read>, u64)>,

/// Streams a Zstd-compressed `MRDP0001` pack from `zstd_reader` directly into `cas`,
/// enforcing `window_log_max(DTLTO_S3_PACK_ZSTD_WINDOW_LOG_MAX)` and total decompressed cap
/// `DTLTO_S3_PACK_MAX_RAW_BYTES + 1 MiB`:
/// - Verifies magic `MRDP0001` and `1 <= member_count <= DTLTO_S3_PACK_MAX_MEMBERS`,
/// - Streams each member into `cas.begin_write()` verifying actual BLAKE3 == member header digest,
/// - Commits & pins each member with `grace` (`writer.commit_and_pin(grace)`),
/// - Verifies the ordered list of decoded member digests matches `expected_manifest_digest`
///   via `compute_pack_manifest_digest`,
/// - Rejects any trailing bytes after the last member.
pub fn decode_dtlto_pack_zstd_into_cas<R: std::io::Read>(
    zstd_reader: R,
    expected_manifest_digest: &str,
    cas: &std::sync::Arc<crate::cas::CasStore>,
    grace: std::time::Duration,
) -> anyhow::Result<Vec<(String, crate::cas::PinGuard)>>
```

4. **Validation (`src/dtlto_validate.rs`):**
- In `validate_dtlto_id`: reject `"."` and `".."` in addition to existing checks.
- In `validate_dtlto_batch_submit`:
  - If `!submit.input_sizes.is_empty()`: enforce **exact 1-to-1 coverage** (`submit.input_sizes.len() == unique_digests.len()`), no duplicate digests, every digest is valid 64-hex BLAKE3 present in `unique_digests`, and every `raw_size <= MAX_DTLTO_SINGLE_INPUT_BYTES`.
- In `validate_dtlto_backend_task`:
  - Validate `task.s3_download_plans`: cap plan count `<= MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH`, non-empty `item_id` (`<= 128` chars), `presigned_get_url` starts with `"http://"` or `"https://"`:
    - If `plan.is_pack`: `is_valid_blake3_hex(&plan.pack_manifest_digest)`, `plan.member_digests.is_empty()`, `plan.raw_size == 0`.
    - If `!plan.is_pack`: `plan.member_digests.len() == 1`, `is_valid_blake3_hex(&plan.member_digests[0])`, `plan.pack_manifest_digest.is_empty()`, `plan.raw_size <= MAX_DTLTO_SINGLE_INPUT_BYTES`.

### Steps
1. Extend `proto/shardc.proto` with all M2 messages, fields, and `DtltoService` RPCs.
2. Add `dtlto_transient_s3_key`, `S3CasStore::prefix`, `presign_put_key`, `presign_get_key`, `head_key`, and `delete_key` in `src/s3_cas.rs`.
3. Create `src/dtlto_pack.rs` and export `pub mod dtlto_pack;` in `src/lib.rs`.
4. Extend `src/dtlto_validate.rs` (`validate_dtlto_id`, `validate_dtlto_batch_submit` 1-to-1 `input_sizes`, `validate_dtlto_backend_task` `s3_download_plans`).
5. Update ALL existing proto struct literals across `src/` and `tests/` (leaving `input_sizes: Vec::new()` in `parse_and_validate_dist_file` until Phase 3 so Phase 1–2 commits stay 100% green!), add `Status::unimplemented` stubs for the 2 new `DtltoService` RPCs in `src/coordinator/service.rs`, and forward both RPCs (preserving `authorization` metadata) in all 3 `ProxyDtltoService` test proxies (`tests/m2b_dtlto_link_leader_e2e.rs`, `tests/m4_transparent_thinlto_e2e.rs`, `tests/m5_kvm_dtlto_e2e.rs`).

### Tests
- `s3_cas::tests::dtlto_transient_key_is_disjoint_from_blobs_and_rejects_traversal`
- `dtlto_pack::tests::plan_dtlto_s3_items_packs_small_and_splits_large_deterministically`
- `dtlto_pack::tests::encode_decode_pack_roundtrip_and_rejects_corruption_manifest_mismatch_trailing_and_bombs`
- `dtlto_validate::tests::validates_exact_input_sizes_and_s3_download_plans`

### Done when
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib dtlto_pack::tests
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib dtlto_transient_key_is_disjoint
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib dtlto_validate::tests
```

**Commit:** `dtlto(m2): add S3 transient keys, MRDP0001 pack module, and DTLTO S3 proto contracts`

---

## Phase 2: Coordinator S3 Transient Planning, Concurrent HEADs/Cleanup & DTLTO `.o` Presign RPCs

**Goal:** Enable coordinator-side S3 transient pack planning, lock-free concurrent S3 `HEAD` verification & cached GET URLs, task-scoped DTLTO `.o` presigned PUT/confirm RPCs (with same-tenant dedup & parent-job-scoped private-duplicate transient fallback), and concurrent `HEAD` confirmation in `CasService/ConfirmPresignedUploads`.

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

### Contracts

1. **Batch & parent-job S3 transient state (`src/coordinator/state.rs`):**
- Add `DtltoBatchPhase::VerifyingS3Inputs` between `AwaitingBlobs` and `Running`.
- Add struct `BatchS3TransientItem`:
  ```rust
  struct BatchS3TransientItem {
      item_id: String,
      s3_key: String,
      is_pack: bool,
      raw_size: u64,
      pack_manifest_digest: String,
      member_digests: Vec<String>,
      cached_get_url: Option<(String, u64)>, // (presigned_url, expires_at_unix_secs)
  }
  ```
- On `DtltoBatchState`:
  - `leader_supports_s3_dtlto: bool` (`!submit.input_sizes.is_empty()`)
  - `s3_transient_mode: bool` (`self.s3_cas.is_some() && leader_supports_s3_dtlto && !miss_jobs.is_empty()`)
  - `s3_transient_items: HashMap<String, BatchS3TransientItem>` (`item_id -> item`)
  - `digest_to_s3_item_id: HashMap<String, String>`
  - `s3_input_cleanup_keys: Vec<String>` (deleted on batch finish/cancel)
  - `s3_transient_output_keys: HashMap<String, (u32, String, String, u64, bool)>` (`task_id -> (job_index, s3_key, obj_digest, obj_raw_size, confirmed)`) — unconsumed/failed-attempt keys deleted on batch finish/cancel; winning key transferred to `parent_job`!
- On `InFlightDtltoTask`:
  - `peer_token_id: Option<String>` (copied from `peer.owner_token_id` on dispatch for O(1) ownership verification in `RequestDtltoOutputUploadUrl` / `ConfirmDtltoOutputUpload`).
- On `InFlightJob`:
  - `dtlto_transient_s3_output_keys: Vec<String>` (winning transient `.o` S3 keys kept alive until `cleanup_in_flight_job_dtlto_locked` runs when the parent link job ends/cancels — NEVER deleted early on batch completion!).
- On `DtltoCleanupWork`:
  - `s3_delete_keys: Vec<String>`.
  - In `execute_dtlto_cleanup`: if `!cleanup.s3_delete_keys.is_empty()` and `let Some(ref s3) = self.s3_cas`, guard with `if let Ok(handle) = tokio::runtime::Handle::try_current()` (so sync unit tests never panic!) and spawn a detached task deleting all keys via `Semaphore(16)` + `JoinSet` calling `s3.delete_key(&k)`.

2. **Two-phase S3 transient batch lifecycle (`src/coordinator/state.rs` + `src/coordinator/service.rs`):**
- **In `submit_dtlto_batch`:**
  - If `s3_transient_mode` (`self.s3_cas.is_some() && !submit.input_sizes.is_empty() && !miss_jobs.is_empty()`):
    - Bypass BOTH `self.dtlto_transient.pin_present_for_owner` AND the `self.dtlto_transient.max_bytes() == 0` guard (`state.rs:5722`).
    - Build `miss_sizes: Vec<(String, u64)>` from `miss_unique_digests` looked up in `submit.input_sizes`.
    - Call `crate::dtlto_pack::plan_dtlto_s3_items(&miss_sizes)`.
    - For each planned item: define `item_name = if item.is_pack { format!("{}.dtpack.zst", item.item_id) } else { format!("{}.zst", item.item_id) }`, compute `s3_key = dtlto_transient_s3_key(s3.prefix(), &ns, &submit.batch_id, if item.is_pack { "pack" } else { "in" }, &item_name)` and presign PUT via `s3.presign_put_key(&s3_key)`. On ANY error, call `rollback_post_lookup(...)` and return `reject(...)`.
    - Store items in `batch.s3_transient_items`, `batch.digest_to_s3_item_id`, and `batch.s3_input_cleanup_keys`; return `ThinLtoRequestBlobs { missing_digests: Vec::new(), s3_upload_plans, rejected_reason: String::new(), .. }` with `batch.phase = AwaitingBlobs` and `self.dtlto_transient` untouched (0 local coordinator disk bytes!).
- **On `ThinLtoBatchInputsReady` (`src/coordinator/service.rs` + `src/coordinator/state.rs`):**
  - New state method `begin_verify_dtlto_s3_inputs(worker_id, session_id, batch_id, parent_job_id) -> Result<Option<Vec<(String, String)>>, String>`:
    - Under `inner.lock()`: verifies ownership + `phase == AwaitingBlobs`. If `!batch.s3_transient_mode`, returns `Ok(None)` (legacy path calls existing `mark_dtlto_batch_inputs_ready`).
    - If `batch.s3_transient_mode`: atomically transitions `batch.phase = DtltoBatchPhase::VerifyingS3Inputs` (so a duplicate/late `InputsReady` can NEVER cancel an already-`Running` batch!) and returns `Ok(Some(vec_of_(item_id, s3_key)))`.
  - Outside `inner.lock()` in `service.rs`:
    - Run `s3.head_key(&s3_key).await` concurrently (`Semaphore(32)` + `JoinSet`) for all returned keys; verify every key returns `Ok(Some(sz))` with `sz > 0`.
    - If all succeed: pre-sign GET URLs for every `(item_id, s3_key)` outside `inner.lock()` (`s3.presign_get_key(&s3_key)`), then call `finish_verify_dtlto_s3_inputs_and_start(worker_id, session_id, batch_id, parent_job_id, presigned_gets)` which verifies `phase == VerifyingS3Inputs`, stores cached GET URLs, transitions to `Running`, enqueues LPT-sorted miss jobs, and calls `pump_dtlto_scheduler()`.
    - If any `HEAD` fails/missing: send `ThinLtoRequestBlobs { rejected_reason }` to the leader and call `cancel_dtlto_batch_if_verifying(...)` (canceling ONLY if still in `VerifyingS3Inputs`, triggering eager S3 cleanup!).
- **On `ThinLtoBackendTask` dispatch (`pump_dtlto_scheduler` in `src/coordinator/state.rs`):**
  - When `batch.s3_transient_mode`:
    - Skip Step 5 `add_worker_digest_auth` for transient inputs (they live in S3, not coordinator local transient CAS!).
    - Collect unique `item_id`s needed by `primary_bc_digest`, `index_bc_digest`, and `imports[*].digest` via `batch.digest_to_s3_item_id`.
    - For each `item_id`, read `item.cached_get_url` (refreshing via `s3.presign_get_key(&item.s3_key)` ONLY if `expires_at <= now + (s3.presign_ttl_secs() / 3).min(60)`!).
    - Emit compact `DtltoS3DownloadPlan`: for `is_pack == true`, `member_digests: Vec::new()`, `pack_manifest_digest: item.pack_manifest_digest.clone()`, `raw_size: 0`; for `is_pack == false`, `member_digests: vec![digest]`, `pack_manifest_digest: String::new()`, `raw_size: item.raw_size`.

3. **Task-scoped DTLTO `.o` S3 presign/confirm RPCs (`src/coordinator/service.rs` + `src/coordinator/state.rs`):**
- **`DtltoService/RequestDtltoOutputUploadUrl`:**
  - Require `AuthRole::Legacy` or `AuthRole::Worker`; require `self.state.s3_cas` (else `Status::unimplemented`).
  - Validate `obj_digest` (`is_valid_blake3_hex`), `1..=MAX_BITCODE_OBJECT_BYTES` (`obj_raw_size`), and `task_id` (`validate_dtlto_id`).
  - Lookup `in_flight_dtlto_tasks.get(&req.task_id)` under `inner.lock()`: verify `batch_id`, `parent_job_id`, `job_index`, and `(!multi_tenant || (caller_worker_token_id.is_some() && task.peer_token_id.as_deref() == caller_worker_token_id))` (preventing `None == None`; plus `batch` exists -> get `batch_ns` and `leader_supports_s3_dtlto`). Reject with `PermissionDenied`/`NotFound` if mismatch.
  - Check `s3.get_meta(&req.obj_digest)`:
    - **Same-tenant visible (or public / legacy):** `meta.raw_size_bytes == req.obj_raw_size` AND (`!multi_tenant || cas_vis.is_public(&obj_digest) || cas_vis.has_dtlto_blob(batch_ns, &obj_digest) || cas_vis.is_visible(batch_ns, &obj_digest)`): call `record_worker_uploaded_digest(peer_tok, &obj_digest)` and return `already_present = true`.
    - **Other-tenant private duplicate OR `is_s3_spill_in_flight(&obj_digest)`:**
      - If `!leader_supports_s3_dtlto`: return `Status::failed_precondition("legacy DTLTO leader requires gRPC output upload")` so peer falls back to `uploader.upload_blob`!
      - Else: build `s3_key = dtlto_transient_s3_key(s3.prefix(), batch_ns, &req.batch_id, "out", &format!("{}-{}.zst", req.job_index, req.task_id))`, insert `(req.job_index, s3_key, req.obj_digest, req.obj_raw_size, false)` into `batch.s3_transient_output_keys[task_id]`, presign PUT via `s3.presign_put_key(&s3_key)`, return `is_transient_fallback = true`.
    - **New digest:** call `record_pending_presigned_upload(caller_key, &obj_digest, req.obj_raw_size, ticket_ttl)`; if it returns `false` (ticket table full), return `Status::resource_exhausted("pending presigned upload limit reached")` so peer falls back to `uploader.upload_blob`; else return `s3.presign_put(&obj_digest)` with `is_transient_fallback = false`.
- **`DtltoService/ConfirmDtltoOutputUpload`:**
  - Require `AuthRole::Legacy` or `AuthRole::Worker`; require `self.state.s3_cas`; verify active task ownership via `in_flight_dtlto_tasks.get(&req.task_id)`.
  - If `req.is_transient_fallback`: read `(expected_idx, s3_key, expected_digest, expected_raw_size, _)` from `batch.s3_transient_output_keys[task_id]`, verify match, call `s3.head_key(&s3_key).await` outside lock; if `Ok(Some(sz))` with `sz > 0`, mark `confirmed = true` under lock and return `confirmed = true`.
  - Else (persistent CAS `.o`):
    - Take pending ticket `take_pending_presigned_upload(caller_key, &req.obj_digest)`, verify `expected_raw_size == req.obj_raw_size` (NO `s3_tier_threshold_bytes` rejection!).
    - Check `!is_s3_spill_in_flight(&req.obj_digest)` before `head_object`, call `s3.head_object(&req.obj_digest).await`, re-check `!is_s3_spill_in_flight(&req.obj_digest)` and `s3.get_meta(&req.obj_digest)` size consistency after `head_object`.
    - Record `s3.record_uploaded(&req.obj_digest, req.obj_raw_size, s3_size)` + `record_worker_uploaded_digest(peer_tok, &req.obj_digest)`, return `confirmed = true`.
- **In `complete_dtlto_backend_task` (`src/coordinator/state.rs`):**
  - Reject `done.ok && done.obj_is_transient_s3 && !done.obj_zstd_inline.is_empty()` as protocol error (`effective_ok = false`).
  - When `done.ok && done.obj_is_transient_s3`:
    - Remove `(job_index, s3_key, expected_digest, expected_raw_size, confirmed)` from `batch.s3_transient_output_keys.remove(&done.task_id)`, verify `confirmed && job_index == done.job_index && expected_digest == done.obj_digest && expected_raw_size == done.obj_raw_size`.
    - Do NOT record `cas_visibility` or `dtlto_object_cache`.
    - Presign GET via `s3.presign_get_key(&s3_key)`, set `ThinLtoJobResult.transient_obj_presigned_get_url = presigned.url`, and **move `s3_key` into `parent_job.dtlto_transient_s3_output_keys.push(s3_key)`** so it stays alive until `cleanup_in_flight_job_dtlto_locked`! If verification, `presign_get_key`, or `parent_job` lookup fails after removing `s3_key`, push `s3_key` directly onto `cleanup.s3_delete_keys` so it is eagerly deleted.
  - Ensure BOTH `mark_dtlto_job_finished_locked` (`state.rs:10498`) and `cancel_dtlto_batch_locked` (`state.rs:10401`) drain `batch.s3_input_cleanup_keys` AND any remaining unconsumed `batch.s3_transient_output_keys` values into `cleanup.s3_delete_keys`.
- **Concurrent `HEAD` in `CasService/ConfirmPresignedUploads` (`src/coordinator/service.rs:2354-2441`):**
  - Replace the serial `for` loop of `s3.head_object(...).await` with `Semaphore(32)` + `JoinSet` bounded concurrency while keeping all existing ticket/spill/visibility/recording checks identical!

### Steps
1. Extend `DtltoBatchPhase`, `DtltoBatchState`, `InFlightDtltoTask`, `InFlightJob`, `DtltoCleanupWork`, `execute_dtlto_cleanup`, `cleanup_in_flight_job_dtlto_locked`, `submit_dtlto_batch`, `pump_dtlto_scheduler`, `complete_dtlto_backend_task`, and add the S3 verification/output-registration helper methods in `src/coordinator/state.rs`.
2. Wire `ThinLtoBatchInputsReady` concurrent S3 `HEAD` verification + GET pre-signing, implement `request_dtlto_output_upload_url` & `confirm_dtlto_output_upload`, and parallelize `CasService/ConfirmPresignedUploads` `HEAD`s (`Semaphore(32)` + `JoinSet`) in `src/coordinator/service.rs`.

### Tests
- `coordinator::state::tests::dtlto_s3_batch_plans_packs_caches_get_urls_and_preserves_transient_output_until_parent_finish`: verifies `submit_dtlto_batch` with `S3CasStore` + `input_sizes` leaves `dtlto_transient.live_bytes() == 0`, attaches compact `pack_manifest_digest`-based `s3_download_plans` (empty `member_digests` for packs), deletes input keys on batch finish while retaining winning transient `.o` keys until `finish_job` (`cleanup_in_flight_job_dtlto_locked`), and verifies `VerifyingS3Inputs` prevents duplicate-`InputsReady` cancellation.
- `coordinator::service::tests::dtlto_output_upload_rpc_handles_new_same_tenant_dedup_other_tenant_fallback_and_retry_isolation`: exercises `RequestDtltoOutputUploadUrl` + `ConfirmDtltoOutputUpload` against mock HTTP S3 for (a) new `.o` -> persistent S3 + `dtlto_object_cache`, (b) same-tenant duplicate -> `already_present = true`, (c) other-tenant private duplicate -> `is_transient_fallback = true` + task-scoped `out/{idx}-{task_id}.zst` + `transient_obj_presigned_get_url` without cross-tenant visibility leak, (d) mismatched `task_id` rejected.
- `coordinator::service::tests::confirm_presigned_uploads_runs_s3_heads_concurrently`: verifies multi-item `ConfirmPresignedUploads` confirms concurrently against mock HTTP S3.

### Done when
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib coordinator::state::tests::dtlto
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib dtlto_output_upload_rpc
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib confirm_presigned_uploads
```

**Commit:** `dtlto(m2): add coordinator S3 transient packing, concurrent HEADs, and DTLTO .o presign RPCs`

---

## Phase 3: Worker LinuxNs + KVM Leader/Peer S3 Pack Transport & Direct Peer `.o` S3 Upload

**Goal:** Enable LinuxNs and KVM leaders to upload planned S3 packs/objects directly to S3 (never leaking presigned URLs into KVM guests) and materialize transient-fallback `.o` outputs via bounded-memory streaming, and enable peers to singleflight-download/unpack S3 input packs concurrently and upload `.o` outputs `> 32 KiB` compressed directly to S3.

**Edit:**
- `src/worker/executor.rs`
- `src/worker/guest_client.rs`
- `src/worker/runner.rs`

### Contracts

1. **Leader `input_sizes` & transient `.o` bridge hook (`src/worker/executor.rs`):**
- In `parse_and_validate_dist_file`: populate `submit.input_sizes` from `digest_to_host_file` sorted lexicographically by `digest`.
- On `DtltoHostBridge`: add defaulted method:
  ```rust
  async fn materialize_transient_s3_object_to_file(
      &self,
      presigned_url: &str,
      digest: &str,
      expected_raw_size: u64,
      emit_dir: &Path,
      out_rel: &Path,
      target_triple: &str,
      cancel: DtltoCancelToken,
  ) -> Result<(), String> {
      let _ = (presigned_url, digest, expected_raw_size, emit_dir, out_rel, target_triple, cancel);
      Err("transient S3 DTLTO output download not supported by bridge".to_string())
  }
  ```
- In `handle_dtlto_ipc_connection`: when `res.obj_zstd_inline.is_empty() && !res.transient_obj_presigned_get_url.is_empty()`, dispatch to `bridge_c.materialize_transient_s3_object_to_file(...)`!

2. **KVM host leader S3 pack handling (`src/worker/guest_client.rs` + `src/worker/runner.rs`):**
- On `GrpcDtltoHostBridge`, add `pending_s3_upload_plans: Arc<Mutex<HashMap<String, Vec<DtltoS3UploadPlan>>>>` (cleaned on upload completion and inside `cancel_batch_inner` / `DtltoBatchMailboxGuard::drop`).
- In `HostGuestDtltoBridge::submit_batch` (`src/worker/runner.rs` / `src/worker/guest_client.rs`):
  - When coordinator responds with non-empty `req_blobs.s3_upload_plans`:
    1. Store `req_blobs.s3_upload_plans` in `pending_s3_upload_plans[batch_id]` on the host.
    2. Build a guest-safe `ThinLtoRequestBlobs` with `s3_upload_plans: Vec::new()` (NEVER leak presigned URLs to the untrusted guest!) and `missing_digests` set to the deduplicated sorted union of all `plan.member_digests` so `guest_client.rs` streams all required `.bc` files from the guest into host `staging_dir`.
  - In `src/worker/guest_client.rs` (defense-in-depth): clear `r.s3_upload_plans.clear()` right before forwarding `RustcDtltoRequestBlobs(r)` over vsock so presigned URLs can never reach a guest even under mock bridges.
- In `HostGuestDtltoBridge::upload_missing_blobs` (`src/worker/runner.rs`):
  - Check `pending_s3_upload_plans.remove(batch_id)` **BEFORE** the existing `if missing_files.is_empty() { return Ok(()); }` early return so non-empty plans with empty `missing_files` fail closed and cancel the batch! If `Some(plans)`, run the shared `upload_dtlto_s3_plans(&self.cas_pool, &self.sandbox_mgr, &plans, &missing_files).await` helper (same helper used by LinuxNs `GrpcDtltoHostBridge::submit_and_upload_missing`!).
- In `resolve_dtlto_job_result` (`src/worker/runner.rs:2551`, KVM leader result resolution):
  - When `res.obj_zstd_inline.is_empty() && !res.transient_obj_presigned_get_url.is_empty()`: fetch & Zstd-decompress (`window_log_max(27)`, `validate_presigned_url`, exact size + BLAKE3) into `Vec<u8>` via a shared helper!

3. **Async-to-sync `ChannelReader` helper & streaming S3 helpers (`src/worker/runner.rs`):**
- Add a clean ~30-line `struct ChannelReader { rx: mpsc::Receiver<Option<Vec<u8>>>, cur: Vec<u8>, pos: usize }` implementing `std::io::Read` (calling `self.rx.blocking_recv()` inside `spawn_blocking`, mirroring `download_target_from_presigned_url` at `runner.rs:10556-10654`, always dropping `tx` and awaiting `blocking_handle` on cancel/error so zero blocking threads or `.tmp.write.*` files leak!).
- Validate every presigned PUT/GET URL via existing `validate_presigned_url(&url)` (`src/worker/runner.rs:840`).
- **Leader parallel S3 PUT (`upload_dtlto_s3_plans`):**
  - Bounded `Semaphore(16)` + `JoinSet`; aborts remaining tasks on first error before returning `Err` (and caller invokes `cancel_batch_inner`).
  - For `plan.is_pack`: encode via `crate::dtlto_pack::encode_dtlto_pack_zstd_from_readers` inside `spawn_blocking`, `HTTP PUT` with transient 5xx/network retry (up to 3 attempts with backoff).
  - For `!plan.is_pack`: Zstd-1 compress via temp file in `&sandbox_mgr.work_dir` (NEVER private `CasStore::root` or `/tmp`!) if `size_bytes > 16 MiB` (or in-memory if `<= 16 MiB`), `HTTP PUT` with retry (re-opening temp file on retry; cleaning up temp file on drop).

4. **Peer concurrent singleflight S3 pack/blob download + completed-pack cache (`src/worker/runner.rs`):**
- On `WorkerCasPool`, add:
  - `in_flight_dtlto_packs: Arc<Mutex<HashMap<(String, String), DownloadWatchRx>>>` (reusing the exact `tokio::spawn` + `watch::channel` + `Drop` cleanup guard + `download_sem` + `pool_shutdown_rx` pattern from `ensure_blob_in_cas_singleflight` at `runner.rs:9817-9895` — NEVER `OnceCell`!).
  - `completed_dtlto_packs: Arc<Mutex<CompletedDtltoPackCache>>`: FIFO-bounded cache (cap `1024` entries) mapping `(batch_id, item_id, pack_manifest_digest) -> HashSet<String>` of decoded member digests (populated on every successful `decode_dtlto_pack_zstd_into_cas` so subsequent tasks on the same worker never re-download an already-unpacked pack!).
  - `dtlto_output_presign_supported: AtomicBool` (initialized `true`; flipped `false` on `Status::Unimplemented` from `request_dtlto_output_upload_url`).
- In `run_dtlto_backend_task` (both KVM and LinuxNs branches! Pass `dtlto_client: DtltoServiceClient<CoordinatorChannel>` to `run_dtlto_backend_task`, updating call site at `runner.rs:5926` and unit tests at `19253, 19291, 19328`):
  - If `!task.s3_download_plans.is_empty()`:
    1. First try pinning every digest in `digests` locally via `sandbox_mgr.cas.pin(&CasBlobKey::new(d, false), CAS_PIN_GRACE)`, collecting already-pinned guards into `pins` and unpinned digests into `missing_digests: HashSet<String>`. If `missing_digests.is_empty()`, skip `s3_download_plans` completely (0 S3 GETs!).
    2. Filter `task.s3_download_plans` to only needed plans:
       - `!plan.is_pack`: skip if `!missing_digests.contains(&plan.member_digests[0])`.
       - `plan.is_pack`: look up `(task.batch_id, plan.item_id, plan.pack_manifest_digest)` in `cas_pool.completed_dtlto_packs`: if present with member set `M` and `missing_digests.is_disjoint(&M)`, skip network (pack already unpacked and none of our missing digests came from it!); if it intersects (CAS evicted a member), remove that stale entry from `completed_dtlto_packs` and include the plan for download.
    3. Fetch all remaining needed plans **concurrently** (`Semaphore(8)` + `JoinSet`, raced with `recv_cancel(&mut cancel_rx)`), coalescing via `in_flight_dtlto_packs[(task.batch_id, plan.item_id)]` (validating `validate_presigned_url(&plan.presigned_get_url)`):
       - If `plan.is_pack`: stream `HTTP GET` -> `ChannelReader` -> `crate::dtlto_pack::decode_dtlto_pack_zstd_into_cas(..., &plan.pack_manifest_digest, &sandbox_mgr.cas, CAS_PIN_GRACE)`, and record the decoded member digest set into `cas_pool.completed_dtlto_packs`.
       - If `!plan.is_pack`: stream `HTTP GET` -> bounded Zstd decoder (`window_log_max(27)`, exact `plan.raw_size`, `<= MAX_DTLTO_SINGLE_INPUT_BYTES`) -> `sandbox_mgr.cas.begin_write()` verifying BLAKE3 == `plan.member_digests[0]` -> `commit_and_pin(CAS_PIN_GRACE)`.
    4. Pin all remaining `missing_digests` from `sandbox_mgr.cas` (falling back to `pull_digests_into_cas_singleflight` only for any digest still not present in local CAS).

5. **Peer `.o` direct S3 upload & leader transient `.o` streaming (`src/worker/runner.rs`):**
- In `run_dtlto_backend_task`:
  - Reject `obj_bytes.is_empty()` upfront, compute `obj_digest`, and Zstd-1 compress `obj_bytes` **once** inside `spawn_blocking` via `zstd::bulk::compress(&obj_bytes, crate::worker::bitcode::BITCODE_ZSTD_LEVEL)` (reusing `zstd_bytes` for either inline or S3 PUT!):
    - Let `use_s3_out = cas_pool.dtlto_output_presign_supported.load(Ordering::Relaxed);`.
    - Let `inline_cap = if use_s3_out { DTLTO_S3_INLINE_MAX_COMPRESSED_BYTES } else { BITCODE_INLINE_MAX_COMPRESSED_BYTES };`.
    - Inline iff `obj_raw_size <= BITCODE_INLINE_MAX_RAW_BYTES as u64 && zstd_bytes.len() <= bitcode_inline_max_wire_bytes(obj_raw_size as usize).min(inline_cap)`.
    - Else if `use_s3_out`: race with `recv_cancel(&mut cancel_rx)`:
      1. Call `dtlto_client.request_dtlto_output_upload_url(RequestDtltoOutputUploadUrlRequest { batch_id, parent_job_id, job_index, obj_digest, obj_raw_size, task_id })`:
         - On `Status::Unimplemented`: set `cas_pool.dtlto_output_presign_supported.store(false, Ordering::Relaxed)`. If `obj_raw_size <= BITCODE_INLINE_MAX_RAW_BYTES as u64 && zstd_bytes.len() <= bitcode_inline_max_wire_bytes(obj_raw_size as usize)`, inline `zstd_bytes` directly (avoiding an unnecessary gRPC `UploadBlob` on the first task against a non-S3 coordinator!); else fall back to `uploader.upload_blob(&obj_digest, obj_bytes)`.
         - On `Status::FailedPrecondition` or `Status::ResourceExhausted`: do **NOT** flip `dtlto_output_presign_supported`; fall back to `uploader.upload_blob(&obj_digest, obj_bytes)` with `obj_is_transient_s3 = false` (handles legacy leaders & temporary ticket-table saturation!).
         - On `Ok(resp)` with `resp.already_present`: `obj_is_transient_s3 = false` (skip S3 PUT!).
         - On `Ok(resp)` otherwise: validate `validate_presigned_url(&resp.presigned_put_url)`, `HTTP PUT` `zstd_bytes` with transient 5xx/network retry (up to 3 attempts), call `dtlto_client.confirm_dtlto_output_upload(...)`, verify `confirmed == true`, set `obj_is_transient_s3 = resp.is_transient_fallback`.
    - Else: fall back to existing `uploader.upload_blob(&obj_digest, obj_bytes)`.
- `GrpcDtltoHostBridge::materialize_transient_s3_object_to_file`:
  - Validates `validate_presigned_url(presigned_url)`, `is_valid_blake3_hex(digest)`, `1..=MAX_BITCODE_OBJECT_BYTES`, `SUPPORTED_DTLTO_TARGETS`, and `cancel.is_cancelled()`.
  - Streams `HTTP GET presigned_url` -> `ChannelReader` -> `zstd::stream::read::Decoder` (`window_log_max(27)`) -> `CancellableReader` -> `safe_fs::write_confined_regular_file_atomic_from_reader` (always dropping `tx` and awaiting `spawn_blocking` on cancel/error!).

### Steps
1. Populate `submit.input_sizes` in `parse_and_validate_dist_file` and add `materialize_transient_s3_object_to_file` on `DtltoHostBridge` + dispatch in `handle_dtlto_ipc_connection` (`src/worker/executor.rs`).
2. Wire KVM host `s3_upload_plans` stripping + `missing_digests` expansion in `src/worker/guest_client.rs` & `HostGuestDtltoBridge` (`src/worker/runner.rs`).
3. Implement `ChannelReader`, `upload_dtlto_s3_plans`, `WorkerCasPool::{in_flight_dtlto_packs, dtlto_output_presign_supported}`, concurrent peer singleflight S3 pack/blob download, peer `.o` direct S3 upload (`32 KiB` cap), KVM `resolve_dtlto_job_result` transient `.o` fetch, and LinuxNs `materialize_transient_s3_object_to_file` in `src/worker/runner.rs`.

### Tests
- `worker::runner::tests::dtlto_s3_leader_upload_and_peer_singleflight_pack_download`: spins up an in-process mock HTTP S3 server, verifies leader uploads packed `< 1 MiB` blobs + standalone `>= 1 MiB` blob directly via HTTP PUT, and 8 concurrent peer downloads of the same pack trigger **1** HTTP GET, respect `CAS_PIN_GRACE`, and verify all digests in `CasStore`.
- `worker::runner::tests::dtlto_leader_materialize_transient_s3_object_streams_and_verifies`: verifies `materialize_transient_s3_object_to_file` streams a Zstd-compressed ELF64 `.o` from mock HTTP S3 straight to `emit_dir`, rejects corrupt digest/non-ELF/cancelled token, awaits blocking write before return, and leaves zero `.tmp.write.*` files.

### Done when
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib dtlto_s3_leader_upload_and_peer_singleflight
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib dtlto_leader_materialize_transient_s3_object
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::executor::tests::dtlto
```

**Commit:** `dtlto(m2): wire worker LinuxNs and KVM S3 pack transport and direct peer .o presigned uploads`

---

## Phase 4: End-to-End Mock-S3 DTLTO Integration Tests

**Goal:** Verify the full coordinator + leader + peer S3 presigned DTLTO data plane end-to-end against a real in-process mock HTTP S3 server, proving 0 coordinator transient disk usage, singleflight pack sharing, direct `.o` caching, parent-job-scoped private-duplicate fallback, and eager S3 cleanup.

**Edit:**
- `tests/m2_dtlto_s3_data_plane_e2e.rs` (new)

### Tests
- `m2_s3_dtlto_packs_transient_inputs_bypasses_coordinator_disk_and_cleans_up_s3`: starts coordinator with mock HTTP S3 + 2 workers (leader + peer), runs a multi-module DTLTO batch with both small (`< 1 MiB`) and large (`>= 1 MiB`) `.bc` inputs and `.o` outputs `> 32 KiB`:
  - Asserts `coordinator.dtlto_transient.live_bytes() == 0` throughout.
  - Asserts mock S3 received packed `dtlto-transient/<ns>/<batch_id>/pack/p0.dtpack.zst` and `in/<digest>.zst` PUTs, peer fetched each pack once, `.o` uploaded directly to S3 `blobs/...`, and eager `DELETE` removed all `dtlto-transient/` input keys on batch completion.
  - Runs a second identical batch and asserts 100% Cloud ThinLTO Object Cache hit with 0 S3 transient PUTs.
- `m2_s3_dtlto_private_duplicate_output_uses_non_promoted_transient_fallback_without_leak`: Tenant A produces `.o` digest `D` in S3; Tenant B produces the same `.o` digest `D` in a DTLTO batch -> asserts Tenant B's peer uploads to `dtlto-transient/<B>/<batch>/out/<idx>-<task_id>.zst`, key remains present while parent link job is active, Tenant B's leader receives `transient_obj_presigned_get_url` and materializes valid `.o`, Tenant B does NOT gain persistent `dtlto_cas_visibility` on `D`, and the transient `.o` key is eagerly deleted once Tenant B's parent link job finishes.
- `m2_s3_dtlto_falls_back_to_coordinator_transient_when_s3_unconfigured`: verifies coordinator without `S3CasStore` still succeeds seamlessly via existing gRPC `UploadTransientBlobs`.

### Done when
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test m2_dtlto_s3_data_plane_e2e --test m2a2_dtlto_coordinator_and_peer_e2e --test m2b_dtlto_link_leader_e2e --test m3_dtlto_cloud_cache_and_telemetry_e2e
```

**Commit:** `dtlto(m2): add end-to-end mock-S3 DTLTO data plane integration tests`
