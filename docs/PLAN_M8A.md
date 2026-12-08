# Plan: Milestone 8a — WAN Latency Collapse, Async Sysroot Pre-Upload & Timeout Defaults

## Summary

Milestone 8a eliminates the three primary WAN/cold-build bottlenecks identified in `docs/DESIGN_M8_WAN_AND_CACHING.md` §3.1: (1) collapses the cold-miss 2-RTT `GetActionResult` → `FindMissingBlobs` waterfall into a single server-short-circuited unary `PrepareAction` RPC (with automatic `UNIMPLEMENTED` fallback to legacy coordinators and clean non-overlapping `ac_lookup_ms` telemetry in `MANY_RUSTS_TRACE_FILE` & `scripts/bench_diagnose.py`), (2) asynchronously synthesizes and session-pinned pre-uploads the client's base `ClientVirtualSysroot` bundle on BwoB build start (gated on `has_sysroot_lld_worker`) so final `bin`/`--test` links never stall `4+` seconds on lazy upload, and (3) adds Client↔Coordinator RTT EWMA tracking + WAN-adaptive download zstd level hints (`preferred_zstd_level` on `DownloadBlobRequest` / `BatchDownloadBlobsRequest`, with level-aware `HotChunkCache` and `DirectCasServiceImpl` support) while raising default `worker.job_timeout_secs` from `300s` to `600s`.

## Prerequisites

- `main` includes Milestone 8b (`9382fa3`, adding `is_linked_binary` and `coordinator.max_cached_binary_bytes` to `lookup_action_cache_entry`) and Milestone 8d (`6f6e39f`).
- If Milestone 8c-1 is merged before M8a starts, verify whether M8c-1 added any new `impl ExecutionService` types in `tests/` (add `prepare_action` forwarding/stubbing to them in Phase 8a.1).
- Never run `cargo` or `rustc` locally on `ragnarok` — run all builds, tests, and `clippy` remotely on `precision-5770-vm` (with `flock /tmp/mr-remote-build.lock`) or `big-server-vm` (with `flock /tmp/mr-big-build.lock`).

## Read First

- `docs/DESIGN_M8_WAN_AND_CACHING.md` (§1, §2, §3.1, §4 D5/D6, §5, §6 item 3)
- `proto/many_rusts.proto` (lines 80–130, 195–210, 323–328)
- `src/config.rs` (lines 22–83, 149–181, 350–468, 667–723)
- `src/cas.rs` (lines 760–775, 895–1060, 1155–1278)
- `src/coordinator/service.rs` (lines 225–275, 333–440, 488–535, 790–915, 1105–1255, 1495–1535, 1735–1790, 3750–3830, 10285–10315)
- `src/worker/runner.rs` (lines 460–550, 1820–1835)
- `src/client/daemon.rs` (lines 145–240, 315–395, 1355–1415, 1530–1790, 1955–2120, 2260–2310, 2450–2470, 2610–2710, 3035–3060, 3160–3235, 3290–3310, 3600–3980, 4710–4735, 5460–5560, 5770–5820, 5960–6230, 6505–6530, 7200–7215, 7345–7435)
- `src/client/cargo_cmd.rs` (lines 475–540)
- `src/client/trace.rs` (lines 1–100, 235–345, 500–600)
- `scripts/bench_diagnose.py` (lines 20–65, 470–495, 575–605, 785–885)
- `tests/m8b_binary_action_cache_e2e.rs` (lines 1169–1216, 1905–1925, 2320–2340)

## What It Is, and What It Is Not

**What works when done:**
- Cold misses with non-inlined inputs run a single 1-RTT `PrepareAction` unary RPC instead of serial `GetActionResult` + `FindMissingBlobs`.
- `PrepareAction` short-circuits on Action Cache hit (never invoking `crates_io_fetcher` and never pinning input digests into the session lease) and honors M8b's `is_linked_binary` + `max_cached_binary_bytes` cap via the shared `lookup_action_cache_entry` helper.
- Against pre-M8a coordinators returning `Code::Unimplemented`, clients cache a per-coordinator `prepare_action_unsupported` flag keyed by `channel_gen` (cleared on `evict_channel`) and fall back cleanly to `GetActionResult` → `FindMissingBlobs`.
- `MANY_RUSTS_TRACE_FILE` records non-overlapping `ac_lookup_ms` (with `#[serde(default)]` for backwards compatibility with pre-M8a traces), and `scripts/bench_diagnose.py` parses and budgets `ac_lookup_ms` cleanly.
- `many-rusts cargo` (and the daemon's first BwoB `ExecuteRemote` for a `has_sysroot_lld_worker` coordinator) triggers a single-flight asynchronous background task (gated on `has_sysroot_lld_worker`) that synthesizes the base `ClientVirtualSysroot` bundle, establishes a session lease, uploads the base bundle to CAS pinned to that session, and records its digest in `known_remote_digests` — adding `0ms` to `cargo check` and eliminating the lazy upload stall on final `bin`/`--test` linking.
- Client daemon tracks Client↔Coordinator network RTT via EWMA of unary coordinator RPCs (subtracting server-measured `ac_lookup_ms + find_missing_ms` on `PrepareAction` and excluding `crates_io_hints`-carrying `FindMissingBlobs` so server-side crates.io HTTP latency never poisons LAN RTT!) and requests `preferred_zstd_level` (default `5` when RTT `>= 10ms`) on `DownloadBlobRequest` and `BatchDownloadBlobsRequest`.
- Coordinator `HotChunkCache` tracks `zstd_level` per entry (tagging uploaded blobs conservatively as `adaptive_zstd_level(expected_total_size)`), serves from disk at the requested level when cached level `< requested_level`, replaces cached entries when the new entry has `>=` zstd level, and leaves `BlobStreamSource::Live` relaying verbatim. Worker `DirectCasServiceImpl::download_blob` also honors `preferred_zstd_level`.
- `worker.job_timeout_secs` defaults to `600`.

**What is out of scope (and where it goes):**
- C/C++ `build.rs` compilation caching (`M8c-1` / `M8c-2`).
- Cold-start M7e bitcode sharding heuristic & nightly `-Z threads` (`M8d`).
- Native gRPC Rustls TLS & bearer-token auth (`M8e`, deferred).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D5** | Single additive `PrepareAction` unary RPC (AC first; miss → `find_missing` + `crates.io` + pin) rather than concurrent `GetActionResult` + `FindMissingBlobs`. |
| **D6** | Async session-pinned base `ClientVirtualSysroot` pre-upload triggered on BwoB build start; gated on `has_sysroot_lld_worker`; never blocks `cargo check`; failures logged only with on-demand fallback. |
| **User §5** | Execute M8a after M8b (`PrepareAction` honors M8b's `is_linked_binary` + `max_cached_binary_bytes` cap). |

## Versions

No new crates or external dependencies are added in Milestone 8a.

## Dependency Graph

```
Phase 8a.1 (Proto + Config + Trace/bench_diagnose + Worker timeout + Proxy/Test updates)
    ├──▶ Phase 8a.2 (CAS/Coordinator/Worker: level-aware HotChunkCache, WAN zstd streaming, PrepareAction RPC)
    └──▶ Phase 8a.3 (Client: PrepareAction 1-RTT + fallback, Coord RTT EWMA + WAN zstd, async PrewarmSysroot)
              │   (8a.2 and 8a.3 have 100% disjoint Edit lists and can run in parallel!)
              ▼
         Phase 8a.4 (Dedicated E2E test suite: tests/m8a_wan_latency_and_prewarm_e2e.rs)
```

**Disjoint Edit Lists Check (8a.2 vs. 8a.3):**
- **Phase 8a.2 Edit list:** `src/cas.rs`, `src/coordinator/service.rs`, `src/worker/runner.rs`
- **Phase 8a.3 Edit list:** `src/client/daemon.rs`, `src/client/cargo_cmd.rs`
- Zero overlapping files! Phases 8a.2 and 8a.3 can execute in parallel in separate worktrees cut from Phase 8a.1's commit.

---

## Phase 8a.1 — Proto Extensions, Config Defaults, Trace Schema & Mechanical Stubs

**Goal:** Add `PrepareAction` and `preferred_zstd_level` proto contracts, raise `worker.job_timeout_secs` to `600`, add WAN zstd `ClientConfig` fields, add `ac_lookup_ms` to `TraceRecord`/`bench_diagnose.py`, and update all exhaustive `ExecutionService` (31 sites), `DownloadBlobRequest` (38 sites), `BatchDownloadBlobsRequest` (9 sites), and `tests/m8b_binary_action_cache_e2e.rs` assertions so the entire workspace compiles and passes cleanly.

**Edit:**
- `proto/many_rusts.proto`
- `src/config.rs`
- `src/client/trace.rs`
- `scripts/bench_diagnose.py`
- `src/coordinator/service.rs` (mechanical `preferred_zstd_level: 0` on existing test literals + temporary `UNIMPLEMENTED` `prepare_action` stub replaced in 8a.2)
- `src/worker/runner.rs` (mechanical `preferred_zstd_level: 0` on existing literals)
- `src/client/daemon.rs` (mechanical `preferred_zstd_level: 0` + `prepare_action` stub on all **19** test mocks, including path-qualified impls at `L8949`, `L9458`, `L17524`)
- `src/client/wrap.rs` (mechanical `preferred_zstd_level: 0` on `L5740` + `prepare_action` stub on `LegacyCoordExec` at `L7691`)
- `tests/m4a_perf_pipelining_e2e.rs`
- `tests/m5a2_remote_rlib_sharding_e2e.rs`
- `tests/m6a1_tree_bundles_e2e.rs`
- `tests/m6b1_bwob_e2e.rs`
- `tests/m6b2_bwob_durability_e2e.rs`
- `tests/m6c_remote_linking_e2e.rs`
- `tests/m6d1_sysroot_lld_e2e.rs`
- `tests/m6d2_external_libs_e2e.rs`
- `tests/m7a_out_dir_hygiene_e2e.rs`
- `tests/m7c1_streaming_cas_e2e.rs`
- `tests/m7c2_live_upload_relay_e2e.rs`
- `tests/m7c3_direct_lan_fetch_e2e.rs`
- `tests/m7e1_bitcode_sharding_e2e.rs`
- `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`
- `tests/m8b_binary_action_cache_e2e.rs`
- *(If M8c-1 added any `impl ExecutionService` test proxy before M8a starts, include it here too.)*

**Contracts (in full):**

1. `proto/many_rusts.proto`:
   ```protobuf
   message DownloadBlobRequest {
     string digest = 1;
     // Optional preferred zstd compression level for WAN downloads.
     // 0 = server default (adaptive_zstd_level); 1..=9 = requested level.
     uint32 preferred_zstd_level = 2;
   }

   message BatchDownloadBlobsRequest {
     repeated string digests = 1;
     // Optional preferred zstd compression level for WAN downloads.
     // 0 = server default (adaptive_zstd_level); 1..=9 = requested level.
     uint32 preferred_zstd_level = 2;
   }
   ```
   ```protobuf
   message PrepareActionRequest {
     // When true (or action_key is empty), skip Action Cache lookup and run only
     // FindMissingBlobs + crates.io prefetch + input session pinning.
     bool skip_action_cache = 1;
     string action_key = 2;
     optional string secondary_action_key = 3;
     bool omit_output_blobs = 4;
     string session_id = 5;
     optional GlibcVersion max_worker_glibc = 6;
     optional string bitcode_action_key = 7;
     bool is_linked_binary = 8;
     repeated string digests = 9;
     repeated CratesIoHint crates_io_hints = 10;
   }

   message PrepareActionResponse {
     bool hit = 1;
     optional ActionResult result = 2;
     repeated InlineBlob inline_blobs = 3;
     repeated string missing_digests = 4;
     uint64 ac_lookup_ms = 5;
     uint64 find_missing_ms = 6;
   }
   ```
   In `service ExecutionService`:
   ```protobuf
   rpc PrepareAction(PrepareActionRequest) returns (PrepareActionResponse);
   ```

2. `src/config.rs`:
   - `WorkerConfig` default: `job_timeout_secs: 600` (was `300`).
   - `ClientConfig` additive fields (`#[serde(default)]`):
     ```rust
     pub wan_rtt_threshold_ms: u64, // default: 10 (0 = always use wan_zstd_level when > 0)
     pub wan_zstd_level: u32,       // default: 5  (0 = disabled; valid range: 0..=9)
     ```
   - Inside `Config::load_with_env` (where both env overrides at `L350–411` and `anyhow::ensure!` validation at `L421–468` live):
     - Parse `MANY_RUSTS_CLIENT_WAN_RTT_THRESHOLD_MS` (`u64`) and `MANY_RUSTS_CLIENT_WAN_ZSTD_LEVEL` (`u32`).
     - Validate `anyhow::ensure!(config.client.wan_zstd_level <= 9, "client.wan_zstd_level must be in 0..=9, got {}", config.client.wan_zstd_level);`.

3. `src/client/trace.rs`:
   - Add `pub ac_lookup_ms: u64` to `RemoteTraceStats` (struct already has `#[serde(default)]`) and merge it in `RemoteTraceStats::merge_from` via `saturating_add`.
   - Add `#[serde(default)] pub ac_lookup_ms: u64` to `TraceRecord` right before `pub find_missing_ms: u64`.
   - Initialize `ac_lookup_ms: 0` in `TraceSession::start` and saturate-add `stats.ac_lookup_ms` in `TraceSession::merge_remote_stats`.

4. `scripts/bench_diagnose.py`:
   - Insert `"ac_lookup_ms"` into `TRACE_RECORD_FIELDS` right before `"find_missing_ms"` (28 → 29 fields).
   - Insert `"ac_lookup_ms"` into `PHASE_FIELDS` right before `"find_missing_ms"`.
   - Update `_make_record` to include `"ac_lookup_ms": 0` in the exact field order of `TRACE_RECORD_FIELDS`, and update `test_trace_record_schema_has_exact_28_fields` → `test_trace_record_schema_has_exact_29_fields`.

**Steps:**
1. Update `proto/many_rusts.proto` with the exact messages and RPC above.
2. Update `src/config.rs` (`job_timeout_secs: 600`, `wan_rtt_threshold_ms: 10`, `wan_zstd_level: 5`, env parsing & `anyhow::ensure!` validation in `Config::load_with_env`).
3. Update `src/client/trace.rs` and its 4 test struct literals (`L504`, `L560`, `L573`, `L589`) for `ac_lookup_ms`.
4. Update `scripts/bench_diagnose.py` for `ac_lookup_ms` (keeping existing phase budget math intact when `ac_lookup_ms == 0`, and adding a self-test covering both `ac_lookup_ms > 0` and legacy pre-M8a records omitting `ac_lookup_ms`).
5. Add `preferred_zstd_level: 0` to all **38** `DownloadBlobRequest` literals and all **9** `BatchDownloadBlobsRequest` literals across `src/` and `tests/`.
6. Add `async fn prepare_action(...)` to all **31** `impl ExecutionService` types:
   - On all 9 `ProxyExecutionService` structs in `tests/` (`m6b1`, `m6b2`, `m6c`, `m6d1`, `m6d2`, `m7a`, `m7c3`, `m7e2`, `m8b`): forward via `let req = request.into_inner(); let resp = self.client().prepare_action(req.clone()).await?;`.
     - On the 6 proxies that record `inline_blobs` in `get_action_result` (`m6b1`, `m6c`, `m6d1`, `m6d2`, `m7e2`, `m8b`), mirror the exact same `inlined_output_digests` recording for `resp.get_ref().inline_blobs`.
     - On `tests/m8b_binary_action_cache_e2e.rs`'s `ProxyExecutionService`, when `!req.skip_action_cache && !req.action_key.is_empty()`, also push `RecordedGetActionResult { is_linked_binary: req.is_linked_binary, hit: resp.get_ref().hit }` into `self.recorded_get_action_results`.
   - Update `tests/m8b_binary_action_cache_e2e.rs` at `L1912–1916` and `L2326–2330` (moving `let execs2 = ...` immediately above the `gar` assertion at both sites) so they accept AC lookup via either `gar` (`GetActionResult`/`PrepareAction`) OR the 1-RTT `Execute` fast path (`execs2.iter().any(|r| r.crate_name.as_deref() == Some("app_bin"))`, which happens once `PrewarmSysroot` marks the base sysroot in `known_remote_digests`; `assigned2.is_empty()` / `app_assign` and `action_cache_hits`/`misses` already prove the AC hit/miss!).
   - On all **19** test mocks in `src/client/daemon.rs` (including the 3 path-qualified mocks at `L8949`, `L9458`, `L17524`), `src/client/wrap.rs` (`LegacyCoordExec`), `tests/m7c1_streaming_cas_e2e.rs` (`StagedMockExec`), and temporarily on `ExecutionServiceImpl` in `src/coordinator/service.rs`: return `Err(Status::unimplemented("PrepareAction not implemented"))`. (Phase 8a.2 implements `ExecutionServiceImpl::prepare_action` in full.)

**Tests:**
- `src/config.rs`:
  - `config_defaults_and_role_partitioning`: assert `cfg.worker.job_timeout_secs == 600`, `cfg.client.wan_rtt_threshold_ms == 10`, `cfg.client.wan_zstd_level == 5`.
  - `client_wan_zstd_env_overrides_and_validation`: verify `MANY_RUSTS_CLIENT_WAN_RTT_THRESHOLD_MS=0`, `MANY_RUSTS_CLIENT_WAN_ZSTD_LEVEL=6` succeed, `wan_zstd_level=0` succeeds, and `wan_zstd_level=10` fails validation.
- `src/client/trace.rs`:
  - `trace_record_deserializes_legacy_json_without_ac_lookup_ms`: deserialize a JSON line omitting `ac_lookup_ms` and assert `rec.ac_lookup_ms == 0`.
  - `trace_session_merges_ac_lookup_ms`: merge `RemoteTraceStats { ac_lookup_ms: 42, find_missing_ms: 15, .. }` and assert serialized JSON contains `"ac_lookup_ms":42` and `"find_missing_ms":15`.
- `scripts/bench_diagnose.py`:
  - `test_trace_record_schema_has_exact_29_fields`
  - `test_ac_lookup_ms_budget_and_legacy_trace_compat`

**Done when:**
- `python3 scripts/bench_diagnose.py self-test` passes locally.
- Remote build (`precision-5770-vm`): `cargo test --lib config::tests`, `cargo test --lib client::trace::tests`, and `cargo check --all-targets` pass with 0 warnings.

**Commit:** `feat(m8a): add PrepareAction/zstd proto, trace ac_lookup_ms, and 600s worker timeout`

---

## Phase 8a.2 — Coordinator `PrepareAction`, Level-Aware `HotChunkCache` & Server/Worker WAN Zstd

**Goal:** Implement `ExecutionServiceImpl::prepare_action` with server-side AC short-circuiting and timing, upgrade `HotChunkCache` to track `zstd_level`, and honor `preferred_zstd_level` across Coordinator `DownloadBlob`/`BatchDownloadBlobs` and Worker `DirectCasServiceImpl::download_blob`.

**Edit:**
- `src/cas.rs`
- `src/coordinator/service.rs`
- `src/worker/runner.rs`

**Contracts (in full):**

1. `src/cas.rs`:
   ```rust
   pub const MAX_PREFERRED_ZSTD_LEVEL: i32 = 9;

   /// Resolve the effective zstd compression level for a download stream.
   /// `preferred_zstd_level == 0` preserves legacy `adaptive_zstd_level(total_size)`.
   /// Non-zero values are clamped to `1..=MAX_PREFERRED_ZSTD_LEVEL`.
   pub fn resolve_download_zstd_level(total_size: u64, preferred_zstd_level: u32) -> i32 {
       if preferred_zstd_level == 0 {
           adaptive_zstd_level(total_size)
       } else {
           i32::try_from(preferred_zstd_level)
               .unwrap_or(MAX_PREFERRED_ZSTD_LEVEL)
               .clamp(1, MAX_PREFERRED_ZSTD_LEVEL)
       }
   }
   ```
   - `spawn_stream_encode_file_chunks_with_level`: same signature as `spawn_stream_encode_file_chunks` plus `zstd_level: Option<i32>` right before `chunk_tx`. `spawn_stream_encode_file_chunks` delegates with `None`. Inside the encoder task: `let level = zstd_level.unwrap_or_else(|| adaptive_zstd_level(expected_size));`.
   - `HotEntry` adds `zstd_level: i32`.
   - `HotChunkCache`:
     ```rust
     pub fn get(&self, digest: &str) -> Option<Arc<Vec<BlobChunk>>> {
         self.get_with_min_level(digest, 0)
     }

     pub fn get_with_min_level(
         &self,
         digest: &str,
         min_zstd_level: i32,
     ) -> Option<Arc<Vec<BlobChunk>>>
     ```
     - Returns `Some(chunks)` (and updates LRU + increments `hits`) only if entry exists AND `entry.zstd_level >= min_zstd_level`. Otherwise increments `misses` and returns `None`.
     ```rust
     pub fn insert(&self, digest: String, chunks: Arc<Vec<BlobChunk>>) {
         self.insert_with_level(digest, chunks, ZSTD_LEVEL_DEFAULT);
     }

     pub fn insert_with_level(
         &self,
         digest: String,
         chunks: Arc<Vec<BlobChunk>>,
         zstd_level: i32,
     )
     ```
     - If `digest` is already cached with `old_entry.zstd_level > zstd_level`, do **not** downgrade (keep the better-compressed entry and return). Otherwise replace/insert with `zstd_level` and enforce `max_bytes` LRU eviction as before.

2. `src/coordinator/service.rs`:
   - Extract shared helper from `CasServiceImpl::find_missing_blobs`:
     ```rust
     async fn find_missing_and_pin_blobs(
         state: &CoordinatorState,
         digests: Vec<String>,
         crates_io_hints: &[CratesIoHint],
         session_id: &str,
     ) -> Vec<String>
     ```
     Both `CasServiceImpl::find_missing_blobs` and `ExecutionServiceImpl::prepare_action` call this helper.
   - `ExecutionServiceImpl::prepare_action`:
     1. `let mut ac_lookup_ms: u64 = 0;`
     2. If `!req.skip_action_cache && !req.action_key.is_empty()`:
        - `let ac_started = Instant::now();`
        - Call `lookup_action_cache_entry(&self.state, &req.action_key, req.secondary_action_key.as_deref(), req.bitcode_action_key.as_deref(), req.omit_output_blobs, req.max_worker_glibc.as_ref(), req.is_linked_binary).await`.
        - `ac_lookup_ms = ac_started.elapsed().as_millis() as u64;`
        - On `Ok(Some((result, inline_blobs)))`:
          - Pin output digests for `req.session_id` (if non-empty) via `self.state.pin_digests_for_session(&req.session_id, result.outputs.iter().map(|o| o.digest.as_str()))`.
          - Return `Ok(Response::new(PrepareActionResponse { hit: true, result: Some(result), inline_blobs, missing_digests: Vec::new(), ac_lookup_ms, find_missing_ms: 0 }))`.
          - **Invariant:** On AC hit, NEVER call `find_missing_and_pin_blobs`, NEVER invoke `crates_io_fetcher`, and NEVER pin input `req.digests`.
        - On `Err(err)`: log warning and return `Status::internal(format!("action cache lookup failed: {err}"))` (matching `get_action_result` error handling).
     3. On AC miss (or `skip_action_cache || action_key.is_empty()`):
        - `let find_started = Instant::now();`
        - `let missing_digests = find_missing_and_pin_blobs(&self.state, req.digests, &req.crates_io_hints, &req.session_id).await;`
        - `let find_missing_ms = find_started.elapsed().as_millis() as u64;`
        - Return `Ok(Response::new(PrepareActionResponse { hit: false, result: None, inline_blobs: Vec::new(), missing_digests, ac_lookup_ms, find_missing_ms }))`.
   - `BlobStreamSource::Disk` adds `zstd_level: i32`.
   - `prepare_blob_stream_source(state: &CoordinatorState, digest: &str, preferred_zstd_level: u32)` (update existing direct test caller at `src/coordinator/service.rs:10295` to pass `0`):
     - On `BlobStreamSource::Live(live)`: return `Ok(Some(BlobStreamSource::Live(live)))` verbatim (never bypasses M7c-2 live relay!).
     - Once `(pin, total_size)` is pinned from CAS:
       - `let effective_level = crate::cas::resolve_download_zstd_level(total_size, preferred_zstd_level);`
       - Check `state.hot_cache.get_with_min_level(digest, effective_level)` → on `Some(chunks)` drop `pin` and return `BlobStreamSource::Hot(chunks)`.
       - Otherwise return `BlobStreamSource::Disk { path, total_size, pin, zstd_level: effective_level }`.
   - `stream_blob_source`:
     - In `BlobStreamSource::Disk { path, total_size, pin, zstd_level }`: call `spawn_stream_encode_file_chunks_with_level(..., Some(zstd_level), chunk_tx)` and insert into `state.hot_cache.insert_with_level(digest, Arc::new(acc), zstd_level)`.
   - `download_blob` & `batch_download_blobs`: pass `req.preferred_zstd_level` into `prepare_blob_stream_source`.
   - `ActiveBlobUpload::commit`: call `hot_cache.insert_with_level(self.expected_digest.clone(), Arc::new(chunks), crate::cas::adaptive_zstd_level(self.expected_total_size))` (conservative tag because `BlobChunk` does not carry wire level).
   - `collect_inline_outputs_blocking` & pipelined metadata hot-cache inserts: call `insert_with_level(..., ZSTD_LEVEL_DEFAULT)`.

3. `src/worker/runner.rs`:
   - In `DirectCasServiceImpl::download_blob`: extract `let inner = request.into_inner(); let digest = inner.digest; let preferred_zstd_level = inner.preferred_zstd_level;`. Compute `let level = crate::cas::resolve_download_zstd_level(size_bytes, preferred_zstd_level);` (where `size_bytes` is the pinned size at `L510`) and call `spawn_stream_encode_file_chunks_with_level(..., Some(level), chunk_tx)`.

**Steps:**
1. Implement `resolve_download_zstd_level`, `spawn_stream_encode_file_chunks_with_level`, and level-aware `HotChunkCache` in `src/cas.rs`.
2. Extract `find_missing_and_pin_blobs` and implement `ExecutionServiceImpl::prepare_action` in `src/coordinator/service.rs`.
3. Thread `preferred_zstd_level` through `download_blob`, `batch_download_blobs`, `prepare_blob_stream_source` (including test caller `L10295`), `stream_blob_source`, and tag all `hot_cache.insert_with_level` calls accurately in `src/coordinator/service.rs`.
4. Honor `preferred_zstd_level` in `DirectCasServiceImpl::download_blob` in `src/worker/runner.rs`.

**Tests:**
- `src/cas.rs`:
  - `resolve_download_zstd_level_defaults_and_clamps`: `0` delegates to `adaptive_zstd_level`, `5` returns `5`, `99` clamps to `9`.
  - `hot_chunk_cache_min_level_hit_miss_and_no_downgrade`: insert level 1 → `get_with_min_level(_, 1)` hits, `get_with_min_level(_, 5)` misses; insert level 5 → `get_with_min_level(_, 5)` and `get_with_min_level(_, 1)` both hit; subsequent `insert_with_level(_, _, 1)` does NOT downgrade the level-5 entry.
- `src/coordinator/service.rs`:
  - `prepare_action_hit_short_circuits_find_missing_and_pins_only_outputs`: verify AC hit returns `hit == true`, `missing_digests.is_empty()`, pins output digests to `session_id`, and does NOT pin input digests.
  - `prepare_action_hit_enforces_max_cached_binary_bytes`: verify `is_linked_binary: true` with output `> max_cached_binary_bytes` returns `hit == false` and falls through to `missing_digests`.
  - `prepare_action_miss_returns_missing_digests_and_pins_present_inputs`: verify AC miss returns missing digests, pins present inputs to `session_id`, and leaves `hit == false`.
  - `download_blob_preferred_zstd_level_bypasses_lower_hot_cache_and_upgrades`: seed hot cache at level 1 for a compressible blob, download with `preferred_zstd_level: 6`, verify streamed wire bytes are smaller than level 1, decompress identically with valid blake3, and upgrade the hot cache entry so a second level-6 download hits `hot_cache`.

**Done when:**
- Remote build (`precision-5770-vm`): `cargo test --lib cas::tests`, `cargo test --lib coordinator::service::tests`, `cargo test --lib worker::runner::tests`, and `cargo clippy --all-targets -- -D warnings` pass.

**Commit:** `feat(m8a): implement PrepareAction RPC and level-aware WAN zstd streaming`

---

## Phase 8a.3 — Client 1-RTT `PrepareAction`, Coord RTT EWMA, WAN Zstd & Async Sysroot Pre-Upload

**Goal:** Wire the client daemon and `many-rusts cargo` to use 1-RTT `PrepareAction` (with `UNIMPLEMENTED` legacy fallback and `ac_lookup_ms` attribution), track Client↔Coordinator network RTT EWMA to drive `preferred_zstd_level`, and asynchronously pre-upload the base `ClientVirtualSysroot` bundle (gated on `has_sysroot_lld_worker`) pinned to the coordinator session on BwoB build start.

**Edit:**
- `src/client/daemon.rs`
- `src/client/cargo_cmd.rs`

**Contracts (in full):**

1. `DaemonRequest` / `DaemonResponse` (`src/client/daemon.rs`):
   - Add `DaemonRequest::PrewarmSysroot { coordinator_url: String, target_triple: String }`
   - Add `DaemonResponse::PrewarmSysrootAck`
   - In `handle_connection`: `DaemonRequest::PrewarmSysroot { coordinator_url, target_triple }` calls `DaemonState::spawn_sysroot_prewarm(Arc::clone(&state), coordinator_url, target_triple)` (spawning the background task without awaiting it) and immediately replies `DaemonResponse::PrewarmSysrootAck`.
   - Add `DaemonClient::prewarm_sysroot(&self, coordinator_url: &str, target_triple: &str) -> anyhow::Result<()>`.

2. `DaemonState` additions (`src/client/daemon.rs`, update all 5 struct literals at `L2267` inside `run_daemon_with_shutdown` from `ClientConfig`, and the 4 test literals at `L8072`, `L8164`, `L8330`, `L9145` initialized with `wan_rtt_threshold_ms: 10, wan_zstd_level: 5` matching `ClientConfig::default()`):
   ```rust
   prepare_action_unsupported: std::sync::Mutex<HashMap<String, u64>>,
   coordinator_rtt_ms: std::sync::Mutex<HashMap<String, f64>>,
   sysroot_prewarm_started: std::sync::Mutex<HashSet<(String, String)>>,
   wan_rtt_threshold_ms: u64,
   wan_zstd_level: u32,
   ```
   - `record_coordinator_rtt(&self, coordinator_url: &str, sample_ms: f64)`:
     - Ignore non-finite or negative values; clamp to `[0.0, 60_000.0]`.
     - EWMA with `alpha = 0.25`: if no entry exists, store `sample_ms`; else `0.75 * prev + 0.25 * sample_ms`.
   - `preferred_download_zstd_level(&self, coordinator_url: &str) -> u32`:
     ```rust
     if self.wan_zstd_level == 0 {
         return 0;
     }
     if self.wan_rtt_threshold_ms == 0 {
         return self.wan_zstd_level;
     }
     let rtt_ok = self
         .coordinator_rtt_ms
         .lock()
         .ok()
         .and_then(|m| m.get(coordinator_url).copied())
         .is_some_and(|rtt| rtt >= self.wan_rtt_threshold_ms as f64);
     if rtt_ok { self.wan_zstd_level } else { 0 }
     ```
   - Clear `prepare_action_unsupported`, `sysroot_prewarm_started` (entries matching `coordinator_url`), and `coordinator_rtt_ms` in `evict_channel`. Also clear `sysroot_prewarm_started` entries for `coordinator_url` in `evict_cas_pool` (alongside `clear_remote_digests`) and clear `coordinator_rtt_ms` in `evict_control_channel`.

3. Async base-sysroot pre-upload (`DaemonState::spawn_sysroot_prewarm(state: Arc<DaemonState>, coordinator_url: String, target_triple: String)`):
   - Return immediately if `!cfg!(target_os = "linux")` or `coordinator_url.is_empty()` or `!target_triple.contains("-linux-gnu")`.
   - Acquire `sysroot_prewarm_started` lock; if `!set.insert((coordinator_url.clone(), target_triple.clone()))`, return immediately (single-flight).
   - `tokio::spawn` background task:
     1. **Capability gate:** Check `state.resolve_cluster_host_snapshot(&coordinator_url).await.is_some_and(|s| s.capabilities.has_sysroot_lld_worker)`. If `false`, remove `(coordinator_url, target_triple)` from `sysroot_prewarm_started` and return immediately (never synthesizing/uploading a sysroot for `WorkerNativeLibc`-only, macOS-only, or offline clusters!).
     2. `let Some(base_data) = state.get_or_build_base_sysroot_data(&target_triple).await else { remove guard; return; };`
     3. `let digest = base_data.bundle.digest.clone();`
     4. If `state.is_remote_digest_known(&coordinator_url, &digest)` → done!
     5. Connect `(channel_gen, channel)` via `state.get_or_connect_channel(&coordinator_url).await` and `cas_pool` via `state.get_or_connect_cas_pool(&coordinator_url).await`.
     6. Build `lease_cas_client` from `channel`, call `let session_id = state.ensure_session_lease(&coordinator_url, channel_gen, &lease_cas_client).await;`.
     7. Call `find_missing_blobs(FindMissingBlobsRequest { digests: vec![digest.clone()], crates_io_hints: Vec::new(), session_id: session_id.clone() })`.
     8. If `missing.is_empty()`: call `state.mark_remote_digests_known(&coordinator_url, [digest])` and return.
     9. Otherwise call `upload_missing_blobs_from_paths(&state, &coordinator_url, &cas_pool, &HashMap::new(), &HashMap::new(), &missing, &session_id).await` (reuses `base_sysroot_bytes` via `get_in_memory_blob_bytes` + `in_flight_uploads` dedup!).
     10. On `Ok(_)`: `state.mark_remote_digests_known(&coordinator_url, [digest])`.
     11. On any transport/upload error: evict the failed connection (`is_transport_status` → `state.evict_channel(&coordinator_url, channel_gen).await`; `UploadError::Transport` → `state.evict_cas_pool(&coordinator_url, cas_pool.channel_gen).await`), log `tracing::debug!(...)`, and remove `(coordinator_url, target_triple)` from `sysroot_prewarm_started` so a later call can retry.

4. Trigger points:
   - `src/client/cargo_cmd.rs` (`run_cargo`):
     - Capture `host_triple` in BOTH branches (`should_amplify_jobs` — independently of `status_res` — AND the `else` branch at `L523–529`).
     - Compute `effective_target` from `extract_cargo_target(cargo_args)` → `CARGO_BUILD_TARGET` → `host_triple`.
     - If `bwob_enabled && !is_non_project_cargo_invocation(cargo_args)` and `effective_target` is `Some(t)` with `host_triple.as_deref() == Some(t.as_str()) && cfg!(target_os = "linux") && t.contains("-linux-gnu")` (native host builds ONLY — never cross-compile targets!): call `let _ = tokio::time::timeout(Duration::from_millis(200), dc.prewarm_sysroot(&config.client.coordinator_url, &t)).await;`.
   - `src/client/daemon.rs` (`DaemonRequest::ExecuteRemote` handler in `handle_connection`):
     - If `exec_req.omit_output_blobs && exec_req.target_triple == exec_req.host_triple && exec_req.client_glibc.is_some()` and `state.cached_usable_cluster_snapshot(&coordinator_url).is_some_and(|s| s.capabilities.has_sysroot_lld_worker)`: call `DaemonState::spawn_sysroot_prewarm(Arc::clone(&state), coordinator_url.clone(), exec_req.target_triple.clone())`.

5. 1-RTT `PrepareAction` & `ac_lookup_ms` attribution in `execute_remote_pipeline` (`src/client/daemon.rs`):
   - Call `state.preferred_download_zstd_level(coordinator_url)` directly at each download call site (`PrepareAction` hit, legacy `GetActionResult` hit, `L4120`, `L4244`) so RTT samples are fresh and no unused local variable exists.
   - **1-RTT `Execute` Action Cache hit timing (`src/client/daemon.rs:4193`):** When `non_inlined_digests.is_empty()` takes the 1-RTT `Execute` fast path (most Warm AC crates and prewarmed `bin` links) and `ExecuteEvent::Completed` arrives with `is_ac_hit == true`, record `stats.ac_lookup_ms = stats.ac_lookup_ms.saturating_add(exec_submit_started.elapsed().as_millis() as u64);` immediately before `dl_started = Instant::now()` (strictly non-overlapping with `download_ms`, `queue_wait_ms == 0`, `remote_exec_ms == 0`), so 1-RTT AC lookup RTT is attributed to `ac_lookup_ms` instead of `other_ms`.
   - When `!non_inlined_digests.is_empty()`:
     - Precompute once before the fast/legacy branch:
       ```rust
       let non_inlined_set: HashSet<&str> = non_inlined_digests.iter().map(String::as_str).collect();
       let find_hints: Vec<CratesIoHint> = req
           .crates_io_hints
           .iter()
           .filter(|h| non_inlined_set.contains(h.bundle_digest.as_str()))
           .cloned()
           .collect();
       let secondary_action_key = crate::action_key::compute_sharded_action_key(&req);
       let bitcode_action_key = crate::action_key::compute_bitcode_sharded_action_key(&req);
       let is_linked_binary = crate::action_key::request_is_linked_binary(&req);
       let ac_max_worker_glibc = if req.link_mode == crate::proto::LinkMode::WorkerNativeLibc as i32 {
           req.max_worker_glibc
       } else {
           None
       };
       ```
     - Track `let mut prepare_missing: Option<Vec<String>> = None;` and `let mut ac_already_checked = false;`.
     - **Fast path (`!req.no_cache && !state.is_prepare_action_unsupported(coordinator_url, channel_gen)`):**
       - `let prep_started = Instant::now();`
       - Call `exec_client.prepare_action(PrepareActionRequest { skip_action_cache: false, action_key: action_key.to_string(), secondary_action_key: secondary_action_key.clone(), omit_output_blobs: req.omit_output_blobs, session_id: session_id.clone(), max_worker_glibc: ac_max_worker_glibc, bitcode_action_key: bitcode_action_key.clone(), is_linked_binary, digests: non_inlined_digests.clone(), crates_io_hints: find_hints.clone() })`.
       - `let prep_elapsed_f64 = prep_started.elapsed().as_secs_f64() * 1000.0;`
       - `let prep_elapsed_ms = prep_started.elapsed().as_millis() as u64;`
       - On `Err(status)` with `status.code() == Code::Unimplemented`:
         - Call `state.mark_prepare_action_unsupported(coordinator_url, channel_gen)`.
         - Leave `ac_already_checked = false` and `prepare_missing = None` (falls through cleanly to legacy `GetActionResult` → `FindMissingBlobs`).
       - On `Err(status)` (other): evict channel if transport error, return `RemotePipelineOutcome::Fallback`.
       - On `Ok(resp)`:
         - `let resp = resp.into_inner();`
         - Feed **network-only RTT** into EWMA: `let server_ms = resp.ac_lookup_ms.saturating_add(resp.find_missing_ms) as f64; state.record_coordinator_rtt(coordinator_url, (prep_elapsed_f64 - server_ms).max(0.0));`.
         - Set `ac_already_checked = true;`.
         - **Strictly split on `resp.hit`:**
           - **If `resp.hit`:**
             - Always attribute wall time to `ac_lookup_ms` (NEVER `find_missing_ms`): `stats.ac_lookup_ms = stats.ac_lookup_ms.saturating_add(prep_elapsed_ms);`.
             - If `let Some(result) = resp.result` and `result.exit_code == 0 && linked_glibc_compatible_for_request(&req, &result)`:
               - Verify inline blobs, call `download_outputs_for_pipeline(..., state.preferred_download_zstd_level(coordinator_url))`, mark outputs known, return `Completed`.
               - On `OutputDownloadError::NotFound(digest)`: forget digest and fall through with `prepare_missing = None` (so legacy `FindMissingBlobs` runs before upload/Execute!).
             - On **any** incompatible hit (`result.is_none()`, `exit_code != 0`, or `!linked_glibc_compatible_for_request`): leave `prepare_missing = None` (NEVER consume empty `resp.missing_digests` from a short-circuited hit!) so it falls through to `small_sources` + legacy `FindMissingBlobs` + upload + `Execute`.
           - **Else (`!resp.hit`):**
             - Attribute timing with **zero double-counting**:
               ```rust
               let ac_part = resp.ac_lookup_ms.min(prep_elapsed_ms);
               let find_part = prep_elapsed_ms.saturating_sub(ac_part);
               stats.ac_lookup_ms = stats.ac_lookup_ms.saturating_add(ac_part);
               stats.find_missing_ms = stats.find_missing_ms.saturating_add(find_part);
               ```
             - Set `prepare_missing = Some(resp.missing_digests);` (skips legacy `FindMissingBlobs`!).
     - **Legacy AC lookup (`if !req.no_cache && !ac_already_checked`):**
       - Time `GetActionResult` with `ac_started`, feed `state.record_coordinator_rtt(coordinator_url, ac_started.elapsed().as_secs_f64() * 1000.0)` on `Ok`, add `ac_started.elapsed().as_millis() as u64` to `stats.ac_lookup_ms`, and pass `state.preferred_download_zstd_level(coordinator_url)` to `download_outputs_for_pipeline`.
     - **Read `small_sources` inline inputs** (only reached on AC miss / fallback!).
     - **Resolve `missing`:**
       - `let missing = if let Some(m) = prepare_missing { m } else { ... legacy find_missing_blobs ... };`
       - In legacy `find_missing_blobs`: capture `let had_find_hints = !find_hints.is_empty();` BEFORE moving `find_hints` into `FindMissingBlobsRequest`, and feed `record_coordinator_rtt` ONLY when `!had_find_hints` (so server-side `crates.io` HTTP latency never poisons LAN RTT!).
     - Continue identically with `find_missing_stub_inputs` → `req.crates_io_hints.retain(...)` → `mark_remote_digests_known` → `upload_missing_blobs_from_paths`.

6. Feed `record_coordinator_rtt` (using `elapsed().as_secs_f64() * 1000.0`) at:
   - `GetClusterStatus` (`L3039`, `L3294` — start timer **after** `get_or_connect_control_channel`!)
   - `RenewSessionLease` (`L1728`)
   - `PrepareAction` (net RTT = `(elapsed - server_ms).max(0.0)`)
   - Legacy `GetActionResult`
   - Legacy `FindMissingBlobs` (only when `find_hints.is_empty()`)

7. Download `preferred_zstd_level` plumbing across ALL call sites in `src/client/daemon.rs`:
   - Add `preferred_zstd_level: u32` parameter to ALL of:
     - `open_download_blob_stream`
     - `download_verified_blob(..., preferred_zstd_level: u32)` (4 args, forwarding to `download_verified_blob_with_options`; pass `preferred_zstd_level` at `L4120` and `L5477`)
     - `download_verified_blob_with_options(..., preferred_zstd_level: u32)`
     - `download_verified_blob_to_file(..., preferred_zstd_level: u32)` (6 args, forwarding to `download_verified_blob_to_file_with_options`; pass `preferred_zstd_level` at `L6104` and `L6515`, and `0` at test sites `L16244, 16264, 16275`)
     - `download_verified_blob_to_file_with_options(..., preferred_zstd_level: u32)` (add `#[allow(clippy::too_many_arguments)]` since it goes from 7 → 8 args!)
     - `download_action_outputs` (pass `preferred_zstd_level` to both direct worker fetch `L5467` and coordinator fallback `L5477` — LAN RTT `< 10ms` yields `0`, WAN/explicit override exercises `DirectCasServiceImpl`!)
     - `download_action_outputs_staged` (add `#[allow(clippy::too_many_arguments)]` since it goes from 7 → 8 args; pass `preferred_zstd_level` to both direct `L6092` and coordinator `L6104`)
     - `download_outputs_for_pipeline`
     - `hydrate_targets_via_cas` (sets `BatchDownloadBlobsRequest.preferred_zstd_level` at `L6199` and passes to `download_verified_blob_to_file` at `L6515`)
   - Update ALL callers:
     - `execute_remote_pipeline` (AC hit, `Execute` completed, pipelined metadata fallback `L4120`): pass `state.preferred_download_zstd_level(coordinator_url)`
     - `execute_shards_pipeline` (`L4721`, calling `download_action_outputs`): pass `state.preferred_download_zstd_level(coordinator_url)`
     - `DaemonRequest::HydrateStubs` handler: pass `state.preferred_download_zstd_level(&coordinator_url)`
     - `DaemonClient::hydrate_stubs_direct` (`L7208`, no `DaemonState`): pass `0`
     - All 10 existing unit-test call sites in `src/client/daemon.rs` (`L8011, 8025, 8043, 16244, 16264, 16275, 16838, 16881, 16909, 16926`): pass `0`.

**Steps:**
1. Add `PrewarmSysroot` IPC variant + handler + `DaemonClient::prewarm_sysroot` + `DaemonState` fields/helpers (`record_coordinator_rtt`, `preferred_download_zstd_level`, `is_prepare_action_unsupported` / `mark_prepare_action_unsupported`, `spawn_sysroot_prewarm` gated on `has_sysroot_lld_worker`).
2. Wire `run_daemon_with_shutdown` to pass `config.client.wan_rtt_threshold_ms` and `config.client.wan_zstd_level` into `DaemonState` (and update all 4 test `DaemonState` literals).
3. Thread `preferred_zstd_level: u32` into all client download paths (`open_download_blob_stream`, `download_verified_blob*`, `download_action_outputs*`, `download_outputs_for_pipeline`, `execute_shards_pipeline`, `hydrate_targets_via_cas`, `hydrate_stubs_direct`), adding `#[allow(clippy::too_many_arguments)]` on the two 8-arg helpers.
4. Implement 1-RTT `PrepareAction` + strict `resp.hit` branching + `UNIMPLEMENTED` fallback + `ac_lookup_ms` timing in `execute_remote_pipeline`, and record `record_coordinator_rtt` on unary coordinator RPCs.
5. Trigger `dc.prewarm_sysroot` from `src/client/cargo_cmd.rs` and `DaemonState::spawn_sysroot_prewarm` from `ExecuteRemote` in `src/client/daemon.rs`.

**Tests:**
- `src/client/daemon.rs`:
  - `coordinator_rtt_ewma_and_preferred_zstd_level`: verify EWMA convergence, threshold gating (`< 10ms → 0`, `>= 10ms → 5`), `wan_rtt_threshold_ms == 0` always-on override, and `wan_zstd_level == 0` disable.
  - `execute_remote_pipeline_uses_prepare_action_1rtt_on_miss_and_hit`: mock `ExecutionService` counting RPCs; verify on cold miss `PrepareAction` is called once, `GetActionResult` and `FindMissingBlobs` are called **0** times, and `stats.ac_lookup_ms + stats.find_missing_ms` matches elapsed; verify on AC hit `PrepareAction` returns cached result with `stats.ac_lookup_ms` populated and `stats.find_missing_ms == 0`.
  - `execute_remote_pipeline_incompatible_prepare_hit_falls_through_to_find_missing`: mock `PrepareAction` returning `hit: true` with incompatible `linked_glibc` and empty `missing_digests`; verify client does NOT mark inputs known and DOES call `FindMissingBlobs` before `Execute`.
  - `execute_remote_pipeline_falls_back_on_prepare_action_unimplemented`: mock returning `Code::Unimplemented` for `PrepareAction`; verify first call falls back to `GetActionResult` + `FindMissingBlobs` and caches `prepare_action_unsupported`, so a second call skips `PrepareAction` entirely (call count remains `1`).
  - `execute_remote_pipeline_sends_preferred_zstd_level_when_wan_rtt_exceeds_threshold`: seed `coordinator_rtt_ms` above threshold, verify mock `CasService::download_blob` receives `preferred_zstd_level == 5`.

**Done when:**
- Remote build (`precision-5770-vm`): `cargo test --lib client::daemon::tests`, `cargo test --lib client::cargo_cmd::tests`, and `cargo clippy --all-targets -- -D warnings` pass.

**Commit:** `feat(m8a): add 1-RTT PrepareAction, WAN zstd hint, and async sysroot pre-upload`

---

## Phase 8a.4 — End-to-End Verification (`tests/m8a_wan_latency_and_prewarm_e2e.rs`)

**Goal:** Add an end-to-end test suite exercising real `many-rusts` coordinator, worker, daemon, and `cargo` processes across all M8a guarantees (1-RTT `PrepareAction` cold/warm, legacy `UNIMPLEMENTED` fallback, async base-sysroot pre-upload + session pinning, WAN `preferred_zstd_level` download + `HotChunkCache` upgrade, and `ac_lookup_ms` JSONL trace + `bench_diagnose.py` parsing).

**Edit:**
- `tests/m8a_wan_latency_and_prewarm_e2e.rs` (new)

**Tests (all in `tests/m8a_wan_latency_and_prewarm_e2e.rs`):**
1. `m8a_prepare_action_cold_and_warm_rpc_counts_and_trace`:
   - Start coordinator + worker + counting `ProxyExecutionService`/`ProxyCasService` that records per-RPC counts (`prepare_action`, `get_action_result`, `find_missing_blobs`, `upload_blob`) and records `preferred_zstd_level` on `download_blob`.
   - Fixture workspace (lib + bin) includes a `> 64 KiB` non-inlined source/asset file (via `include_bytes!`) so `non_inlined_digests` is guaranteed non-empty!
   - Run Cold run #1 with `ClientTestEnv` #1 + `MANY_RUSTS_TRACE_FILE`, then run Warm AC run #2 with a **fresh** `ClientTestEnv` #2 (fresh daemon, clean `target2/`) so `known_remote_digests` starts empty and Warm AC exercises `PrepareAction` hit directly!
   - Record the digest sets passed to `PrepareAction` and `FindMissingBlobs` in the proxy; assert Cold run #1 calls `PrepareAction >= 1`, calls `GetActionResult == 0`, and for the fixture's `> 64 KiB` non-inlined asset digest (`asset_digest`), `prepare_action_digests.contains(&asset_digest)` and `!find_missing_digests.contains(&asset_digest)` (and zero non-sysroot digests checked via `PrepareAction` are ever re-sent to `FindMissingBlobs` — staying 100% deterministic even if `PrewarmSysroot` concurrently checks `base_sysroot_digest`).
   - Assert Warm AC run #2 hits AC via `PrepareAction`, `ac_lookup_ms` is present in every trace record, and running `python3 scripts/bench_diagnose.py analyze --trace <trace>` succeeds with exit code `0`.
2. `m8a_legacy_coordinator_unimplemented_prepare_action_fallback`:
   - Same `> 64 KiB` asset in `lib` (serial `lib` → `bin` chain); proxy intercepts `PrepareAction` and returns `Status::unimplemented("legacy coordinator")`, forwarding all other RPCs to the real coordinator.
   - Run a real `many-rusts cargo build` (cold in `target1/` + warm AC in `target2/`, reusing the **same** `ClientTestEnv` / daemon channel across both runs) and assert build succeeds cleanly, `PrepareAction` is attempted strictly once (`== 1`) across the channel lifetime, and subsequent invocations go directly to `GetActionResult` + `FindMissingBlobs`.
3. `m8a_async_sysroot_prewarm_uploads_base_bundle_before_final_link`:
   - Guarded for Linux glibc hosts (`if !cfg!(target_os = "linux") { return; }`; skips cleanly if local base sysroot probe is unavailable).
   - Start coordinator + sysroot-lld worker + daemon; trigger `PrewarmSysroot` (and verify via `many-rusts cargo check`).
   - Assert the client's base `ClientVirtualSysroot` digest becomes present and session-pinned in Coordinator CAS before any `bin` link runs, and that `cargo check` completes cleanly without blocking on upload.
4. `m8a_wan_preferred_zstd_level_compresses_downloads_and_upgrades_hot_cache`:
   - Fixture `bin` (built with `--release` so size stays `<= hot_cache_max_bytes / 4` and `> MAX_INLINE_OUTPUT_FILE_BYTES = 256 KiB`) embeds `~512 KiB` of structured varied repetitive data with long-distance matches spaced >16 KiB apart (checksummed and printed at runtime so it is NOT all-zeros RLE and not dead-code-eliminated, guaranteeing level-6 compressed size is strictly smaller than level-1!).
   - Configure client with `MANY_RUSTS_CLIENT_WAN_RTT_THRESHOLD_MS=0` and `MANY_RUSTS_CLIENT_WAN_ZSTD_LEVEL=6` via a measuring `ProxyCasService` that records `preferred_zstd_level` and total compressed `zstd_data` bytes on `DownloadBlob`.
   - After compiling the binary (so it's in Coordinator CAS), explicitly call `coord.state.hot_cache.remove(&bin_digest)` (clearing the upload-populated level-3 entry!) before downloading once directly with `preferred_zstd_level: 1` (genuinely seeding `HotChunkCache` at level 1 and measuring baseline wire bytes).
   - Then run a fresh client Warm AC build with `wan_zstd_level=6` and assert: `preferred_zstd_level == 6` was received, `HotChunkCache` missed the level-1 entry and upgraded to level 6, the downloaded binary runs with identical output, and level-6 compressed wire bytes are strictly smaller than level-1 wire bytes.

**Done when:**
- Remote build (`precision-5770-vm`): `cargo test --test m8a_wan_latency_and_prewarm_e2e -- --nocapture`, full `cargo test` suite, and `cargo clippy --all-targets -- -D warnings` pass.
- `python3 scripts/bench_diagnose.py self-test` passes.

**Commit:** `test(m8a): add E2E suite for PrepareAction, sysroot prewarm, and WAN zstd`
