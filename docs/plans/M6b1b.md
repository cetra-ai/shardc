# Milestone 6b-1b — Core BwoB Execution, On-Demand Hydration & Isolation

## Summary

Milestone 6b-1b builds on Milestone 6b-1a's compiled and verified foundations (`src/stub.rs`, Coordinator `omit_output_blobs`, stub-aware `FileHashCache`, `InspectDepFiles` UDS RPC, and bidirectional `DagStore`) to deliver complete **Build Without the Bytes (BwoB)** client execution and unit tests (with full multi-process E2E integration tests in follow-up sub-milestone `M6b1c` right after `M6b1b` compiles and passes unit + existing E2E regression tests):
1. Strict separation of stubbed input digests from local uploadable files across `collect.rs`, `daemon.rs`, and `wrap.rs` (both daemon and direct paths, plus `ExecuteShards`), exiting non-zero with clear diagnostics on missing CAS stubs instead of attempting to upload stub bytes or invoking `rustc` against an unhydrated stub.
2. BwoB remote output omission (`omit_output_blobs = true`) with atomic `MRSTUB01` stub writing on `Completed` and `PipelinedMetadata` events while always materializing `.d` dep-info files (including oversized `.d` via CAS) and verifying `# env-dep:`, plus speculative-hedge suppression whenever any input is an unhydrated stub.
3. Unconditional pre-local on-demand hydration (`src/client/hydrate.rs`) via `BatchDownloadBlobs` (with `UNIMPLEMENTED` fallback and `mtime`-preserving atomic rename) covering `rustc`, `LocalOnly` (`build.rs`, `-C incremental`), `clippy-driver` (shifted `rustc` arg prefix), Milestone 5b pre-reservation hydration, `many-rusts-rustdoc` (`cargo test` doctests and `cargo doc`), and `many-rusts hydrate [path]`.
4. Default-on BwoB in `many-rusts cargo` (opt-out via `--no-bwob` / `MANY_RUSTS_BWOB=0` / `client.bwob = false`; opt-in for direct raw `RUSTC_WRAPPER=many-rusts`), workspace-aware `<resolved_target_dir>/bwob` isolation, and `<data_dir>/client/bin/many-rusts-rustdoc` wrapper symlink with `argv[0]` dispatch and recursion-safe `MANY_RUSTS_REAL_RUSTDOC`.

## Prerequisites

- `main` at `8fd2789` (Milestone 6b-1a merged: `src/stub.rs`, `omit_output_blobs` proto + Coordinator support, `ClientConfig.bwob`, stub-aware `FileHashCache::inspect_dep_file`, `InspectDepFiles` RPC, bidirectional `DagStore`).
- All builds, `cargo clippy`, and `cargo test` commands run remotely on `precision-5770-vm` (never locally on `ragnarok`).

## Read first

- `docs/DESIGN_BWOB.md` §3.2.B, §3.3, §4, §5.1, §6 (`Milestone 6b-1`).
- `src/stub.rs` (`STUB_FILE_LEN`, `StubArtifactKind`, `StubMetadata`, `is_stub_eligible_output`, `read_stub_file`, `write_stub_atomic`, `hydrate_stub_atomic`).
- `src/config.rs` (`ClientConfig.bwob`, `Config::resolved_bwob`, `Config::client_bin_dir`).
- `src/cli.rs` (`Invocation`, `Cli`, `Command`, `parse_invocation`).
- `src/main.rs` (`run`).
- `src/client/cargo_cmd.rs` (`run_cargo`, `cargo_args_specify_jobs`, `extract_cargo_target`).
- `src/client/cache.rs` (`DepFileInfo`, `inspect_dep_file_uncached`).
- `src/client/dag.rs` (`DagStore`, `ResolvedDepFile`, `ResolvedDeps::has_stub_inputs`, `load_rmeta_pair`, `load_rlib_pair`).
- `src/client/collect.rs` (`CollectedCargoInputs`, `collect_cargo_inputs_with_mode`, `collect_cargo_inputs_with_daemon_mode`).
- `src/client/daemon.rs` (`DaemonRequest`, `DaemonResponse`, `PipelinedMetadataDelivery`, `RemoteDaemonOutcome`, `ClientShardsEvent`, `execute_remote_pipeline`, `run_execute_shards_uds`, `download_action_outputs`).
- `src/client/wrap.rs` (`run_wrap_inner`, `run_local_with_dag`, `handle_pipelined_metadata`, `try_finalize_remote`, `materialize_remote_outputs`, `try_client_assembler_sharding`, `try_remote_execute`).

## What it is, and what it is not

**What it is:**
- Complete Milestone 6b-1 BwoB implementation and unit tests across `many-rusts cargo`, `RUSTC_WRAPPER=many-rusts`, `many-rusts-rustdoc`, and `many-rusts hydrate`.
- Zero intermediate `.rlib`/`.rmeta` downloads across multi-crate builds, transparent pre-local hydration with preserved `mtime` (preventing Cargo cascading rebuilds), `cargo check` / `cargo clippy` / `cargo doc` / doctest compatibility, stub-input hedge safety, and 100% Action Cache sharing with non-BwoB clients.
- Hermetic `MANY_RUSTS_BWOB=0` opt-out in pre-BwoB E2E test helpers (`tests/m2b..m6a1`) that specifically verify non-BwoB `target/release/` layouts, preserving full non-BwoB regression coverage.

**What it is not (deferred to later milestones):**
- Multi-process BwoB E2E test suite (`tests/m6b1_bwob_e2e.rs`, immediate follow-up `M6b1c`).
- Coordinator session CAS leases (`RenewSessionLease`/`ReleaseSessionLease`), single-pass batch stale-stub deletion, `4 MiB` stub-byte local overflow gate, `prefer_remote_queue`, and thin-client `CARGO_BUILD_JOBS` (Milestone 6b-2).
- Remote `proc-macro` compilation and remote binary linking (Milestones 6c, 6d-1, 6d-2).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| `DESIGN_BWOB` §3.2.B, §5.1 | BwoB enabled by default in `many-rusts cargo` with automatic `<resolved_target_dir>/bwob` isolation and `<data_dir>/client/bin/many-rusts-rustdoc` wrapper; opt-out via `--no-bwob` / `MANY_RUSTS_BWOB=0` / `client.bwob = false`; opt-in for direct raw `RUSTC_WRAPPER=many-rusts`. |
| `DESIGN_BWOB` §3.2.B | Strict separation of stubbed input digests from uploadable files; never upload stub bytes; exit non-zero with clear missing-stub diagnostic rather than running `rustc`/`rustdoc` on an unhydrated stub; suppress speculative local hedging whenever any input is a stub. |
| `DESIGN_BWOB` §3.2.B | Unconditional pre-local hydration via `BatchDownloadBlobs` (preserving stub `mtime`): direct `--extern`s verbatim (plus companion `.rmeta` on linking runs for `-Z embed-metadata=no`), transitive `-L` closure by invocation kind (linking vs non-linking), complete-closure `-L` scan fallback guard, covering `rustc`, `LocalOnly`, `clippy-driver` (shifted prefix), Milestone 5b pre-reservation, and `rustdoc`. |
| `DESIGN_BWOB` §3.2.B | `many-rusts-rustdoc` dispatches on `argv[0]` basename *before* `MANY_RUSTS_WRAPPER_MODE` and `Cli::try_parse_from`, preserves pre-existing non-wrapper `RUSTDOC` in `MANY_RUSTS_REAL_RUSTDOC`, and otherwise resolves `rustdoc` via `PATH` at invocation time (preserving `cargo +toolchain`, `RUSTUP_TOOLCHAIN`, `rust-toolchain.toml`). |

## Versions

Zero new crate dependencies (`Cargo.toml` and `Cargo.lock` unchanged).

## Phase Dependency Graph

```text
Wave 1:   6b1b.1 (collect.rs + daemon.rs + wrap.rs stub-safe stubs/HydrateStubs)  ||  6b1b.2 (cargo_cmd.rs BwoB isolation + rustdoc symlink + pre-BwoB test opt-out)  [PARALLEL]
            │                                                                            │
            └───────────────────────────────┬────────────────────────────────────────────┘
                                            ▼
Wave 2:   6b1b.3 (src/client/hydrate.rs + src/client/mod.rs — uses 6b1b.1 HydrateStubs & 6b1b.2 cargo_cmd helpers)
                                            │
                                            ▼
Wave 3:   6b1b.4 (src/cli.rs + src/main.rs + src/client/wrap.rs full BwoB wiring)
```

**Disjoint Edit lists in Wave 1:**
- **6b1b.1:** `src/client/collect.rs`, `src/client/daemon.rs`, `src/client/wrap.rs` (minimal mechanical match arms for new `RemoteDaemonOutcome::MissingStubs` and `ClientShardsEvent::MissingStubs` + passing `&collected.stub_input_paths`).
- **6b1b.2:** `src/client/cargo_cmd.rs`, `tests/m2a_cargo_e2e.rs`, `tests/m2b_daemon_cargo_e2e.rs`, `tests/m3_cluster_e2e.rs`, `tests/m4a2_sched_opt_e2e.rs`, `tests/m4a_perf_pipelining_e2e.rs`, `tests/m4b_cross_compile_e2e.rs`, `tests/m5a2_remote_rlib_sharding_e2e.rs`, `tests/m5b_client_assembler_e2e.rs`, `tests/m6a1_tree_bundles_e2e.rs`.

---

## Phase 6b1b.1 — Stub-Safe Input Separation, Daemon BwoB Output Handling & `HydrateStubs` Batch RPC

**Goal:** Strictly separate stubbed input digests from local uploadable files in `collect.rs` and `daemon.rs`, skip downloading stub-eligible outputs when `omit_output_blobs == true` in `daemon.rs`, and implement `DaemonRequest::HydrateStubs` / `hydrate_stubs_direct` using `BatchDownloadBlobs` (with `UNIMPLEMENTED` fallback to `DownloadBlob`).

**Edit:**
- `src/client/collect.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`

**Contracts:**

1. `src/client/collect.rs`:
- Add `pub stub_input_paths: HashMap<String, PathBuf>` to `CollectedCargoInputs`.
- In BOTH `collect_cargo_inputs_with_mode` and `collect_cargo_inputs_with_daemon_mode`:
  - Initialize `let mut stub_input_paths: HashMap<String, PathBuf> = HashMap::new();`.
  - When iterating `for dep in &resolved_deps.files`:
    - If `dep.is_stub`:
      - Do **NOT** read `dep.local_path` from disk, do **NOT** insert into `blob_bytes`, and do **NOT** insert into `blob_paths`.
      - Record `stub_input_paths.entry(dep.digest.clone()).or_insert_with(|| dep.local_path.clone());`.
      - Push `InputFile { canonical_path: dep.canonical_path.clone(), kind: InputKind::Regular as i32, is_executable: dep.is_executable, digest: dep.digest.clone(), symlink_target: String::new() }`.
    - Else (`!dep.is_stub`): existing behavior (insert into `blob_bytes`/`blob_paths`).
  - Before returning `CollectedCargoInputs`: remove from `stub_input_paths` any digest that is also present in `blob_bytes`, `blob_paths`, or `tree_bundle_specs` (a real local file with the same digest can be uploaded normally).

2. `src/client/daemon.rs` wire types & hydration contracts:
```rust
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HydrateTarget {
    pub path: PathBuf,
    pub stub: crate::stub::StubMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HydrateOutcome {
    Ok {
        hydrated_count: usize,
        hydrated_bytes: u64,
    },
    MissingBlobs {
        missing_digests: Vec<String>,
    },
}
```
- Add to `DaemonRequest`:
  - `ExecuteRemote`: add `#[serde(default)] stub_input_paths: HashMap<String, PathBuf>`.
  - `ExecuteShards`: add `#[serde(default)] stub_input_paths: HashMap<String, PathBuf>`.
  - New variant:
    ```rust
    HydrateStubs {
        coordinator_url: String,
        targets: Vec<HydrateTarget>,
    },
    ```
- Update `DaemonResponse` & outcome types:
  - `DaemonResponse::ExecuteRemotePipelinedMetadata`: add `#[serde(default)] is_stub: bool`.
  - `PipelinedMetadataDelivery`: add `pub size_bytes: u64` and `pub is_stub: bool`.
  - `RemoteDaemonOutcomeWire`: add:
    ```rust
    MissingStubs {
        missing_stubs: Vec<(String, PathBuf)>,
    },
    ```
  - `RemoteDaemonOutcome`: add:
    ```rust
    MissingStubs {
        missing_stubs: Vec<(String, PathBuf)>,
    },
    ```
  - `DaemonResponse`: add:
    ```rust
    ExecuteShardsMissingStubs {
        missing_stubs: Vec<(String, PathBuf)>,
    },
    HydrateStubsResult {
        outcome: HydrateOutcome,
    },
    ```
  - `ClientShardsEvent`: add:
    ```rust
    MissingStubs {
        missing_stubs: Vec<(String, PathBuf)>,
    },
    ```
- Extend `InputSource` in `src/client/daemon.rs`:
  ```rust
  enum InputSource {
      File(PathBuf),
      Bundle(TreeBundleSpec),
      Stub,
  }
  ```
  - In `collect_unique_input_sources(..., stub_input_paths: &HashMap<String, PathBuf>)`:
    - If `entry.kind == InputKind::Regular as i32` and `input_blob_paths` does not contain `&entry.digest`, check `stub_input_paths.contains_key(&entry.digest)` -> emit `InputSource::Stub` (NEVER returning `"missing local path"` error for stubs!).
  - In `classify_inline_inputs_blocking`:
    - Match `InputSource::Stub` -> ALWAYS push `digest` directly to `non_inlined_digests` (NEVER `fs::metadata`, NEVER `small_sources`!).
  - In `resolve_input_bytes_blocking`:
    - `InputSource::Stub` -> return `Err(format!("refusing to read or upload stub input digest {digest}"))` (defense-in-depth invariant!).
  - In `upload_missing_blobs_from_paths` (`src/client/daemon.rs:3184,3191`):
    - Match `InputSource::Stub` explicitly (`None` for `sources_for_stat`, `0` for `bundle_sizes`, never attempting to upload stub bytes; `find_missing_stub_inputs` rejects stubs before reaching upload).
- Helper `find_missing_stub_inputs(missing: &[String], input_blob_paths: &HashMap<String, PathBuf>, tree_bundle_specs: &HashMap<String, TreeBundleSpec>, stub_input_paths: &HashMap<String, PathBuf>) -> Vec<(String, PathBuf)>`:
  - Returns `(digest, path)` for every digest in `missing` that is in `stub_input_paths` and NOT in `input_blob_paths` and NOT in `tree_bundle_specs` (sorted/deduped by digest).
- In `execute_remote_pipeline`:
  - On `GetActionResult` lookup (`src/client/daemon.rs:2255`): set `omit_output_blobs: req.omit_output_blobs` on `GetActionResultRequest` (never hardcode `false`!).
  - After `FindMissingBlobs` returns `missing`: call `find_missing_stub_inputs(...)`; if non-empty, return `RemotePipelineOutcome::MissingStubs { missing_stubs }` immediately (NEVER uploading stubs!).
  - On `ExecuteEvent::MissingBlobs(missing)` (unconditionally on **both** attempt 0 and attempt 1!): call `find_missing_stub_inputs(...)`; if non-empty, return `RemotePipelineOutcome::MissingStubs { missing_stubs }` immediately!
  - On `GetActionResult` hit and `ExecuteEvent::Completed` (`exit_code == 0`):
    - Update `download_action_outputs` to take `omit_stub_eligible: bool` (passing `req.omit_output_blobs` in `execute_remote_pipeline`, `false` in `run_execute_shards_uds` at line `2942`, and updating existing unit-test call sites at lines `4823, 4836, 4851`):
      - Skip outputs where `omit_stub_eligible && crate::stub::is_stub_eligible_output(&output.rel_path)` (never downloading stubbed `.rlib`/`.rmeta`/`.so`/`.dylib`, while still downloading any non-inlined `.d` or other non-stub outputs!).
    - Mark ALL `result.outputs` digests (both downloaded and stubbed) in `state.mark_remote_digests_known(coordinator_url, result.outputs.iter().map(|o| o.digest.clone()))` so downstream remote crates referencing those stubs skip `FindMissingBlobs` while daemon is warm!
  - On `ExecuteEvent::PipelinedMetadata(pm)`:
    - If `req.omit_output_blobs && crate::stub::is_stub_eligible_output(&meta.rel_path)`:
      - Do NOT call `download_verified_blob`!
      - Mark `meta.digest` in `known_remote_digests`.
      - Emit `PipelinedMetadataDelivery { rel_path: meta.rel_path, digest: meta.digest, size_bytes: meta.size_bytes, is_stub: true, data: Vec::new(), json_artifact_line: pm.json_artifact_line }`.
      - In `handle_connection` (`src/client/daemon.rs:1577`), send `size_bytes: pm.size_bytes` (populate `size_bytes: meta.size_bytes` on BOTH stub and non-stub `PipelinedMetadataDelivery` branches at `daemon.rs:2549`!) and when `pm.is_stub == true`, write `DaemonResponse::ExecuteRemotePipelinedMetadata { rel_path, digest, size_bytes: pm.size_bytes, json_artifact_line, is_stub: true }` with **NO** trailing `write_binary_blobs` call (and in `DaemonClient::execute_remote_streaming`, when `is_stub == true`, skip `read_binary_blobs` and forward `PipelinedMetadataDelivery { ..., size_bytes, is_stub: true, data: Vec::new() }`)!
- In `run_execute_shards_uds`:
  - Pass `stub_input_paths` to `collect_unique_input_sources`.
  - On `ExecuteShardsEvent::MissingBlobs(missing)` (unconditionally on **both** attempt 0 and attempt 1!): call `find_missing_stub_inputs(...)`; if non-empty, send `DaemonResponse::ExecuteShardsMissingStubs { missing_stubs }` and return immediately!
- In `ClientShardsStream::next_event` (`src/client/daemon.rs:3618–3656`):
  - Explicitly add `DaemonResponse::ExecuteShardsMissingStubs { missing_stubs } => Ok(ClientShardsEvent::MissingStubs { missing_stubs })` BEFORE the trailing `other => bail!(...)` wildcard so `ExecuteShardsMissingStubs` is never swallowed into an `Err`!
- Batch hydration implementation in `src/client/daemon.rs`:
  - `async fn hydrate_targets_via_cas(cas_client: &CasServiceClient<Channel>, batch_unsupported: bool, targets: &[HydrateTarget]) -> Result<(HydrateOutcome, bool /* newly_detected_batch_unsupported */), OutputDownloadError>`:
    1. If `targets.is_empty()`, return `Ok((HydrateOutcome::Ok { hydrated_count: 0, hydrated_bytes: 0 }, false))`.
    2. Group `targets` by `stub.digest` into `remaining: BTreeMap<String, Vec<HydrateTarget>>` (deterministic sorted unique digests; validate each digest via `CasStore::validate_digest`, and verify all targets sharing a digest agree on `stub.size_bytes`).
    3. Try `cas_client.batch_download_blobs(BatchDownloadBlobsRequest { digests })` unless `batch_unsupported == true`:
       - Check `status.code() == Code::Unimplemented` on **BOTH** the initial `batch_download_blobs(...).await` call **AND** the first `stream.message().await` before any event is received (matching `src/worker/runner.rs:3049,3071` for tonic server-streaming RPCs!): if `UNIMPLEMENTED`, fall through to per-blob fallback and return `newly_detected_batch_unsupported = true`! For any OTHER `Err(status)` on the initial `batch_download_blobs(...).await` call, map `is_transport_status(&status)` to `Err(OutputDownloadError::Transport(status))` (so `handle_connection` evicts the pooled channel), else `Err(OutputDownloadError::Other(status.into()))`.
       - Helper to finish an active blob (`digest`, `expected_size`, `buf`, `group_targets`): verify `buf.len() as u64 == expected_size` and `blake3::hash(&buf).to_hex() == digest`, then hydrate every target in `group_targets` via `spawn_blocking` -> `hydrate_stub_atomic(&target.path, &target.stub, &buf)`. For each target where `hydrate_stub_atomic` returns `Ok(true)`, increment `hydrated_count += 1` and `hydrated_bytes += target.stub.size_bytes` (`Ok(false)` means already hydrated concurrently — do not double-count).
       - While streaming `BatchDownloadBlobEvent` (maintaining `active: Option<ActiveBlob>`):
         - `Event::NotFoundDigest(d)`:
           - If `active.is_some()`: return `Err(OutputDownloadError::Other(...))` (truncated/interleaved previous blob!).
           - Validate `d`; remove `d` from `remaining` (if not in `remaining`, return `Err(OutputDownloadError::Other(...))` for unexpected/duplicate digest); push `d` to `missing_digests`.
         - `Event::Chunk(chunk)`:
           - When `chunk.offset == 0`:
             - If `active.is_some()`: return `Err(OutputDownloadError::Other(...))` (previous blob truncated before reaching `declared_total`!).
             - Remove `chunk.digest` from `remaining` (if absent, return `Err(OutputDownloadError::Other(...))` for unexpected/duplicate digest!). Verify `chunk.total_size == expected_size`. If `expected_size > 0 && chunk.raw_len == 0`, return `Err(OutputDownloadError::Other(...))`. Create `active` with `Vec::with_capacity(expected_size.min(16 * 1024 * 1024) as usize)`.
           - Else (`chunk.offset > 0`): require `active.is_some()`, `(chunk.digest.is_empty() || chunk.digest == active.digest)` (remember `encode_blob_chunks` in `src/cas.rs:711-717` intentionally omits `digest` and `total_size` on continuation chunks!), `(chunk.total_size == 0 || chunk.total_size == active.expected_size)`, `chunk.raw_len > 0`, and `chunk.offset == active.buf.len() as u64`.
           - Decompress `chunk.zstd_data` via `decompress_chunk` (if `raw_len > 0` or non-empty `zstd_data`; for 0-byte blob with `total_size == 0`, `raw_len == 0`, empty `zstd_data` -> 0 bytes appended); verify `(active.buf.len() as u64).checked_add(raw.len() as u64) <= Some(active.expected_size)` BEFORE `active.buf.extend_from_slice(&raw)`.
           - **Immediately** when `active.buf.len() as u64 == active.expected_size`: take `active`, finish & hydrate it (this cleanly handles 0-byte blobs and avoids leaving completed blobs open across events!).
         - `None`: return `Err(OutputDownloadError::Other(...))`.
       - On stream `Err(status)`: map `is_transport_status(&status)` to `Err(OutputDownloadError::Transport(status))` (so `handle_connection` evicts the pooled channel), else `Err(OutputDownloadError::Other(status.into()))`.
       - At EOF:
         - If `active.is_some()`: return `Err(OutputDownloadError::Other(...))` (stream ended mid-blob!).
         - If `!remaining.is_empty()`: return `Err(OutputDownloadError::Other(...))` (Coordinator always emits either `Chunk` or `NotFoundDigest` for every requested digest, so an unmentioned digest at EOF means premature stream truncation — NOT CAS eviction; matching `src/worker/runner.rs:3398-3404`).
       - Per-blob fallback (when `batch_unsupported` or `UNIMPLEMENTED`): download unique digests via `download_verified_blob` (bounded concurrency `MAX_CONCURRENT_CAS_TRANSFERS`), collecting `OutputDownloadError::NotFound(d)` into `missing_digests` without aborting the batch, propagating `OutputDownloadError::Transport(status)` so the channel is evicted, and hydrating each found digest's targets via `spawn_blocking` -> `hydrate_stub_atomic` (using the same `Ok(true)` count/bytes accounting).
    4. If `!missing_digests.is_empty()`: sort & dedup `missing_digests`, return `Ok((HydrateOutcome::MissingBlobs { missing_digests }, ...))`.
    5. Else return `Ok((HydrateOutcome::Ok { hydrated_count, hydrated_bytes }, ...))`.
  - Handle `DaemonRequest::HydrateStubs { coordinator_url, targets }` in `handle_connection`: short-circuit `targets.is_empty()` before connecting; otherwise use the daemon's pooled channel + `batch_cas_unsupported` flag (recording `newly_detected_batch_unsupported` in `state.batch_cas_unsupported` when `true`, evicting channel on `OutputDownloadError::Transport`, calling `state.forget_remote_digests(&coordinator_url, missing_digests)` when `HydrateOutcome::MissingBlobs` is returned, and racing with `wait_for_uds_eof(&mut read_half)` so killed callers cancel downloads cleanly).
  - Add `pub async fn hydrate_stubs(&self, coordinator_url: &str, targets: &[HydrateTarget]) -> anyhow::Result<HydrateOutcome>` on `DaemonClient` (short-circuiting `targets.is_empty()` to `Ok(HydrateOutcome::Ok { hydrated_count: 0, hydrated_bytes: 0 })` before opening a UDS connection).
  - Add `pub async fn hydrate_stubs_direct(coordinator_url: &str, targets: &[HydrateTarget]) -> anyhow::Result<HydrateOutcome>` for direct no-daemon hydration (used by `src/client/hydrate.rs` and `many-rusts hydrate`; also short-circuiting `targets.is_empty()` before opening a gRPC channel).
- Update `DaemonClient::execute_remote_streaming` and `DaemonClient::open_execute_shards` to accept `stub_input_paths: &HashMap<String, PathBuf>` (keeping `DaemonClient::execute_remote` passing an empty map, and updating existing daemon unit-test callers/matches at `src/client/daemon.rs:5320, 5344, 5358, 5371, 5394, 5407, 5791, 5811, 5879, 6190, 6233, 7055, 7068`).

3. `src/client/wrap.rs` minimal mechanical wiring in Phase 6b1b.1 (full BwoB handling happens in Phase 6b1b.4):
- Pass `&collected.stub_input_paths` to `dc.execute_remote_streaming` (2 call sites) and `dc.open_execute_shards` (1 call site).
- Add match arms for `RemoteDaemonOutcome::MissingStubs { .. }` in `try_finalize_remote` and `ClientShardsEvent::MissingStubs { .. }` in **both** `ClientShardsEvent` match blocks of `try_client_assembler_sharding` (initial event at lines `3046–3091` AND streaming loop at lines `3244–3538`, returning a clean placeholder until Phase 6b1b.4 wires fatal missing-stub exit).

**Steps:**
1. Update `CollectedCargoInputs`, `collect_cargo_inputs_with_mode`, and `collect_cargo_inputs_with_daemon_mode` in `src/client/collect.rs`, plus unit test.
2. Update `src/client/daemon.rs` with `HydrateTarget`, `HydrateOutcome`, `InputSource::Stub`, `stub_input_paths`, `omit_output_blobs` output/pipelining handling, `ClientShardsStream::next_event` arm for `ExecuteShardsMissingStubs`, `HydrateStubs` UDS RPC, `hydrate_stubs_direct`, and unit tests.
3. Update the 3 call sites and 3 match blocks in `src/client/wrap.rs` so the workspace compiles cleanly.

**Tests:**
- `client::collect::tests::collect_separates_stub_inputs_from_uploadable_blobs` — creates a `MRSTUB01` stub `.rlib` and a real `.rlib`, runs both `collect_cargo_inputs_with_mode` and `collect_cargo_inputs_with_daemon_mode`, and asserts the stub's digest is in `input_manifest` and `stub_input_paths` and NOT in `blob_bytes` or `blob_paths`, while the real `.rlib` is in `blob_paths`/`blob_bytes` and NOT in `stub_input_paths`.
- `client::daemon::tests::stub_input_never_inlined_or_uploaded_and_missing_stub_returns_missing_stubs` — against a mock gRPC Coordinator:
  - Case A: `FindMissingBlobs` reports stub digest present -> 0 `UploadBlob` calls, `ExecuteRequest.inline_inputs` does not contain stub digest, succeeds.
  - Case B: `FindMissingBlobs` reports stub digest missing -> returns `RemoteDaemonOutcome::MissingStubs` with 0 `UploadBlob` calls (never reading or uploading stub bytes!).
- `client::daemon::tests::omit_output_blobs_skips_stub_downloads_on_completed_and_pipelined` — against a mock gRPC Coordinator returning `omit_output_blobs = true` results with `.rlib`, `.rmeta` (pipelined), and `.d` (inlined + oversized CAS `.d`), asserts 0 `DownloadBlob` calls for `.rlib`/`.rmeta`, `PipelinedMetadataDelivery.is_stub == true` with empty `data`, and oversized `.d` IS downloaded.
- `client::daemon::tests::hydrate_stubs_batch_download_fallback_and_missing_reporting` — tests `DaemonClient::hydrate_stubs` and `hydrate_stubs_direct` against:
  - `BatchDownloadBlobs` happy path (hydrates 2 small stubs + 1 multi-chunk `> CHUNK_SIZE_BYTES` [1.5 MiB] stub whose continuation chunks carry empty `digest` and `total_size == 0`, preserving `mtime` and permissions, deduplicating shared digest),
  - `BatchDownloadBlobs` returning `NOT_FOUND` for one stub (returns `HydrateOutcome::MissingBlobs` naming the missing digest),
  - Legacy Coordinator returning `UNIMPLEMENTED` on `BatchDownloadBlobs` (transparently falls back to `DownloadBlob` and hydrates cleanly!).

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::collect::tests` passes.
  - `cargo test --lib client::daemon::tests` passes.
  - `cargo test --lib client::wrap::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6b1b): add stub-safe input separation, daemon BwoB output handling, and HydrateStubs RPC`

---

## Phase 6b1b.2 — `many-rusts cargo` Default-On BwoB Isolation, `many-rusts-rustdoc` Symlink & Pre-BwoB Test Hermeticity

**Goal:** Enable BwoB by default in `many-rusts cargo` (`config.resolved_bwob(true)`), propagate `MANY_RUSTS_BWOB=1|0`, isolate `CARGO_TARGET_DIR` to `<resolved_target_dir>/bwob` when not explicitly overridden, atomically install `<data_dir>/client/bin/many-rusts-rustdoc` with recursion-safe `MANY_RUSTS_REAL_RUSTDOC`, and keep pre-BwoB E2E tests hermetic with `MANY_RUSTS_BWOB=0`.

**Edit:**
- `src/client/cargo_cmd.rs`
- `tests/m2a_cargo_e2e.rs`
- `tests/m2b_daemon_cargo_e2e.rs`
- `tests/m3_cluster_e2e.rs`
- `tests/m4a2_sched_opt_e2e.rs`
- `tests/m4a_perf_pipelining_e2e.rs`
- `tests/m4b_cross_compile_e2e.rs`
- `tests/m5a2_remote_rlib_sharding_e2e.rs`
- `tests/m5b_client_assembler_e2e.rs`
- `tests/m6a1_tree_bundles_e2e.rs`

**Contracts:**

1. `src/client/cargo_cmd.rs` public helpers (reused by `many-rusts hydrate` in Phase 6b1b.3):
```rust
/// Returns `true` when `args` (before `--`) explicitly specify `--target-dir`.
pub fn cargo_args_specify_target_dir(args: &[String]) -> bool;

/// Extracts `--manifest-path <path>` or `--manifest-path=<path>` from `args` (before `--`).
pub fn extract_cargo_manifest_path(args: &[String]) -> Option<PathBuf>;

/// Extracts a leading `+<toolchain>` selector if `args.first()` starts with `'+'` (len > 1).
pub fn extract_cargo_plus_toolchain(args: &[String]) -> Option<String>;

/// Returns `true` for invocations that do not target a Cargo project where
/// `CARGO_TARGET_DIR` should be left untouched:
/// - empty `args`, OR
/// - after skipping an optional leading `+<toolchain>` arg, the first remaining arg is
///   empty or in `"-V" | "--version" | "-h" | "--help" | "--list" | "help" | "version" |
///   "new" | "init" | "login" | "logout" | "search"`, OR
/// - any arg before `"--"` is `"-h" | "--help" | "-V" | "--version"`.
pub fn is_non_project_cargo_invocation(args: &[String]) -> bool;

/// Resolves `<target_directory>/bwob` by running `cargo [+toolchain] metadata --no-deps
/// --format-version 1 [--manifest-path <p>]` with a 5-second timeout.
/// MUST explicitly `.env_remove("RUSTC_WRAPPER").env_remove("RUSTC_WORKSPACE_WRAPPER")`
/// and set `.stdin(Stdio::null()).kill_on_drop(true)` so inherited parent wrapper env vars
/// cannot interfere with metadata probing.
/// Returns `None` outside a Cargo project or on error.
/// If `target_directory` already ends with component `"bwob"`, returns it as-is.
pub async fn resolve_cargo_bwob_target_dir(
    cwd: &Path,
    manifest_path: Option<&Path>,
    plus_toolchain: Option<&str>,
) -> Option<PathBuf>;

/// Atomically creates or updates `<bin_dir>/many-rusts-rustdoc` pointing to `self_exe`
/// (creating `bin_dir` if needed; using a unique temporary symlink in `bin_dir` +
/// `fs::rename` so concurrent `many-rusts cargo` processes never race with `EEXIST`).
pub fn ensure_rustdoc_wrapper_symlink(bin_dir: &Path, self_exe: &Path) -> anyhow::Result<PathBuf>;

/// Returns `true` if `candidate` refers to our `many-rusts-rustdoc` wrapper symlink or
/// `self_exe` (by basename `"many-rusts-rustdoc"` or matching `fs::canonicalize`).
pub fn is_rustdoc_wrapper_path(candidate: &Path, wrapper_symlink: &Path, self_exe: &Path) -> bool;
```

2. `run_cargo` behavior in `src/client/cargo_cmd.rs`:
- Compute `let bwob_enabled = config.resolved_bwob(true);`.
- Always set `cmd.env("MANY_RUSTS_BWOB", if bwob_enabled { "1" } else { "0" });` on the spawned `cargo` command (so child `rustc` / `many-rusts-rustdoc` wrapper processes unambiguously observe the effective `many-rusts cargo` BwoB setting, including default-on!).
- When `bwob_enabled`:
  1. **Target dir isolation:** If `!cargo_args_specify_target_dir(cargo_args)` && `std::env::var_os("CARGO_TARGET_DIR").filter(|s| !s.is_empty()).is_none()` && `!is_non_project_cargo_invocation(cargo_args)`:
     - Call `resolve_cargo_bwob_target_dir(cwd, extract_cargo_manifest_path(cargo_args).as_deref(), extract_cargo_plus_toolchain(cargo_args).as_deref()).await`.
     - If `Some(bwob_target_dir)`: `cmd.env("CARGO_TARGET_DIR", &bwob_target_dir);`.
  2. **`many-rusts-rustdoc` wrapper wiring:**
     - Call `ensure_rustdoc_wrapper_symlink(&config.client_bin_dir(), &exe)`:
     - On `Ok(wrapper_symlink)`:
       - Inspect pre-existing `RUSTDOC` env var (`std::env::var_os("RUSTDOC").filter(|s| !s.is_empty())`):
         - If `Some(existing)` and `!is_rustdoc_wrapper_path(Path::new(&existing), &wrapper_symlink, &exe)`:
           `cmd.env("MANY_RUSTS_REAL_RUSTDOC", existing);`
         - Else if pre-existing `MANY_RUSTS_REAL_RUSTDOC` is set to a path that IS our wrapper: `cmd.env_remove("MANY_RUSTS_REAL_RUSTDOC");` (otherwise leave an existing valid `MANY_RUSTS_REAL_RUSTDOC` intact for nested invocations!).
       - `cmd.env("RUSTDOC", &wrapper_symlink);`
     - On `Err(err)`: log a warning and proceed without breaking `cargo`.

3. Pre-BwoB E2E test hermeticity:
- Add `"MANY_RUSTS_BWOB"`, `"RUSTDOC"`, and `"MANY_RUSTS_REAL_RUSTDOC"` to `SANITIZED_ENV_VARS` in `tests/m2a_cargo_e2e.rs` and all 8 `many_rusts_command` test files (`m2b`, `m3`, `m4a2`, `m4a`, `m4b`, `m5a2`, `m5b`, `m6a1`).
- In those 8 `many_rusts_command` helpers (which test pre-BwoB `target/release/` layouts), set `.env("MANY_RUSTS_BWOB", "0")` *after* all env-removal loops (note `tests/m4b_cross_compile_e2e.rs:116–119` has a second loop removing all `MANY_RUSTS_*` env vars, so place `.env("MANY_RUSTS_BWOB", "0")` after that loop alongside `.env("MANY_RUSTS_DATA_DIR", ...)`!).

**Steps:**
1. Implement all helpers and BwoB isolation + `many-rusts-rustdoc` symlink setup in `src/client/cargo_cmd.rs`, plus unit tests.
2. Update `SANITIZED_ENV_VARS` / `many_rusts_command` in the 9 pre-BwoB test files listed in **Edit**.

**Tests:**
- `client::cargo_cmd::tests::cargo_bwob_arg_parsers_and_non_project_detection` — tests `cargo_args_specify_target_dir` (`--target-dir foo`, `--target-dir=foo`, ignores after `--`), `extract_cargo_manifest_path`, `extract_cargo_plus_toolchain`, and `is_non_project_cargo_invocation` (`--version`, `new foo`, `help` vs `build`, `+nightly test`).
- `client::cargo_cmd::tests::resolve_cargo_bwob_target_dir_respects_workspace_root_and_non_project` — creates a temp workspace with member subdir `crates/sub`:
  - Invoked from `crates/sub`, resolves `<ws>/target/bwob` (never `crates/sub/target/bwob`).
  - Invoked from an unrelated temp dir with `--manifest-path <ws>/crates/sub/Cargo.toml`, resolves `<ws>/target/bwob`.
  - Invoked from an empty temp dir with no Cargo.toml, returns `None`.
- `client::cargo_cmd::tests::ensure_rustdoc_wrapper_symlink_is_atomic_and_detects_recursion` — creates symlink in temp bin dir, verifies target points to `self_exe`, updates cleanly when `self_exe` changes, and verifies `is_rustdoc_wrapper_path` returns `true` for the symlink, `true` for `self_exe`, and `false` for `/usr/bin/rustdoc`.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::cargo_cmd::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6b1b): enable default BwoB target/bwob isolation and many-rusts-rustdoc symlink in cargo_cmd`

---

## Phase 6b1b.3 — Unconditional Pre-Local Hydration Engine, `many-rusts-rustdoc` & `many-rusts hydrate` (`src/client/hydrate.rs`)

**Goal:** Implement the standalone client hydration module (`src/client/hydrate.rs`) covering local `rustc`/`clippy-driver`/`rustdoc` invocation planning (direct-verbatim + companion `.rmeta` + transitive DAG by kind + complete-closure `-L` scan fallback guard), `hydrate_for_local_invocation`, `run_rustdoc_wrapper`, and `run_hydrate` (`many-rusts hydrate [path]`).

**Edit:**
- `src/client/hydrate.rs` (new)
- `src/client/mod.rs`

**Contracts:**

1. `src/client/mod.rs`: add `pub mod hydrate;`.

2. `src/client/hydrate.rs` public types & functions:
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalInvocationKind {
    Rustc,
    ClippyDriver,
    Rustdoc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLocalInputs {
    pub direct_externs: Vec<PathBuf>,
    pub search_dirs: Vec<PathBuf>,
    pub is_linking: bool,
    pub has_untracked_externs: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HydrationPlan {
    pub targets: Vec<HydrateTarget>,
    pub used_search_dir_fallback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalHydrationResult {
    Hydrated {
        hydrated_count: usize,
        hydrated_bytes: u64,
    },
    MissingStubs {
        missing: Vec<(String, PathBuf)>,
    },
}

/// Parses local `rustc`, `clippy-driver` (handling shifted leading `rustc` arg), or `rustdoc`
/// args (expanding `@<response_file>` first) into direct `--extern` paths, `-L` search dirs,
/// `is_linking` classification, and `has_untracked_externs`.
pub fn parse_local_invocation_inputs(
    kind: LocalInvocationKind,
    args: &[String],
    cwd: &Path,
) -> ParsedLocalInputs;

/// Plans the exact set of `MRSTUB01` stubs to hydrate before executing a local invocation:
/// 0. Build `effective_search_dirs` by combining unique `direct_extern.parent()` dirs with
///    `parsed.search_dirs` (preserving order, matching `src/client/dag.rs:435`).
///    When converting an inspected `DepFileInfo` (`info.is_stub == true`) to `StubMetadata`,
///    construct `StubMetadata { digest: info.digest, size_bytes: info.size_bytes,
///    is_executable: info.is_executable, artifact_kind: StubArtifactKind::from_path(&path),
///    linked_glibc: info.linked_glibc }`.
/// 1. Direct `--extern` paths verbatim (always hydrated if stub; NEVER substituted).
/// 2. For `is_linking == true`, also include companion `.rmeta` in same dir for any direct
///    `--extern` `.rlib` (via `dag_store.load_rmeta_pair`, supporting `-Z embed-metadata=no`).
/// 3. Walk transitive DAG closure (BFS) from every direct `--extern` (real OR stub!):
///    - `is_linking == true`: upgrade transitive `.rmeta` edges via `load_rlib_pair` -> include
///      `.rlib` + companion `.rmeta`; for `.rlib` edges -> include `.rlib` + companion `.rmeta`.
///    - `is_linking == false`: for `.rlib` edges, prefer sibling `.rmeta` if present on disk
///      matching `load_rmeta_pair` (hydrate if stub), else `.rlib` (hydrate if stub).
///    - When enqueueing the next BFS digest after a paired substitution (`.rlib -> .rmeta` on
///      non-linking or `.rmeta -> .rlib` on linking), select
///      `if dag_store.load(&preferred_digest).ok().flatten().is_some() { preferred_digest } else { entry.digest }`
///      (matching `src/client/dag.rs:583–587`) so valid DAGs never spuriously lose closure.
/// 4. Complete-closure fallback guard: ONLY when `closure_complete == false` (untracked extern,
///    missing `DagStore` entry for ANY direct/transitive real or stub artifact, missing file
///    or digest mismatch, or missing `.rlib` pair on a linking run), scan `effective_search_dirs`
///    non-recursively for valid `MRSTUB01` stub files and include them.
/// 5. Deduplicate `HydrationPlan.targets` by normalized `path` (preserving first-seen order).
pub async fn plan_local_hydration(
    parsed: &ParsedLocalInputs,
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
) -> HydrationPlan;

/// Unconditional pre-local hydration entry point for `rustc`, `clippy-driver`, Milestone 5b,
/// and `rustdoc`. Plans required stubs; if `plan.targets` is non-empty, downloads & hydrates
/// atomically via `daemon.hydrate_stubs` (falling back to `hydrate_stubs_direct` if daemon is
/// absent or UDS fails). Returns `LocalHydrationResult::MissingStubs` if Coordinator reports
/// any stub digest `NOT_FOUND` (callers MUST exit non-zero and NEVER spawn `rustc`/`rustdoc`).
pub async fn hydrate_for_local_invocation(
    config: &Config,
    kind: LocalInvocationKind,
    args: &[String],
    cwd: &Path,
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
) -> anyhow::Result<LocalHydrationResult>;

/// Formats a clear, actionable stderr diagnostic naming missing CAS stub file(s) and digest(s).
pub fn format_missing_stubs_error(missing: &[(String, PathBuf)]) -> String;

/// Executes the `many-rusts-rustdoc` wrapper: resolves real `rustdoc` (honoring non-wrapper
/// `MANY_RUSTS_REAL_RUSTDOC` or scanning `PATH` skipping wrapper symlink/`current_exe`),
/// and for non-probe invocations (when `!config.client.disable`) probes an *already-running*
/// daemon via the shared non-spawning helper `connect_running_daemon(config)` (NEVER calling
/// `connect_or_spawn`), calls `hydrate_for_local_invocation(config, LocalInvocationKind::Rustdoc,
/// args, cwd, &dag_store, daemon.as_ref())`:
/// - on `Ok(LocalHydrationResult::MissingStubs { missing })`: prints
///   `format_missing_stubs_error(&missing)` to stderr and returns `Ok(1)` (NEVER spawns `real_rustdoc`!).
/// - on `Err(err)`: prints a clear hydration error to stderr and returns `Ok(1)` (NEVER spawns `real_rustdoc`!).
/// - on `Ok(LocalHydrationResult::Hydrated { .. })` (or fast probe / disabled): spawns real
///   `rustdoc` with inherited stdio/env and returns its exit code.
pub async fn run_rustdoc_wrapper(
    config: &Config,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32>;

/// Implements `many-rusts hydrate [path]`: recursively discovers all `MRSTUB01` stubs under
/// `path` (or defaults to `CARGO_TARGET_DIR` / `resolve_cargo_bwob_target_dir(cwd, None, None)` /
/// `cwd.join("target/bwob")`), batch-hydrates them via the shared non-spawning
/// `connect_running_daemon(config)` helper (`if let Ok(sock) = config.resolved_daemon_socket()
/// && UnixStream::connect(&sock).await.is_ok()` -> `DaemonClient::for_socket(sock).hydrate_stubs(...)`,
/// NEVER `connect_or_spawn` so one-shot CLI calls and unit tests never spawn or wait 3s for a
/// persistent daemon!), otherwise calling `hydrate_stubs_direct` directly.
/// Nonexistent-path handling: if explicit `path` is `Some(p)` and `!p.exists()`, print a clear
/// error and return `Ok(1)` (or `Err`); if `path` is `None` and the resolved default dir does
/// not exist, print a 0-stubs summary and return `Ok(0)`.
/// Prints a concise summary, and returns non-zero if any stub is missing from Coordinator CAS.
pub async fn run_hydrate(
    config: &Config,
    path: Option<&Path>,
    cwd: &Path,
) -> anyhow::Result<i32>;
```

3. Exact parsing details in `parse_local_invocation_inputs`:
- Expand `@<response_file>` using `crate::client::classify::expand_response_files(args, cwd)`. If expansion fails, return `ParsedLocalInputs { direct_externs: Vec::new(), search_dirs: <any -L collected from raw args>, is_linking: true, has_untracked_externs: true }` (forcing `-L` fallback scan).
- For `LocalInvocationKind::ClippyDriver`: if `expanded.first()` does not start with `'-'`, does not start with `'@'`, and does not end with `".rs"` (Cargo's shifted `rustc` binary path arg), start parsing at index `1`.
- Parse flags up to `"--"`:
  - `--extern` / `--extern=<val>` (matching `src/client/classify.rs:246–258`):
    - If `let Some((_, path_part)) = val.split_once('=')`: if `!path_part.is_empty()` push `lexical_normalize(&cwd.join(path_part))` to `direct_externs`, else set `has_untracked_externs = true`.
    - Else (bare `--extern`): extract `let crate_name = val.rsplit(':').next().unwrap_or(val);`; only set `has_untracked_externs = true` when `!matches!(crate_name, "std" | "core" | "alloc" | "proc_macro" | "test")` (Cargo passes bare `--extern proc_macro` and `--extern test`!).
  - `-L` / `-L<val>`: accept `-L <dir>`, `-L<dir>`, `-L dependency=<dir>`, `-L all=<dir>`, `-L crate=<dir>`, `-L native=<dir>` (skipping `framework=`): push `lexical_normalize(&cwd.join(dir))` to `search_dirs` (dedup preserving order).
  - `--crate-type` / `--crate-type=<val>`: split on `,`, push to `crate_types`.
  - `--emit` / `--emit=<val>`: split on `,`, take part before `=`, push to `emit_kinds`.
  - `--test`: set `has_test_flag = true`.
  - `-C` / `-C<val>` / `--codegen` / `--codegen=<val>`: detect `prefer-dynamic` / `prefer_dynamic` (unless explicitly `=no`/`=false`/`=off`/`=n`).
  - Skip value argument of known two-arg flags (`--crate-name`, `--edition`, `--out-dir`, `-o`, `--target`, `--cfg`, `--check-cfg`, `--error-format`, `--json`, `--color`, `--diagnostic-width`, `--remap-path-prefix`, `--remap-path-scope`, `--sysroot`, `--cap-lints`, `-A`, `-W`, `-D`, `-F`, `--allow`, `--warn`, `--deny`, `--forbid`, `--force-warn`, `--print`, `--explain`, `-l`, `-Z`, `--crate-version`, `--test-run-directory`, `--test-args`, `--test-builder`, `--resource-suffix`, `--markdown-css`, `--html-in-header`, `--html-before-content`, `--html-after-content`, `--markdown-before-content`, `--markdown-after-content`, `--theme`, `--extend-css`, `--default-theme`, `--index-page`, `--static-root-path`, `--extern-html-root-url`).
- Compute `is_linking`:
  - `LocalInvocationKind::ClippyDriver` -> `false`.
  - `LocalInvocationKind::Rustdoc` -> `has_test_flag`.
  - `LocalInvocationKind::Rustc` ->
    - If `!emit_kinds.is_empty()` && `!emit_kinds.iter().any(|e| e == "link")` -> `false` (metadata-only / `cargo check`).
    - Else `has_test_flag || crate_types.is_empty() || crate_types.iter().any(|ct| matches!(ct.as_str(), "bin" | "dylib" | "cdylib" | "proc-macro" | "staticlib")) || (prefer_dynamic && crate_types.iter().any(|ct| ct == "lib"))`.

4. Exact `resolve_real_rustdoc` helper in `src/client/hydrate.rs`:
- Uses `std::env::current_exe()` and `config.client_bin_dir().join("many-rusts-rustdoc")` with `crate::client::cargo_cmd::is_rustdoc_wrapper_path`:
  1. If `MANY_RUSTS_REAL_RUSTDOC` env var is non-empty: if it contains a path separator (`val.contains('/')`), resolve relative paths against `cwd`; if `!is_rustdoc_wrapper_path(...)`, return that `PathBuf`.
  2. Scan `std::env::split_paths(&path_env)`: resolve empty/relative `PATH` entries against `cwd` (matching `src/client/cache.rs:554–562`), check `dir.join("rustdoc")` where `is_executable_file(&candidate)` and `!is_rustdoc_wrapper_path(&candidate, &wrapper_symlink, &self_exe)`, and return the first match.
  3. Fallback `PathBuf::from("rustdoc")`.
- Note on `is_rustdoc_fast_probe(args)`: return `true` when `args` (before `--`) contains `--version`, `-V`, `-vV`, `-Vv`, `--help`, `-h`.

**Steps:**
1. Export `pub mod hydrate;` in `src/client/mod.rs`.
2. Implement `src/client/hydrate.rs` with `parse_local_invocation_inputs`, `plan_local_hydration`, `hydrate_for_local_invocation`, `format_missing_stubs_error`, `run_rustdoc_wrapper`, `run_hydrate`, and unit tests.

**Tests:**
- `client::hydrate::tests::parse_local_invocation_inputs_handles_rustc_clippy_rustdoc_and_rsp` — tests:
  - `rustc` bin link vs `rustc --crate-type bin --emit=dep-info,metadata` (`is_linking` true vs false), `-C prefer-dynamic` on `lib` (`is_linking = true`), `@response_file` expansion;
  - `clippy-driver /path/to/rustc --crate-name foo --extern a=...` (shifted `rustc` prefix skipped cleanly, `is_linking = false`);
  - `rustdoc --test --extern a=...` (`is_linking = true`) vs `rustdoc --extern a=...` (`is_linking = false`).
- `client::hydrate::tests::plan_local_hydration_direct_verbatim_transitive_kind_and_fallback_guard` — tests all three strict hydration rules:
  1. Direct `--extern` `.rlib` stub is ALWAYS hydrated verbatim (never substituted with `.rmeta`), and on linking runs its companion `.rmeta` stub is also included (`-Z embed-metadata=no`).
  2. Non-linking run (`is_linking = false`) with complete DAG prefers transitive `.rmeta` stub over `.rlib` stub and sets `used_search_dir_fallback == false` (does NOT touch unrelated stub in `-L` dir!).
  3. Linking run (`is_linking = true`) upgrades transitive pipelined `.rmeta` edge to paired `.rlib` stub + companion `.rmeta` stub and sets `used_search_dir_fallback == false`.
  4. Missing `DagStore` entry on a direct real file OR `has_untracked_externs == true` triggers `used_search_dir_fallback == true` and picks up stubs in `-L` dirs.
- `client::hydrate::tests::resolve_real_rustdoc_skips_wrapper_symlink_and_honors_env` — verifies `MANY_RUSTS_REAL_RUSTDOC` honored when non-wrapper, ignored when pointing to wrapper, and `PATH` scan skips wrapper symlink to find a real executable `rustdoc`.
- `client::hydrate::tests::run_hydrate_recursively_hydrates_target_dir_and_preserves_mtime` — starts an in-process mock `CasService`, populates a nested temp dir with real files + 2 stubs (including top-level hardlinked-like duplicate and nested `deps/` stub with backdated `mtime`), runs `run_hydrate`, and verifies both stubs are hydrated with exact original `mtime` and exit code `0` (and returns non-zero on missing CAS blob).

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::hydrate::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6b1b): implement pre-local hydration engine, many-rusts-rustdoc wrapper, and hydrate command`

---

## Phase 6b1b.4 — CLI Flags, `argv[0]` Dispatch, `wrap.rs` BwoB Stub Emission, Pre-Local Hydration & Hedge Guard

**Goal:** Wire `--bwob`/`--no-bwob`, `Command::Hydrate`, and `Invocation::Rustdoc` (`argv[0]` basename dispatch before `MANY_RUSTS_WRAPPER_MODE`) into `cli.rs`/`main.rs`, and wire full BwoB execution into `wrap.rs` (sending `omit_output_blobs`, emitting `MRSTUB01` stubs on `Completed` and `PipelinedMetadata` while materializing `.d` and verifying `# env-dep:`, stub-safe direct path, fatal missing-stub exit, speculative-hedge suppression on stub inputs, unconditional pre-local hydration in `run_local_with_dag` and Milestone 5b pre-reservation).

**Edit:**
- `src/cli.rs`
- `src/main.rs`
- `src/client/wrap.rs`

**Contracts:**

1. `src/cli.rs`:
- Add `Invocation::Rustdoc { args: Vec<String> }`.
- Add to `Cli`:
  ```rust
  #[arg(long, global = false, conflicts_with = "no_bwob")]
  pub bwob: bool,
  #[arg(long, global = false, conflicts_with = "bwob")]
  pub no_bwob: bool,
  ```
- Add `Command::Hydrate { path: Option<PathBuf> }` (and add `"hydrate"` to `KNOWN_SUBCOMMANDS`).
- In `parse_invocation(raw_args, wrapper_mode_env)`:
  - **FIRST** (BEFORE `if wrapper_mode_env`):
    ```rust
    if raw_args
        .first()
        .and_then(|a| Path::new(a).file_name())
        .and_then(|n| n.to_str())
        == Some("many-rusts-rustdoc")
    {
        return Ok(Invocation::Rustdoc {
            args: raw_args[1..].to_vec(),
        });
    }
    ```

2. `src/main.rs`:
- Update `is_wrapper` check to include `Invocation::Rustdoc { .. }`.
- Handle `Invocation::Rustdoc { args }`: load `Config::load(None)?`, call `rt.block_on(many_rusts::client::hydrate::run_rustdoc_wrapper(&config, &args, &cwd))`.
- Under `Invocation::Command(cli)`:
  - Apply CLI BwoB flags onto `config.client.bwob`:
    ```rust
    if cli.bwob {
        config.client.bwob = Some(true);
    } else if cli.no_bwob {
        config.client.bwob = Some(false);
    }
    ```
  - Handle `Command::Hydrate { path }` -> `rt.block_on(many_rusts::client::hydrate::run_hydrate(&config, path.as_deref(), &cwd))`.

3. `src/client/wrap.rs` full BwoB integration:
- Determine `let bwob_enabled = config.resolved_bwob(false);` inside `run_wrap_inner` (remember: `many-rusts cargo` sets `MANY_RUSTS_BWOB=1|0`, so `config.client.bwob` is `Some(true)` under default `many-rusts cargo` and `None` -> `false` under direct raw `RUSTC_WRAPPER=many-rusts`!).
- **Remote `omit_output_blobs`:**
  - On `ExecuteRequest` (both daemon path at `run_wrap_inner` and direct path): set `omit_output_blobs: bwob_enabled` (all currently `RemoteEligible` invocations are intermediate `.rlib`/`.rmeta` builds; `.d` files are always materialized as real files!).
  - On direct path `GetActionResultRequest`: set `omit_output_blobs: bwob_enabled`.
- **Pipelined `.rmeta` stubbing (`handle_pipelined_metadata`):**
  - When `delivery.is_stub == true`:
    - Write `MRSTUB01` stub atomically via `crate::stub::write_stub_atomic(&dest, &StubMetadata { digest: delivery.digest.clone(), size_bytes: delivery.size_bytes, is_executable: false, artifact_kind: StubArtifactKind::from_path(&rel_path), linked_glibc: None })` instead of writing `delivery.data`!
    - Record DAG entry under `delivery.digest` (the real `.rmeta` digest!) and flush `rewritten_line` to Cargo stderr immediately!
- **Output stubbing (`materialize_remote_outputs`):**
  - Add `emit_stubs: bool` parameter (passed `bwob_enabled` from `try_finalize_remote` and `finalize_remote_success`).
  - Pass 1 (verification BEFORE writing any file):
    - For every `output` in `&result.outputs`:
      - Validate `rel_path`.
      - If `emit_stubs && crate::stub::is_stub_eligible_output(&output.rel_path)`:
        - Call `CasStore::validate_digest(&output.digest)` in Pass 1 (preserving strict validate-everything-before-writing atomicity!).
        - Do **NOT** require `output.digest` in `output_blobs`! Stage as `StagedContent::Stub(StubMetadata { digest, size_bytes, is_executable, artifact_kind: StubArtifactKind::from_path(&rel_path), linked_glibc: None })`.
      - Else (`.d` files, etc.):
        - Require `output.digest` in `output_blobs`, verify `raw.len() as u64 == output.size_bytes`, rewrite `.d` and verify `# env-dep:` (`MaterializeError::EnvDepMismatch` still triggers clean local fallback BEFORE writing any stub or file!).
  - Pass 2 (persistence):
    - Skip already-emitted matching `pipelined_emitted` file as before.
    - For `StagedContent::Stub(meta)`: call `crate::stub::write_stub_atomic(&dest, &meta)`.
    - For `StagedContent::Real(data)`: atomic `NamedTempFile` write as before.
  - Pass 3 (DAG recording): unchanged — records `entry.digest` (real artifact digest) and calls `record_emitted_rmeta_pairs` (which writes bidirectional `.rlib` ↔ `.rmeta` pairs!).
- **Direct no-daemon path (`try_remote_execute` & `finalize_remote_success`):**
  - Pass `stub_input_paths: &HashMap<String, PathBuf>` and `bwob_enabled: bool` into `try_remote_execute`.
  - Include BOTH `blobs.keys()` and `stub_input_paths.keys()` (deduped) in `FindMissingBlobsRequest`.
  - If `FindMissingBlobs` or `ExecuteEvent::MissingBlobs` (unconditionally on **both** attempt 0 and attempt 1!) reports any digest in `stub_input_paths` (and not in `blobs`): return a dedicated `RemoteExecuteOutcome::MissingStubs(missing_stubs)` (NEVER calling `upload_missing_blobs` on stubs, NEVER falling back to local `rustc`!).
  - In `finalize_remote_success` (add `#[allow(clippy::too_many_arguments)]` as it now takes 8 args, and update unit-test caller at `src/client/wrap.rs:4914`): when `bwob_enabled`, skip downloading `output` where `is_stub_eligible_output(&output.rel_path)` (still downloading `.d` if not inlined!), and pass `bwob_enabled` to `materialize_remote_outputs`.
- **Fatal missing-stub exit (daemon + direct + `ExecuteShards`):**
  - Whenever `RemoteDaemonOutcome::MissingStubs { missing_stubs }`, `ClientShardsEvent::MissingStubs { missing_stubs }`, or `LocalHydrationResult::MissingStubs { missing }` is returned:
    - Format stderr message via `format_missing_stubs_error(&missing_stubs)` (if `stream_stdio`, write to stderr directly and return empty `stderr` in `WrapOutput` with `exit_code: 1`; else return message in `WrapOutput.stderr` with `exit_code: 1`).
    - **NEVER** fall back to running `rustc` against an unhydrated stub!
- **Speculative hedging suppression:**
  - In `run_wrap_inner` daemon path: change the speculative hedge condition from:
    `if !config.client.colocated_worker && config.client.speculative_hedge_delay_ms > 0`
    to:
    `if !config.client.colocated_worker && config.client.speculative_hedge_delay_ms > 0 && !resolved_deps.has_stub_inputs() && !(bwob_enabled && !classified.direct_externs.is_empty()) && !classified.direct_externs.iter().any(|ext| crate::stub::read_stub_file(&ext.path).ok().flatten().is_some())`
    Rationale: `resolved_deps` uses `prefer_rmeta = true`, so if a prior `cargo check`/`clippy`/`doc` hydrated `liba.rmeta` while `liba.rlib` remained a `MRSTUB01` stub, `resolved_deps.has_stub_inputs()` would be `false` even though `run_speculative_local` passes Cargo's raw `--extern a=.../liba.rlib` verbatim to local `rustc`! Checking BOTH `resolved_deps.has_stub_inputs()` and direct externs / `(bwob_enabled && !classified.direct_externs.is_empty())` guarantees a speculative local `rustc` NEVER runs against an unhydrated stub (while still hedging 0-extern leaf crates and all non-BwoB builds).
- **Unconditional pre-local hydration:**
  1. In `run_local_with_dag`:
     - Right at the top, whenever `!config.client.disable && !is_fast_probe(args)`:
       - Determine `kind = if rustc_path.file_name().and_then(|n| n.to_str()) == Some("clippy-driver") { LocalInvocationKind::ClippyDriver } else { LocalInvocationKind::Rustc };`.
       - Call `hydrate_for_local_invocation(config, kind, args, cwd, dag_store, daemon).await`:
         - On `Ok(LocalHydrationResult::Hydrated { .. })`: proceed to `pre_hash_direct_externs`, `acquire_local_permit`, and spawn local `rustc`/`clippy-driver`!
         - On `Ok(LocalHydrationResult::MissingStubs { missing })`: print/return `format_missing_stubs_error(&missing)` with `exit_code: 1` (NEVER spawn `rustc`/`clippy-driver`!).
         - On `Err(err)`: if any direct extern or planned stub could not be hydrated (e.g., Coordinator unreachable while stubs exist on disk), print clear error and return `exit_code: 1` rather than passing an unhydrated stub to `rustc`! (If `plan.targets` was empty, `hydrate_for_local_invocation` never connects to Coordinator at all — so offline local builds with zero stubs keep working with zero Coordinator dependency!)
  2. In `try_client_assembler_sharding` (Milestone 5b pre-reservation hydration):
     - Pass `stream_stdio: bool` into `try_client_assembler_sharding`.
     - Right after Step 1 (`split_debuginfo` check) and **BEFORE** Step 2 (`resolve_transitive_closure_with_daemon`) and **BEFORE** `open_execute_shards`:
       - Call `hydrate_for_local_invocation(config, LocalInvocationKind::Rustc, args, cwd, dag_store, Some(dc)).await`:
         - On `Ok(LocalHydrationResult::MissingStubs { missing })`: return `Ok(Some(missing_stub_wrap_output(&missing, stream_stdio)))` (fatal non-zero exit!).
         - On `Err(err)`: return `Ok(Some(WrapOutput { exit_code: 1, stdout: Vec::new(), stderr: ... }))` (writing to stderr directly if `stream_stdio`, NEVER returning `Err(err)` which `run_wrap_inner` would swallow and fall back into `run_local_with_dag` to retry hydration a second time!).
     - Handle `ClientShardsEvent::MissingStubs { missing_stubs }` explicitly in **BOTH** `ClientShardsEvent` match blocks:
       1. Initial event match (`src/client/wrap.rs:3046–3091`, BEFORE the `Ok(other)` wildcard!) -> return `Ok(Some(missing_stub_wrap_output(&missing_stubs, stream_stdio)))`.
       2. Streaming event loop (`src/client/wrap.rs:3244–3538`) -> call `abort_local_shard0(...)` and return `Ok(Some(missing_stub_wrap_output(&missing_stubs, stream_stdio)))`.
- Note on exhaustive-match test updates in `src/cli.rs`: update existing `Invocation` matches in `src/cli.rs` unit tests (`141, 154, 179, 215, 228, 238, 250, 279, 321, 338`) for `Invocation::Rustdoc`.

**Steps:**
1. Update `src/cli.rs` (`Invocation::Rustdoc`, `--bwob`/`--no-bwob`, `Command::Hydrate`, `KNOWN_SUBCOMMANDS`) and add CLI unit tests.
2. Update `src/main.rs` to dispatch `Invocation::Rustdoc`, apply `--bwob`/`--no-bwob`, and dispatch `Command::Hydrate`.
3. Wire full BwoB output stubbing, pipelined stubbing, stub-safe direct path, missing-stub fatal exit, hedge suppression, and unconditional pre-local hydration (`run_local_with_dag` + Milestone 5b pre-reservation) in `src/client/wrap.rs`, plus unit tests.

**Tests:**
- `cli::tests::cli_dispatches_many_rusts_rustdoc_before_wrapper_mode_and_parses_bwob_hydrate` — tests:
  - `["/some/dir/many-rusts-rustdoc", "--test", "src/lib.rs"]` with `wrapper_mode_env = true` -> `Invocation::Rustdoc` (beats `wrapper_mode_env`!),
  - `["many-rusts", "--no-bwob", "cargo", "build"]` -> `cli.no_bwob == true`,
  - `["many-rusts", "--bwob", "--no-bwob", "cargo", "build"]` -> rejected by clap conflict,
  - `["many-rusts", "hydrate", "target/bwob"]` -> `Command::Hydrate { path: Some(...) }`,
  - `["many-rusts", "hydrate"]` -> `Command::Hydrate { path: None }`.
- `client::wrap::tests::materialize_remote_outputs_writes_stubs_and_real_dep_info_with_env_dep_check` — tests `materialize_remote_outputs` with `emit_stubs = true`: writes `MRSTUB01` stub for `.rlib`/`.rmeta`, writes real rewritten `.d` file, records bidirectional DAG under real digests, and fails with `EnvDepMismatch` BEFORE writing any stub when `# env-dep:` mismatches!
- `client::wrap::tests::missing_stub_exits_nonzero_without_running_rustc` — creates a `MRSTUB01` stub whose digest is NOT in a live empty Coordinator's CAS, invokes `run_wrap_with_daemon` on a local-only compilation referencing that stub, and asserts `exit_code != 0`, stderr mentions missing CAS stub + path, and `rustc` was not run against the unhydrated stub.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib cli::tests` passes.
  - `cargo test --lib client::wrap::tests` passes.
  - Full `cargo test` passes across all unit tests and existing E2E tests.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6b1b): wire CLI BwoB flags, rustdoc/hydrate dispatch, stub emission, and pre-local hydration`
