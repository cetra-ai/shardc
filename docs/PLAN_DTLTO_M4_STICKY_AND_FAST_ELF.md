# Plan: Milestone 4 — Sticky DTLTO Leader Routing & Fast Large-Binary Transfer

## Summary

Milestone 4 implements Levers 3 and 4 from [DESIGN_DTLTO_SCALE_AND_SPEED.md](file:///home/sebastien/.gemini/antigravity/brain/42138922-a82d-4ac0-9c8f-a508b258668b/DESIGN_DTLTO_SCALE_AND_SPEED.md): (1) bounded soft sticky-leader routing on the coordinator so repeated remote links of the same `(tenant, crate_name, crate_type, target_triple)` prefer the last warm worker without overriding hard eligibility filters or stalling when busy/reclaimed, (2) multi-threaded Zstd (`zstdmt`) level 1 compression backed by local data-dir NVMe temp storage (instead of `/tmp` tmpfs) for large (`>= 100 MiB`) S3 uploads on workers and coordinator S3 spill, and (3) streaming presigned-S3 + gRPC download parity for the non-daemon direct client path (`src/client/remote_exec.rs`) so large ELFs are never buffered into `Vec<u8>` in RAM.

## Prerequisites

- Milestone 1 merged on `main` (`65ca24a` or later).
- Rust toolchain and `cargo test` available locally.

## Read First

- [DESIGN_DTLTO_SCALE_AND_SPEED.md](file:///home/sebastien/.gemini/antigravity/brain/42138922-a82d-4ac0-9c8f-a508b258668b/DESIGN_DTLTO_SCALE_AND_SPEED.md) — Section 3.5 ("Sticky DTLTO Leader Routing & Fast Large-Binary Transfer"), Decision D6, and Section 6 Milestone 4.
- [src/coordinator/state.rs](file:///home/sebastien/travaux/many-rusts/src/coordinator/state.rs) — `InFlightJob` (~L1127), `RustWaiterSpec` (~L1153), `RegistryInner` (~L1248), `insert_queue_waiter_locked` (~L2244), `try_assign_job_for_waiter_with_memory_policy` (~L3615), `try_assign_c_job_with_label` (~L4040), `try_assign_bitcode_shard0_with_memory_policy` (~L4541), `finish_job` (~L5193), `extract_crate_name_from_execute_request` (~L10406), `predicted_worker_completion_ms` / `cmp_single_job_worker` / `reserve_waiter_slot` (~L10686–L10860), `simulate_fair_share_for_candidate` (~L11800), and `wake_eligible_waiters_locked` (~L12235).
- [src/cas.rs](file:///home/sebastien/travaux/many-rusts/src/cas.rs) — `CasStore` (~L135), `CasStore::open` (~L283), and `adaptive_zstd_level` (~L1067).
- [src/s3_cas.rs](file:///home/sebastien/travaux/many-rusts/src/s3_cas.rs) — `S3CasStore` (~L415), `S3CasStore::open` (~L436), and `put_zstd_from_file` (~L719).
- [src/worker/runner.rs](file:///home/sebastien/travaux/many-rusts/src/worker/runner.rs) — `GrpcOutputUploader::try_upload_entries_presigned` (~L943–L1228).
- [src/client/daemon.rs](file:///home/sebastien/travaux/many-rusts/src/client/daemon.rs) — `CasChannelPool::new` (~L2681), `SharedStagedTracker` (~L2989), `OutputDownloadError` (~L11032), `download_verified_blob_to_file_with_options` (~L14834), `validate_presigned_download_url` (~L15080), and `download_verified_blob_from_presigned_url_to_staging` (~L15259).
- [src/client/remote_exec.rs](file:///home/sebastien/travaux/many-rusts/src/client/remote_exec.rs) — `download_verified_blob` (~L152), `materialize_remote_outputs` (~L471), and `finalize_remote_success` (~L992–L1078).

## What It Is, and What It Is Not

- **What works when done:**
  - Successful remote linked-binary builds (`LinkMode::WorkerNativeLibc` or `LinkMode::ClientVirtualSysroot`, non-`proc-macro`) record their worker ID in a bounded in-memory LRU keyed by `(namespace, crate_name, crate_type, target_triple)` (never hashed into Action Keys).
  - Subsequent remote links for the same key give that worker a calibrated `15,000 ms` soft preference bonus when its utilization is `<= 0.75`, while respecting all hard eligibility filters (pool, sandbox, glibc, LLVM/clang, memory floor/tier, `exclude_worker_id`, immediate free slots) and falling back immediately with zero stall if the sticky worker is busy, draining, or disconnected.
  - Both workers (`GrpcOutputUploader::try_upload_entries_presigned`) and coordinator S3 spill (`S3CasStore::put_zstd_from_file`) compress large (`>= 100 MiB`) files using multi-threaded Zstd level 1 (`zstdmt`, 2–16 threads) into local data-dir NVMe temp directories (`CasStore::temp_dir()` / `S3CasStore` `s3_tmp`), preventing `/tmp` tmpfs OOMs while keeping `.zst` format and BLAKE3 raw-content digests 100% wire-compatible.
  - Non-daemon direct client downloads (`finalize_remote_success` in `src/client/remote_exec.rs`) fetch presigned S3 GET URLs when available and stream large (`> 4 MiB`) or presigned outputs directly to staging files under `mapping.emit_root` (with streaming gRPC fallback) instead of buffering gigabytes in RAM.
- **What is out of scope:**
  - Unpacked `.rlib` worker cache (Milestone 5).
  - S3 Multipart streaming upload (deferred per D6).
  - Hybrid local-leader DTLTO (Milestones 6a / 6b).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D6** | Use `zstdmt` level 1 backed by local data-dir NVMe temp files on workers and coordinator S3 spill for `>= 100 MiB` blobs; preserve `.zst` wire compatibility. |
| **Sec 3.5** | Soft sticky leader affinity keyed by `(tenant_id/namespace, crate_name, crate_type, target_triple)` (never in Action Keys), calibrated in seconds and capped below overload; streaming download parity on non-daemon client path. |

## Versions

| Dependency | Version | Features | Where | Why |
|---|---|---|---|---|
| `zstd` | `0.14.5` (existing; re-verified via `cargo info zstd@0.14.5`) | `["zstdmt"]` (enables `zstd-safe/zstdmt` on Unix only) | `Cargo.toml` `[target.'cfg(unix)'.dependencies]` (keep plain `zstd = "0.14.5"` in `[dependencies]`) | Multi-threaded Zstd compression (`Encoder::multithread(n)`) for `>= 100 MiB` S3 uploads without passing `-pthread` to MSVC `cl.exe` on Windows CI (`s3_cas` and `worker` are `#[cfg(unix)]`-only). |

*(No new crates added; `Cargo.lock` updates only if `zstdmt` feature graph adds/enables sub-features.)*

## Phase Dependency Graph

```text
Phase 1 (Sticky Leader Routing)      [src/coordinator/state.rs]            ──┐
                                                                             ├──► Merge & Full Checks
Phase 2 (MT-Zstd + NVMe Temp Files)  [Cargo.toml, Cargo.lock, src/cas.rs,  ──┤
                                      src/s3_cas.rs, src/worker/runner.rs]   │
                                                                             │
Phase 3 (Direct Client Streaming)    [src/client/daemon.rs,                ──┘
                                      src/client/remote_exec.rs]
```

- **Parallelism:** Phases 1, 2, and 3 have **completely disjoint Edit lists** and zero inter-phase code dependencies. All three can run in parallel in separate worktrees branched from the same base commit.

---

## Phase 1: Sticky DTLTO Leader Routing (Lever 3)

**Goal:** Bias repeated remote links of the same `(namespace, crate_name, crate_type, target_triple)` back to the last warm worker using a bounded LRU and a load-capped soft preference bonus.

**Edit:**
- `src/coordinator/state.rs`

**Contracts:**

```rust
pub(crate) const STICKY_LINK_LEADER_MAX_ENTRIES: usize = 4096;
pub(crate) const STICKY_LINK_LEADER_BONUS_MS: f64 = 15_000.0;
pub(crate) const STICKY_LINK_LEADER_MAX_UTILIZATION: f64 = 0.75;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct StickyLinkLeaderKey {
    namespace: String,
    crate_name: String,
    crate_type: String,
    target_triple: String,
}

#[derive(Debug)]
struct StickyLinkLeaderLru {
    entries: HashMap<StickyLinkLeaderKey, (String, u64)>,
    order: VecDeque<(u64, StickyLinkLeaderKey)>,
    next_seq: u64,
    max_entries: usize,
}
```

```rust
impl Default for StickyLinkLeaderLru {
    fn default() -> Self {
        Self::with_capacity(STICKY_LINK_LEADER_MAX_ENTRIES)
    }
}

impl StickyLinkLeaderLru {
    fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_seq: 0,
            max_entries: max_entries.max(1),
        }
    }

    fn get(&self, key: &StickyLinkLeaderKey) -> Option<&str> {
        self.entries.get(key).map(|(worker_id, _)| worker_id.as_str())
    }

    fn record(&mut self, key: StickyLinkLeaderKey, worker_id: String) {
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.entries.insert(key.clone(), (worker_id, seq));
        self.order.push_back((seq, key));
        while self.entries.len() > self.max_entries {
            let Some((old_seq, old_key)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&old_key)
                .is_some_and(|(_, cur_seq)| *cur_seq == old_seq)
            {
                self.entries.remove(&old_key);
            }
        }
        if self.order.len() > self.max_entries.saturating_mul(4) {
            self.order.retain(|(seq, k)| {
                self.entries
                    .get(k)
                    .is_some_and(|(_, cur_seq)| *cur_seq == *seq)
            });
        }
    }
}
```

```rust
fn extract_sticky_link_leader_key(
    namespace: &str,
    req: &ExecuteRequest,
) -> Option<StickyLinkLeaderKey> {
    if !crate::action_key::request_is_linked_binary(req) {
        return None;
    }
    if req.target_triple.is_empty() {
        return None;
    }
    let crate_name = extract_crate_name_from_execute_request(req);
    if crate_name.is_empty() {
        return None;
    }

    let mut crate_types: Vec<String> = Vec::new();
    let mut has_test = false;
    let mut args = req.normalized_args.iter();
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        if arg == "--test" {
            has_test = true;
        } else if arg == "--crate-type" {
            if let Some(val) = args.next() {
                if val == "--" {
                    break;
                }
                for item in val.split(',').filter(|s| !s.is_empty()) {
                    crate_types.push(item.to_string());
                }
            }
        } else if let Some(val) = arg.strip_prefix("--crate-type=") {
            for item in val.split(',').filter(|s| !s.is_empty()) {
                crate_types.push(item.to_string());
            }
        }
    }
    crate_types.sort();
    crate_types.dedup();
    let crate_type = if crate_types.is_empty() {
        if has_test {
            "test".to_string()
        } else {
            "bin".to_string()
        }
    } else if has_test {
        format!("{}+test", crate_types.join(","))
    } else {
        crate_types.join(",")
    };

    Some(StickyLinkLeaderKey {
        namespace: namespace.to_string(),
        crate_name,
        crate_type,
        target_triple: req.target_triple.clone(),
    })
}
```

**Steps:**
1. Add `STICKY_LINK_LEADER_MAX_ENTRIES`, `STICKY_LINK_LEADER_BONUS_MS`, `STICKY_LINK_LEADER_MAX_UTILIZATION`, `StickyLinkLeaderKey`, `StickyLinkLeaderLru`, and `extract_sticky_link_leader_key` to `src/coordinator/state.rs`.
2. Add `sticky_link_leaders: StickyLinkLeaderLru` to `RegistryInner` (derives `Default`).
3. Add `sticky_link_key: Option<StickyLinkLeaderKey>` to `InFlightJob` and `RustWaiterSpec`.
   - Populate `sticky_link_key: extract_sticky_link_leader_key(&access.namespace, req)` in:
     - `insert_queue_waiter_locked` (`RustWaiterSpec`, ~L2244),
     - `try_assign_job_for_waiter_with_memory_policy` (`InFlightJob`),
     - `try_assign_bitcode_shard0_with_memory_policy` (`InFlightJob`).
   - Set `sticky_link_key: None` in the C job `InFlightJob` (`try_assign_c_job*`) and both CGU shard `InFlightJob` construction sites (~L4319 and ~L4484), plus existing test `RustWaiterSpec` literals (~L23732, ~L24381, ~L26414).
4. Extend `predicted_worker_completion_ms` and `cmp_single_job_worker` with `preferred_worker_id: Option<&str>`:
   - Inside `predicted_worker_completion_ms`: compute `sticky_bonus` as `STICKY_LINK_LEADER_BONUS_MS` when `preferred_worker_id.is_some_and(|pref| pref == w.worker_id) && utilization <= STICKY_LINK_LEADER_MAX_UTILIZATION`, else `0.0`. Return `base_ms + cold_penalty - sticky_bonus` (do NOT clamp at `0.0`, so `f64::total_cmp` preserves exact ordering across scores).
   - Keep `cmp_shard_worker` passing `None` for `preferred_worker_id`.
   - Update C-job assignment (~L4143) to pass `None` for `preferred_worker_id`.
5. Thread `sticky_link_leaders: &StickyLinkLeaderLru` into:
   - `try_assign_job_for_waiter_with_memory_policy`: look up `preferred_worker_id = sticky_link_key.as_ref().and_then(|k| inner.sticky_link_leaders.get(k))` and pass it to `cmp_single_job_worker`; also pass `&inner.sticky_link_leaders` to `simulate_fair_share_for_candidate` (~L3781).
   - `try_assign_c_job_with_label` (~L4040): pass `&inner.sticky_link_leaders` to `simulate_fair_share_for_candidate` (~L4094).
   - `try_assign_bitcode_shard0_with_memory_policy`: look up `preferred_worker_id` identically and pass it to `cmp_single_job_worker`.
   - `reserve_waiter_slot` and its callers:
     - `simulate_fair_share_for_candidate` (~L11800; add `#[allow(clippy::too_many_arguments)]` since it grows to 9 arguments), passing `sticky_link_leaders` into `reserve_waiter_slot` (~L11943).
     - `wake_eligible_waiters_locked` (~L12275): include `sticky_link_leaders` in the `let RegistryInner { workers, wait_queue, sticky_link_leaders, .. } = inner;` destructuring so it borrows cleanly alongside `wait_queue.get_mut(&winner_key)` at ~L12335, passing `sticky_link_leaders` to `reserve_waiter_slot` (~L12336).
     - `pump_dtlto_scheduler` (~L7306): pass `&inner.sticky_link_leaders` to `reserve_waiter_slot`.
     - Inside `reserve_waiter_slot`: when `waiter.kind` is `WaiterKind::Rust(spec)`, resolve `preferred_worker_id = spec.sticky_link_key.as_ref().and_then(|k| sticky_link_leaders.get(k))` and pass it to `cmp_single_job_worker`.
6. Record sticky affinity in `finish_job`:
   - Inside the `inner` lock block, right after `inner.last_cluster_activity_unix_secs = now_secs;` (~L5233) and **strictly before** `drain_dtlto_resume_waiters_locked` (~L5234), `wake_eligible_waiters_locked(&mut inner)` (~L5235), and moving `job.worker_id` into `FinishedJobMeta` (~L5238):
     - If `matches!(&event, JobEvent::Completed { result, .. } if result.exit_code == 0)` and `let Some(key) = job.sticky_link_key.take()`, call `inner.sticky_link_leaders.record(key, job.worker_id.clone())`.
   - Placing this before `wake_eligible_waiters_locked` guarantees any queued repeat-link waiter woken by `finish_job` immediately sees the freshly recorded sticky worker.
   - Do NOT record on non-zero exit code, `JobEvent::Failed`, `JobEvent::LinkFallback`, or `cancel_job_sync`.

**Tests (in `src/coordinator/state.rs` `#[cfg(test)] mod tests`):**
- `sticky_link_leader_key_distinguishes_crate_type_test_and_skips_rlib_and_proc_macro`: verifies `bin`, `bin+test`, `--test` (implicit), `cdylib`, multi-tenant namespaces produce distinct keys, while `LinkMode::None` rlibs and `proc-macro` return `None`.
- `sticky_link_leader_lru_bounds_entries_and_updates_recency`: verifies `with_capacity(2)` evicts the least-recently recorded key, refreshing an existing key promotes it, and repeated updates compact `order` without unbounded growth.
- `sticky_link_leader_routes_repeat_link_to_warm_worker_without_stalling`: registers 2 identical LinuxNs workers (`w-a` and `w-b`), completes a successful `ClientVirtualSysroot` link on `w-b`, then verifies:
  1. Repeat link for the same key selects `w-b` even when `w-b` has higher RTT or 1 active job (`utilization <= 0.75`).
  2. When `w-b` is heavily loaded (`utilization > 0.75`, e.g. 4/5 slots busy), the bonus is disabled and idle `w-a` is chosen.
  3. When `w-b` is full (0 free slots), draining, or `exclude_worker_id == Some("w-b")`, `w-a` is chosen immediately without stalling.
  4. A failed (`exit_code != 0`) or `LinkFallback` link does NOT overwrite the recorded sticky worker.
  5. A different tenant namespace with the same crate name does NOT inherit the first tenant's sticky worker.

**Done when:**
- `RUSTFLAGS="-D warnings" cargo test --lib sticky_link_leader` passes.
- `RUSTFLAGS="-D warnings" cargo check --all-targets` passes with 0 warnings.

**Commit:** `feat(coordinator): add soft sticky leader routing for remote link jobs`

---

## Phase 2: Multi-Threaded Zstd Level 1 + NVMe Temp Storage for Large S3 Uploads (Lever 4a)

**Goal:** Enable `zstdmt` (2–16 threads) for `>= 100 MiB` S3 uploads and move compressed temp files from `/tmp` tmpfs to worker CAS tmp / coordinator data-dir NVMe storage.

**Edit:**
- `Cargo.toml`
- `Cargo.lock`
- `src/cas.rs`
- `src/s3_cas.rs`
- `src/worker/runner.rs`

**Contracts:**

In `Cargo.toml`:
Keep `zstd = "0.14.5"` in `[dependencies]`, and add a `[target.'cfg(unix)'.dependencies]` section (so `zstd-sys`'s `zstdmt` `-pthread` flag is never passed to MSVC `cl.exe` on Windows CI):
```toml
[target.'cfg(unix)'.dependencies]
zstd = { version = "0.14.5", features = ["zstdmt"] }
```

In `src/cas.rs`:
```rust
pub const ZSTD_MT_THRESHOLD_BYTES: u64 = 100 * 1024 * 1024;
pub const ZSTD_MT_MAX_THREADS: u32 = 16;
pub const LARGE_IO_BUF_BYTES: usize = 256 * 1024;

/// Returns the number of Zstd multithread worker threads for compressing a blob of
/// `raw_size_bytes`, or `None` for single-threaded compression (blobs `< 100 MiB` or
/// single-core hosts).
pub fn zstd_mt_threads_for_size(raw_size_bytes: u64) -> Option<u32> {
    if raw_size_bytes < ZSTD_MT_THRESHOLD_BYTES {
        return None;
    }
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let threads = avail.min(ZSTD_MT_MAX_THREADS as usize) as u32;
    (threads >= 2).then_some(threads)
}

/// Configures multi-threaded Zstd compression on `encoder` when `raw_size_bytes >= 100 MiB`.
/// Unix-only because `zstd/zstdmt` is enabled under `[target.'cfg(unix)'.dependencies]`
/// (all callers live in Unix-only `s3_cas` and `worker` modules).
#[cfg(unix)]
pub fn configure_zstd_encoder_for_size<W: std::io::Write>(
    encoder: &mut zstd::stream::write::Encoder<'_, W>,
    raw_size_bytes: u64,
) -> std::io::Result<()> {
    if let Some(threads) = zstd_mt_threads_for_size(raw_size_bytes) {
        encoder.multithread(threads)?;
    }
    Ok(())
}
```

On `CasStore` in `src/cas.rs`:
```rust
pub fn temp_dir(&self) -> PathBuf {
    self.root.join("tmp")
}
```

**Steps:**
1. Update `Cargo.toml` to keep `zstd = "0.14.5"` in `[dependencies]` and add `zstd = { version = "0.14.5", features = ["zstdmt"] }` under `[target.'cfg(unix)'.dependencies]`, and update `Cargo.lock`.
2. Add `ZSTD_MT_THRESHOLD_BYTES`, `ZSTD_MT_MAX_THREADS`, `LARGE_IO_BUF_BYTES`, `zstd_mt_threads_for_size`, `#[cfg(unix)] pub fn configure_zstd_encoder_for_size`, and `CasStore::temp_dir(&self) -> PathBuf` in `src/cas.rs`.
3. Update `S3CasStore` in `src/s3_cas.rs`:
   - Add `temp_dir: PathBuf` field to `S3CasStore`.
   - In `S3CasStore::open(db_path: &Path, config: S3CasConfig)`:
     - Compute `temp_dir` as `db_path.parent().filter(|p| !p.as_os_str().is_empty()).map(|p| p.join("s3_tmp")).unwrap_or_else(|| PathBuf::from("s3_tmp"))`.
     - Create `temp_dir` via `std::fs::create_dir_all(&temp_dir)` and best-effort sweep any stale files and subdirectories inside `temp_dir` on startup (matching `CasStore::open`'s file-vs-dir removal at `src/cas.rs:289-297`, ignoring individual remove errors so transient cleanup issues never block startup).
   - In `S3CasStore::put_zstd_from_file`:
     - Clone `let temp_dir = self.temp_dir.clone();` into the `spawn_blocking` closure.
     - Ensure `std::fs::create_dir_all(&temp_dir)` and create `tempfile::NamedTempFile::new_in(&temp_dir)` instead of `tempfile::NamedTempFile::new()`.
     - Use `std::io::BufWriter::with_capacity(crate::cas::LARGE_IO_BUF_BYTES, tmp)` and `std::io::BufReader::with_capacity(crate::cas::LARGE_IO_BUF_BYTES, ...)`.
     - Call `crate::cas::configure_zstd_encoder_for_size(&mut encoder, raw_size_bytes)` right after `Encoder::new(hashing, level)`.
4. Update `GrpcOutputUploader::try_upload_entries_presigned` in `src/worker/runner.rs` (`OutputUploadPayload::File { path, size_bytes }` branch, ~L1122–L1217):
   - Clone `let cas_tmp_dir = self.cas.temp_dir();` before `join_set.spawn(...)`.
   - Inside `spawn_blocking`: call `std::fs::create_dir_all(&cas_tmp_dir)?;` and `let tmp = tempfile::NamedTempFile::new_in(&cas_tmp_dir)?;` instead of `tempfile::NamedTempFile::new()?`.
   - Use `std::io::BufWriter::with_capacity(crate::cas::LARGE_IO_BUF_BYTES, tmp)` and `std::io::BufReader::with_capacity(crate::cas::LARGE_IO_BUF_BYTES, std::fs::File::open(&src_path)?)`.
   - Call `crate::cas::configure_zstd_encoder_for_size(&mut encoder, size_bytes)?;` right after `Encoder::new(counting, level)?`.
   - In both `OutputUploadPayload::Bytes` (~L1105) and `OutputUploadPayload::File` (~L1199) `Err(err)` debug logs for pre-signed S3 PUT, log `error = %err.without_url()` so SigV4 URLs are never written to logs.
   - Also call `crate::cas::configure_zstd_encoder_for_size(&mut encoder, host_file.size_bytes)?;` in `src/worker/runner.rs` (~L2717, large DTLTO `.bc` streaming S3 upload encoder, which already stages in `work_dir`).

**Tests:**
- In `src/cas.rs`: `zstd_mt_threads_threshold_and_roundtrip`: verifies `< 100 MiB` returns `None`, `>= 100 MiB` returns `Some(2..=16)` (when host has `>= 2` CPUs), and under `#[cfg(unix)]` verifies an explicit `encoder.multithread(2)` stream decodes identically with standard `zstd::stream::decode_all` and preserves the exact BLAKE3 digest.
- In `src/s3_cas.rs`: `put_zstd_from_file_uses_data_dir_temp_and_cleans_up`: opens `S3CasStore` in a `TempDir`, seeds a stale file and a stale subdirectory in `s3_tmp` and verifies `S3CasStore::open` sweeps both, uploads a file via mock HTTP server in `put_zstd_from_file`, verifies the decompressed PUT body matches original bytes and `s3_tmp` contains zero leftover files after upload.
- In `src/worker/runner.rs`: verify `worker_direct_s3_upload_skips_already_present_confirms_and_falls_back_on_503` passes and `CasStore::temp_dir()` is clean after `OutputUploadPayload::File` presigned upload.

**Done when:**
- `RUSTFLAGS="-D warnings" cargo test --lib zstd_mt_threads_threshold_and_roundtrip` passes.
- `RUSTFLAGS="-D warnings" cargo test --lib put_zstd_from_file_uses_data_dir_temp_and_cleans_up` passes.
- `RUSTFLAGS="-D warnings" cargo test --lib s3_cas::tests` passes.
- `RUSTFLAGS="-D warnings" cargo test --lib worker_direct_s3_upload_skips_already_present_confirms_and_falls_back_on_503` passes.
- `RUSTFLAGS="-D warnings" cargo check --all-targets` passes with 0 warnings.

**Commit:** `perf(cas): enable zstdmt level-1 and NVMe temp staging for large S3 uploads`

---

## Phase 3: Streaming Presigned + gRPC Download Parity for Non-Daemon Direct Client (Lever 4b)

**Goal:** Eliminate full-output `Vec<u8>` RAM buffering on the non-daemon direct client path (`finalize_remote_success`) by fetching presigned S3 GET URLs and streaming large or presigned outputs directly to staging files under `mapping.emit_root`.

**Edit:**
- `src/client/daemon.rs`
- `src/client/remote_exec.rs`

**Contracts:**

In `src/client/daemon.rs`:
- Promote visibility to `pub(crate)` (no behavior change):
  - `pub(crate) struct SharedStagedTracker`
  - `pub(crate) enum OutputDownloadError`
  - `pub(crate) fn validate_presigned_download_url(raw: &str) -> anyhow::Result<reqwest::Url>`
  - `pub(crate) async fn download_verified_blob_from_presigned_url_to_staging(...) -> anyhow::Result<PathBuf>`
  - `pub(crate) async fn download_verified_blob_to_file_with_options<T>(...) -> Result<PathBuf, OutputDownloadError>`
  - Add a shared helper:
    ```rust
    pub(crate) fn build_presigned_http_client() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(120))
            .build()
            .expect("failed to build presigned HTTP client")
    }
    ```
    and reuse `build_presigned_http_client()` inside `CasChannelPool::new`.

In `src/client/remote_exec.rs`:
```rust
const DIRECT_DOWNLOAD_STAGE_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;
```

**Steps:**
1. In `src/client/daemon.rs`:
   - Promote the listed daemon download helpers (`SharedStagedTracker`, `OutputDownloadError`, `validate_presigned_download_url`, `download_verified_blob_from_presigned_url_to_staging`, `download_verified_blob_to_file_with_options`) to `pub(crate)` and extract `pub(crate) fn build_presigned_http_client()` (reused by `CasChannelPool::new`).
   - Harden SigV4 URL redaction in presigned download error paths so returned `anyhow::Error`s never carry query credentials (`X-Amz-Signature`, `X-Amz-Credential`, `X-Amz-Security-Token`):
     - In `validate_presigned_download_url` (~L15080–L15091): remove `{raw:?}` from the parse error context (`"invalid presigned download URL"`) and host-missing error (`"presigned download URL must include a host"`).
     - In `stream_presigned_zstd_response_to_blocking` (~L15208–L15236): map both `http.get(parsed_url).send().await` and `resp.chunk().await` errors through `.map_err(|e| e.without_url())` before `.context(...)`.
2. In `src/client/remote_exec.rs`:
   - Import `GetPresignedDownloadUrlsRequest` and `MAX_PRESIGNED_RPC_ITEMS` from `crate::proto`.
   - Update `finalize_remote_success`:
     - Keep existing `inline_blobs` decoding into `preloaded`.
     - Collect deduplicated `missing_remote_digests: Vec<String>` and `requested: HashSet<&str>` needed for `result.outputs` (skipping stub-eligible outputs when `omit_stub_eligible` is true, and skipping digests satisfied by `preloaded`).
     - Fetch `presigned_urls: HashMap<String, String>`: if `!missing_remote_digests.is_empty()`, request presigned download URLs in chunks of `MAX_PRESIGNED_RPC_ITEMS` (256) via `cas_client.clone().get_presigned_download_urls(GetPresignedDownloadUrlsRequest { digests: chunk.to_vec() })`:
       - For each `entry` in `resp.into_inner().urls`: insert `(entry.digest, entry.url)` ONLY when `requested.contains(entry.digest.as_str())` and `crate::client::daemon::validate_presigned_download_url(&entry.url).is_ok()` (log invalid URLs at `debug` without printing the raw URL).
       - On `Code::Unimplemented` or any RPC error, log at `debug` level and `break` out of the chunk loop (keeping any valid URLs already returned by earlier chunks, matching `CasChannelPool::fetch_presigned_download_urls` at `src/client/daemon.rs:2759`).
     - Maintain `output_blobs: HashMap<String, Vec<u8>>`, `staged_output_files: HashMap<String, PathBuf>`, `seen_sizes: HashMap<String, u64>`, and lazy `staging_dir: Option<tempfile::TempDir>` + lazy `http_client: Option<reqwest::Client>`.
     - For each `output` in `&result.outputs`:
       - Skip if `omit_stub_eligible && is_stub_eligible_output(&output.rel_path)`.
       - If `let Some(&existing_size) = seen_sizes.get(&output.digest)`: verify `existing_size == output.size_bytes` (returning the same duplicate-digest size mismatch error if unequal) and `continue`.
       - If `preloaded.remove(&output.digest)` yields inline bytes, validate size and insert into `output_blobs` and `seen_sizes`.
       - Otherwise, check whether to stream to a staging file: `let presigned_url: Option<&str> = presigned_urls.get(&output.digest).map(String::as_str);` and `let use_staged = presigned_url.is_some() || output.size_bytes > DIRECT_DOWNLOAD_STAGE_THRESHOLD_BYTES;`.
       - When `use_staged` is true:
         - Lazily ensure `fs::create_dir_all(&mapping.emit_root)` and create `staging_dir` via `tempfile::Builder::new().prefix(".mr-direct-stage-").tempdir_in(&mapping.emit_root)` (same filesystem as `mapping.emit_root` so `materialize_remote_outputs` atomically renames the file with zero extra copy, and the `TempDir` cleans up automatically on drop/error).
         - If `let Some(url) = presigned_url`:
           - Lazily initialize `http_client` with `crate::client::daemon::build_presigned_http_client()`.
           - Try `crate::client::daemon::download_verified_blob_from_presigned_url_to_staging(http, url, &output.digest, output.size_bytes, staging_dir.path(), None).await`.
           - On failure, log `error = %err` at `debug` level (safe because Step 1 stripped URLs via `.without_url()`) and fall back to streaming gRPC below.
         - If not yet downloaded from presigned URL, call `crate::client::daemon::download_verified_blob_to_file_with_options(cas_client, &output.digest, output.size_bytes, staging_dir.path(), None, None, None, 0).await`, mapping `OutputDownloadError::NotFound(d) => MaterializeError::NotFound(d)`, `OutputDownloadError::Transport(s) => MaterializeError::Other(s.into())`, `OutputDownloadError::Other(e) => MaterializeError::Other(e)`.
         - Insert `(output.digest.clone(), staged_path)` into `staged_output_files` and `(output.digest.clone(), output.size_bytes)` into `seen_sizes`.
       - When `use_staged` is false:
         - Call existing `download_verified_blob(cas_client, &output.digest, output.size_bytes).await?` and insert into `output_blobs` and `seen_sizes`.
     - Pass `&staged_output_files` (instead of `&empty_staged`) to `materialize_remote_outputs(...)`. Keep `staging_dir` alive until after `materialize_remote_outputs(...)` returns so staged files exist throughout materialization and any leftovers are removed on drop.

**Tests (add `#[cfg(test)] mod tests` at the bottom of `src/client/remote_exec.rs`, constructing `CasServiceClient<CoordinatorChannel>` via `crate::transport::wrap_unauthenticated_channel(channel)`):**
- `finalize_remote_success_streams_presigned_download_and_falls_back_to_grpc`:
  1. Presigned HTTP mock returns a valid Zstd-compressed blob; verifies `finalize_remote_success` downloads via HTTP (0 `download_blob` gRPC calls), verifies BLAKE3, atomically materializes the executable output to `mapping.emit_root` (gate any Unix `0o755` mode-bit assertion with `#[cfg(unix)]` for Windows CI), and leaves zero `.mr-direct-stage-*` directories behind.
  2. Presigned HTTP mock returns HTTP 500 (or corrupt digest), AND a direct check against `download_verified_blob_from_presigned_url_to_staging` on a closed port with `?X-Amz-Signature=secret123` verifies the returned error string does **not** contain `X-Amz-Signature` or `secret123`; verifies `finalize_remote_success` transparently falls back to streaming gRPC `download_blob` and materializes cleanly.
  3. Large output (`> DIRECT_DOWNLOAD_STAGE_THRESHOLD_BYTES`) with `GetPresignedDownloadUrls` returning `Unimplemented` streams to staging via `download_verified_blob_to_file_with_options` and leaves zero `.mr-direct-stage-*` directories behind.
  4. Duplicate digest across two outputs via staged path succeeds when sizes match (copy + rename) and errors on mismatched `size_bytes`.
  5. Staged output paired with a `.d` file failing `# env-dep:` returns `MaterializeError::EnvDepMismatch` with zero outputs written to `emit_root` and zero leftover `.mr-direct-stage-*` directories.
  6. `DownloadBlob` returning `Code::NotFound` on the staged fallback path maps to `MaterializeError::NotFound`.

**Done when:**
- `RUSTFLAGS="-D warnings" cargo test --lib finalize_remote_success_streams_presigned_download_and_falls_back_to_grpc` passes.
- `RUSTFLAGS="-D warnings" cargo test --lib wrap_remote_option_env_mismatch_falls_back_locally` passes.
- `RUSTFLAGS="-D warnings" cargo check --all-targets` passes with 0 warnings.

**Commit:** `perf(client): stream presigned and large direct-mode downloads to staging files`
