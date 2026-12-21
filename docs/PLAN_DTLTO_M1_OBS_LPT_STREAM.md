# Plan: Milestone 1 (M1) — DTLTO Observability, LPT + Bounded-Locality Scheduling & Pipelined LinuxNs Materialization

## Summary

Milestone 1 delivers three immediate, high-impact Distributed ThinLTO improvements on top of current `main`: (1) actionable, bounded `rust-lld` / DTLTO stderr excerpts in `LinkFallback` reasons and `WARN` logs so remote virtual-sysroot link failures are never opaque; (2) Longest-Processing-Time (LPT) scheduling plus bounded `O(peers)` cluster-locality affinity in the coordinator DTLTO scheduler so giant straggler modules (e.g., 300+ MiB `.o` CGUs) dispatch at `t=0` and related modules cluster onto warm peers without stalling the coordinator lock; and (3) pipelined, constant-memory LinuxNs `.o` materialization on the DTLTO leader so completed `.o` objects download, verify, and stream straight to `emit_dir` while remaining backend compiles are still running.

## Prerequisites
- Clean `main` branch in `/home/sebastien/travaux/many-rusts` (`9ceca99` or later).
- Local Cargo checks MUST run with `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent`.

## Read first
- Design doc: `/home/sebastien/.gemini/antigravity/brain/42138922-a82d-4ac0-9c8f-a508b258668b/DESIGN_DTLTO_SCALE_AND_SPEED.md` (§3.1, §3.2, §6 M1)
- `proto/shardc.proto` (lines 912–956: `ThinLtoImportInput`, `ThinLtoJobSpec`, `ThinLtoBatchSubmit`)
- `src/dtlto_validate.rs` (lines 250–388: `validate_dtlto_batch_submit`, `compute_dtlto_object_cache_key`)
- `src/worker/executor.rs` (lines 215–265: `DtltoHostBridge`; lines 1610–1756: `parse_and_validate_dist_file`; lines 1928–2698: `handle_dtlto_ipc_connection`; lines 6250–6290: `LinkFallback`)
- `src/worker/safe_fs.rs` (lines 170–190, 414–500 & 576–725: `write_confined_regular_file_atomic`)
- `src/worker/runner.rs` (lines 2448–2500: `fetch_dtlto_output_object_from_cas`; lines 2663–2925: `HostGuestDtltoBridge` and `impl DtltoHostBridge for GrpcDtltoHostBridge`)
- `src/coordinator/state.rs` (lines 640–695: `WorkerSessionEntry`; lines 785–845: `DtltoBatchState`, `QueuedDtltoTask`; lines 5860–5935: `mark_dtlto_batch_inputs_ready`; lines 6447–6675: `pump_dtlto_scheduler`; lines 11220–11235: `cmp_fair_share_candidate`)

## What it is, and what it is not
- **What works when done:**
  - Remote virtual-sysroot link failures log linker stderr (and rustdoc stdout when applicable) at `WARN` and return `"virtual sysroot lld linking failed: <sanitized <=384B excerpt>"` (preserving the exact prefix and staying `<= 512 B`).
  - Leaders populate `primary_bc_raw_size` and `cluster_affinity_digest` (heaviest imported `.bc` digest) on every `ThinLtoJobSpec` at zero extra disk I/O.
  - Coordinator dispatches DTLTO miss jobs in LPT order (largest `primary_bc_raw_size` first, respecting tenant fair-share) and biases peer selection in `O(peers)` toward peers that recently compiled the same `cluster_affinity_digest` without overloading any peer.
  - LinuxNs DTLTO leaders stream `ThinLtoJobResult` items as they arrive from the coordinator and concurrently materialize `.o` files directly from worker CAS to `emit_dir` with a 64 KiB streaming buffer and strict 8-task backpressure (no multi-hundred-MiB `Vec<u8>` RAM spikes while parked at 0 slots), while deferring `compile_locally` Tier-1 fallback compiles until after `resume_dtlto_slots`.
- **Out of scope (deferred to later milestones):**
  - Moving DTLTO `.bc` / `.o` transport onto S3 presigned URLs (M2).
  - Workspace-only ThinLTO scoping (`--thinlto-scope=workspace`, M3).
  - Sticky leader routing, `zstdmt` large-ELF upload (M4), unpacked `.rlib` cache (M5), and hybrid local leader (M6a/M6b).

## Decisions this plan relies on
| ID | Summary |
|---|---|
| Design §3.1 | Preserve `"virtual sysroot lld linking failed"` prefix, cap reason `<= 512 B`, sanitize ANSI/control chars and host paths outside `/__shardc__/`, log at `WARN`. |
| Design §3.2 | LPT ordering via `primary_bc_raw_size` + `O(peers)` locality via compact `cluster_affinity_digest` (never scanning `imports` across the queue under `CoordinatorState.inner` lock). Scheduling hints MUST NOT enter `compute_dtlto_object_cache_key`. |
| Design §3.2 | Pipelined LinuxNs `.o` materialization using streaming CAS-to-`emit_dir` copy with constant 64 KiB buffer per task and backpressured 8-task concurrency; `cancel_batch` ALWAYS runs before `resume_dtlto_slots` on error; `compile_locally` jobs remain deferred until after `resume_dtlto_slots`. |

## Versions
No new dependencies are added in Milestone 1.

## Phase Dependency Graph

```text
Phase 1 (LinkFallback diagnostics + ThinLtoJobSpec proto/validation/producer)
   ├──▶ Phase 2 (Coordinator LPT + O(peers) cluster-locality DTLTO scheduler)   [parallelizable with Phase 3]
   └──▶ Phase 3 (Streaming safe_fs + pipelined constant-memory LinuxNs DTLTO)   [parallelizable with Phase 2]
```

| Phase | Files Edited |
|---|---|
| Phase 1 | `proto/shardc.proto`, `src/dtlto_validate.rs`, `src/worker/executor.rs`, `src/coordinator/service.rs`, `src/coordinator/state.rs`, `src/guest/worker.rs`, `tests/m2a2_dtlto_coordinator_and_peer_e2e.rs`, `tests/m3_dtlto_cloud_cache_and_telemetry_e2e.rs`, `tests/m5_kvm_dtlto_e2e.rs` |
| Phase 2 | `src/coordinator/state.rs` |
| Phase 3 | `src/worker/safe_fs.rs`, `src/worker/executor.rs`, `src/worker/runner.rs` |

Note: Phase 2 and Phase 3 have completely disjoint **Edit** lists and can run in parallel in separate worktrees cut from Phase 1's commit.

---

## Phase 1: Actionable `LinkFallback` Diagnostics & `ThinLtoJobSpec` Size/Cluster Contract

**Goal:** Surface bounded, sanitized linker stderr on `ClientVirtualSysroot` link failures, and add validated `primary_bc_raw_size` + `cluster_affinity_digest` scheduling hints to `ThinLtoJobSpec`.

**Edit:**
- `proto/shardc.proto`
- `src/dtlto_validate.rs`
- `src/worker/executor.rs`
- `src/coordinator/service.rs` (test struct literals only)
- `src/coordinator/state.rs` (test struct literals only)
- `src/guest/worker.rs` (test struct literals only)
- `tests/m2a2_dtlto_coordinator_and_peer_e2e.rs` (test struct literals only)
- `tests/m3_dtlto_cloud_cache_and_telemetry_e2e.rs` (test struct literals only)
- `tests/m5_kvm_dtlto_e2e.rs` (test struct literals only)

### Contracts

1. **Protobuf extension (`proto/shardc.proto`, `ThinLtoJobSpec`):**
```protobuf
message ThinLtoJobSpec {
  uint32 job_index = 1;
  string primary_bc_name = 2;
  string primary_bc_digest = 3;
  string index_bc_name = 4;
  string index_bc_digest = 5;
  repeated ThinLtoImportInput imports = 6;
  // Optional raw byte size of primary_bc (0 = unspecified, backwards compatible).
  uint64 primary_bc_raw_size = 7;
  // Optional 64-hex BLAKE3 digest of the job's heaviest imported .bc module
  // (empty = no imports or unspecified). Pure scheduling hint; NEVER hashed into cache keys.
  string cluster_affinity_digest = 8;
}
```

2. **`LinkFallback` stderr formatting contract (`src/worker/executor.rs`):**
```rust
const VIRTUAL_SYSROOT_LINK_FALLBACK_PREFIX: &str = "virtual sysroot lld linking failed";
const MAX_LINK_FALLBACK_EXCERPT_BYTES: usize = 384;
const MAX_LINK_FALLBACK_WARN_STDERR_BYTES: usize = 4096;

pub(crate) fn format_virtual_sysroot_link_fallback_reason(
    stderr: &str,
    stdout: Option<&str>,
) -> String
```
- **Exact behavior:**
  - Always returns `VIRTUAL_SYSROOT_LINK_FALLBACK_PREFIX` when no actionable line is found, or `format!("{VIRTUAL_SYSROOT_LINK_FALLBACK_PREFIX}: {excerpt}")` when found (total byte length strictly `<= 512`, well under KVM's `MAX_GUEST_ERROR_REASON_BYTES = 64 KiB`).
  - Line normalization & filtering across `stderr.lines()` chained with `stdout.into_iter().flat_map(str::lines)`:
    1. Strip ANSI CSI sequences (`\x1b[...<final byte 0x40..=0x7e>`), trim whitespace, and strip leading `"= note:"` or `"note:"` (then trim again).
    2. Skip if empty, if the line consists solely of rustc diagnostic gutter characters (`|` and whitespace), or if it is a linker command-line echo (starts with `"` or `LC_ALL=`, e.g., `"/__shardc__/bin/shardc-lld-driver" "-m64" ...`).
    3. Skip generic rustc boilerplate lines containing (case-insensitive): (`"linking with "` AND `"failed"`), `"aborting due to"`, `"some arguments are omitted"`, `"for more information"`, or `"use --verbose"`.
    4. Prefer the first remaining line containing any actionable linker/DTLTO token (case-insensitive): `ld.lld`, `rust-lld`, `shardc-lld-driver`, `dtlto`, `undefined symbol`, `cannot find`, `unable to find`, `relocation`, `out of memory`, `no space left`, `file too large`, `permission denied`, `error:`, `failed`.
    5. Fallback to the first remaining non-empty non-boilerplate line if none matched the token list.
  - Sanitization on the selected line:
    1. Replace `\t`, `\r`, `\n` with a single space and drop any other `c.is_control()`.
    2. Redact absolute Unix paths outside `/__shardc__/`: scan byte-by-byte / char-by-char; whenever `/` appears at index `0` or immediately after whitespace or any of `(`, `"`, `'`, `` ` ``, `=`, read the maximal path segment up to the next whitespace or delimiter in `)`, `"`, `'`, `` ` ``, `,`, `;`, `:` (note: stopping at `:` preserves `:line:col` suffixes cleanly). If the segment does NOT start with `"/__shardc__/"` and has length > 1 (not bare `/`), replace that segment with `"<path>"`.
    3. Collapse consecutive ASCII spaces into one space and trim.
    4. Truncate safely at a UTF-8 char boundary to `<= MAX_LINK_FALLBACK_EXCERPT_BYTES` (if truncated, slice to `<= MAX_LINK_FALLBACK_EXCERPT_BYTES - 3` at a char boundary and append `"..."`).

### Steps
1. Update `ThinLtoJobSpec` in `proto/shardc.proto` with fields `7` (`primary_bc_raw_size`) and `8` (`cluster_affinity_digest`).
2. In `src/dtlto_validate.rs`:
   - Inside `validate_dtlto_batch_submit`, for each `job` in `&submit.jobs`:
     - If `job.primary_bc_raw_size > MAX_DTLTO_SINGLE_INPUT_BYTES`, return `Err(format!("DTLTO job {} primary_bc_raw_size ({}) exceeds max ({MAX_DTLTO_SINGLE_INPUT_BYTES})", job.job_index, job.primary_bc_raw_size))`.
     - If `!job.cluster_affinity_digest.is_empty() && !is_valid_blake3_hex(&job.cluster_affinity_digest)`, return `Err(format!("DTLTO job {} has invalid cluster_affinity_digest", job.job_index))`.
   - Confirm `compute_dtlto_object_cache_key` does NOT read `primary_bc_raw_size` or `cluster_affinity_digest`.
3. In `src/worker/executor.rs`:
   - In `parse_and_validate_dist_file`:
     - Update `hash_or_cached` to return `Result<(String, u64), String>` (`(digest, size_bytes)` — both are already computed and stored in `hashed_cache`!).
     - Capture `(primary_bc_digest, primary_bc_raw_size)` from the primary `.bc`.
     - While iterating `&job.inputs[2..]`, track `heaviest_import: Option<(u64, String)>` selecting the import with the largest `imp_size` (breaking ties lexicographically by smallest `imp_digest` for determinism). Set `cluster_affinity_digest = heaviest_import.map(|(_, d)| d).unwrap_or_default()`.
     - Populate `primary_bc_raw_size` and `cluster_affinity_digest` in `ThinLtoJobSpec`.
   - Add `format_virtual_sysroot_link_fallback_reason` and a small UTF-8-safe bounded truncator for `WARN` log output (`<= MAX_LINK_FALLBACK_WARN_STDERR_BYTES`).
   - At `src/worker/executor.rs:6273-6283`:
     - Compute `let rustdoc_stdout = ctx.rustdoc_test.as_ref().map(|_| stdout_lossy.as_ref());`.
     - Compute `let reason = format_virtual_sysroot_link_fallback_reason(&stderr_lossy, rustdoc_stdout);`.
     - Upgrade `tracing::debug!` to `tracing::warn!` logging `job_id`, `missing_native_libs`, `reason`, a bounded `stderr` excerpt, and (when `rustdoc_stdout.is_some()`) a bounded `stdout` excerpt.
     - Return `ExecutionOutcome::LinkFallback { reason, missing_native_libs }`.
4. Update all existing `ThinLtoJobSpec { ... }` struct literals across `src/dtlto_validate.rs`, `src/coordinator/service.rs`, `src/coordinator/state.rs`, `src/guest/worker.rs`, `tests/m2a2_dtlto_coordinator_and_peer_e2e.rs`, `tests/m3_dtlto_cloud_cache_and_telemetry_e2e.rs`, and `tests/m5_kvm_dtlto_e2e.rs` to set `primary_bc_raw_size: 0, cluster_affinity_digest: String::new()` (no behavioral change to existing tests).

### Tests
- `dtlto_validate::tests::rejects_oversize_primary_bc_raw_size_and_invalid_cluster_affinity_digest`: verifies `primary_bc_raw_size > MAX_DTLTO_SINGLE_INPUT_BYTES` and non-hex `cluster_affinity_digest` are rejected, while `0` / valid size and `""` / 64-hex digest are accepted.
- `dtlto_validate::tests::object_cache_key_ignores_scheduling_hints`: verifies changing `primary_bc_raw_size` and `cluster_affinity_digest` produces the exact same `compute_dtlto_object_cache_key` digest.
- `worker::executor::tests::format_virtual_sysroot_link_fallback_reason_extracts_sanitizes_and_bounds`: verifies (a) preserves `"virtual sysroot lld linking failed"` prefix, (b) on realistic multi-line rustc stderr containing `error: linking with \`/__shardc__/bin/shardc-lld-driver\` failed: exit status: 1`, `  |`, `  = note:  "/__shardc__/bin/shardc-lld-driver" "-m64" ...`, `  = note: some arguments are omitted...`, `  = note: rust-lld: error: undefined symbol: foo` skips the gutter and command-line echo and extracts `rust-lld: error: undefined symbol: foo`, (c) extracts `shardc-lld-driver (dtlto): ...` messages, (d) strips ANSI escapes & control chars, (e) redacts both bare `/home/ubuntu/...` and delimited `(/home/ubuntu/src/main.rs:10)`, `"/home/ubuntu/a.o"`, `--sysroot=/home/ubuntu/sys` while preserving `/__shardc__/dtlto/...`, (f) enforces `<= 512 B` UTF-8-safe truncation on multi-byte input, (g) falls back to exact prefix when stderr has only boilerplate.
- `worker::executor::tests::parse_dist_file_populates_primary_size_and_heaviest_import_cluster`: verifies `parse_and_validate_dist_file` sets `primary_bc_raw_size` to the primary `.bc` length and `cluster_affinity_digest` to the largest import's digest (with deterministic lexicographic tie-break when two imports have equal size, and `""` when there are no imports).

### Done when
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib dtlto_validate::tests
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib format_virtual_sysroot_link_fallback_reason
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib parse_dist_file_populates_primary_size
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test m2a2_dtlto_coordinator_and_peer_e2e --test m3_dtlto_cloud_cache_and_telemetry_e2e --no-run
```

**Commit:** `dtlto(m1): add actionable link-fallback stderr and job size/cluster proto hints`

---

## Phase 2: Coordinator LPT + Bounded `O(peers)` Cluster-Locality DTLTO Scheduler

**Goal:** Dispatch largest DTLTO bitcode modules first (LPT) and bias peer assignment in `O(peers)` toward workers with recent shared-cluster affinity, without scanning per-job imports or starving/overloading peers.

**Edit:**
- `src/coordinator/state.rs`

### Contracts

1. **Bounded per-worker cluster affinity tracker on `WorkerSessionEntry` (`src/coordinator/state.rs`):**
```rust
const DTLTO_RECENT_CLUSTERS_CAP: usize = 64;
const DTLTO_LOCALITY_MAX_LOAD_SKEW: usize = 2;

#[derive(Debug, Default)]
struct DtltoClusterRing {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl DtltoClusterRing {
    fn contains(&self, cluster: &str) -> bool {
        !cluster.is_empty() && self.set.contains(cluster)
    }

    fn record(&mut self, cluster: &str) {
        if cluster.is_empty() || self.set.contains(cluster) {
            return;
        }
        if self.order.len() >= DTLTO_RECENT_CLUSTERS_CAP
            && let Some(evicted) = self.order.pop_front()
        {
            self.set.remove(&evicted);
        }
        let owned = cluster.to_string();
        self.set.insert(owned.clone());
        self.order.push_back(owned);
    }
}
```
- Add `dtlto_recent_clusters: DtltoClusterRing` to `WorkerSessionEntry` (initialized to `DtltoClusterRing::default()` at both construction sites in `src/coordinator/state.rs`).

2. **LPT + fair-share task selection & saturated fast-exit in `pump_dtlto_scheduler`:**
- In `mark_dtlto_batch_inputs_ready` (`src/coordinator/state.rs:5915`):
  - Before pushing `jobs` into `inner.dtlto_task_queue`, sort `jobs` descending by `job_spec.primary_bc_raw_size` (breaking ties by ascending `job_spec.job_index` so equal-size or legacy `0`-size jobs keep exact deterministic FIFO order).
- In `pump_dtlto_scheduler` (`src/coordinator/state.rs:6546-6636`):
  - Right after the `reserve_waiter_slot` loop (around line 6546), add saturated-cluster fast-exit: `if free_counts.values().all(|&c| c == 0) { break; }` (prevents an O(N) full-queue scan when every worker is saturated).
  - Track `let mut skipped_batches: HashSet<&str> = HashSet::new();` for batches already known to have hit `tenant_cap` in this iteration (skipping redundant `pending_resume_waiters_for_ns` checks per batch).
  - Construct `FairShareCandidateKey` with `clamped_est_ms: task.job_spec.primary_bc_raw_size` **before** building `free_candidates`.
  - If `let Some((_, best_key, _)) = best` and `cmp_fair_share_candidate(&sim_active, key, best_key) != std::cmp::Ordering::Less`, `continue;` immediately without allocating `free_candidates`!
  - Only when `best` is `None` or `key < best_key` do we compute `free_candidates` and select `chosen_peer`.

3. **`O(peers)` cluster-locality peer selection:**
- When selecting `chosen_peer` from `free_candidates` for a candidate `task`:
  - Let `min_load = free_candidates.iter().map(|w| worker_active_load(w)).min().unwrap_or(0)`.
  - Let `cluster = task.job_spec.cluster_affinity_digest.as_str()`.
  - Compare candidates `a`, `b` by:
    1. Memory requirement ordering (existing: if `task.required_min_memory_bytes > 0`, larger `max_job_memory_bytes` first).
    2. **Bounded locality bonus:** a candidate is `locality_eligible` iff `!cluster.is_empty() && w.dtlto_recent_clusters.contains(cluster) && worker_active_load(w) <= min_load.saturating_add(DTLTO_LOCALITY_MAX_LOAD_SKEW)`. Prefer `locality_eligible == true` over `false` (`b_loc.cmp(&a_loc)`).
    3. Existing `cmp_shard_worker(a, b, 500.0, Some(batch.namespace.as_str()))`.
- When dispatching the task to `chosen_peer_id` (inside Step 6 where `in_flight_dtlto_tasks.insert(...)` runs), record `peer.dtlto_recent_clusters.record(&cluster)` if `!cluster.is_empty()`.

### Steps
1. Add `DTLTO_RECENT_CLUSTERS_CAP`, `DTLTO_LOCALITY_MAX_LOAD_SKEW`, `DtltoClusterRing`, and the `dtlto_recent_clusters` field on `WorkerSessionEntry` in `src/coordinator/state.rs`.
2. Sort `jobs` by `(Reverse(job_spec.primary_bc_raw_size), job_spec.job_index)` in `mark_dtlto_batch_inputs_ready` before pushing into `inner.dtlto_task_queue`.
3. Update `pump_dtlto_scheduler` to:
   - Break immediately when `free_counts.values().all(|&c| c == 0)`.
   - Cache capped batches per iteration in `skipped_batches`.
   - Pass `clamped_est_ms: task.job_spec.primary_bc_raw_size` in `FairShareCandidateKey` and short-circuit `key >= best_key` before computing `free_candidates`.
   - Apply the `O(peers)` `locality_eligible` comparator (capped by `DTLTO_LOCALITY_MAX_LOAD_SKEW = 2`) when choosing `chosen_peer`.
   - Record `task.job_spec.cluster_affinity_digest` into `peer.dtlto_recent_clusters` upon successful dispatch.
4. Keep existing retry/OOM/exclusion behavior and fair-share wakeup priority tests 100% intact.

### Tests
- `coordinator::state::tests::dtlto_scheduler_dispatches_largest_primary_bc_first_lpt`: submit a batch with jobs of sizes `[100, 50_000, 1_000, 200_000]` to a 1-slot peer; assert dispatch order is strictly `[job 3 (200_000), job 1 (50_000), job 2 (1_000), job 0 (100)]`.
- `coordinator::state::tests::dtlto_scheduler_legacy_zero_size_preserves_fifo`: submit jobs with `primary_bc_raw_size: 0`; assert dispatch order remains `[0, 1, 2, ...]`.
- `coordinator::state::tests::dtlto_scheduler_prefers_cluster_affinity_peer_within_skew_cap`: register 2 equal-speed 4-core peers; dispatch a job with `cluster_affinity_digest = C` to peer A; submit a second job with `cluster_affinity_digest = C` while peer A has 1 active job and peer B has 0 active jobs (`skew = 1 <= 2`) -> assert peer A is chosen; now load peer A with 3 active jobs while peer B has 0 (`skew = 3 > 2`) -> assert peer B is chosen (no overload).
- `coordinator::state::tests::dtlto_cluster_ring_bounds_at_cap`: verify `DtltoClusterRing` evicts oldest entries past `DTLTO_RECENT_CLUSTERS_CAP` (64) and ignores empty strings and duplicates.

### Done when
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib coordinator::state::tests::dtlto
```

**Commit:** `dtlto(m1): add LPT and bounded O(peers) cluster-locality DTLTO scheduling`

---

## Phase 3: Pipelined LinuxNs `.o` Materialization with Constant-Memory Streaming Writes

**Goal:** Overlap `.o` downloading, verification, and atomic disk writes with remaining remote DTLTO compiles on LinuxNs leaders, streaming CAS blobs directly to `emit_dir` with a 64 KiB buffer per task and backpressured 8-task concurrency instead of buffering 300+ MiB `.o` objects in RAM.

**Edit:**
- `src/worker/safe_fs.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`

### Contracts

1. **Streaming verified atomic confined file writer (`src/worker/safe_fs.rs`):**
```rust
/// Streams bytes from `reader` (in 64 KiB chunks) into a unique `O_CREAT | O_EXCL | O_NOFOLLOW`
/// sibling temp file beneath `root_dir` at `rel_path`, verifying:
/// 1. Exact byte length == `expected_size` (fails with `InvalidData` BEFORE writing if `written + n > expected_size`),
/// 2. First `<= 64` bytes satisfy `validate_header(&header_prefix[..header_len])` (fails with `InvalidData`),
/// 3. Streaming BLAKE3 digest equals `expected_digest_hex` (fails with `InvalidData`).
/// Only after all three checks pass does it flush, close the temp file, and atomically `renameat`
/// into `rel_path`. On ANY error, unlinks the temp file before returning `Err`.
pub fn write_confined_regular_file_atomic_from_reader<R, F>(
    root_dir: &Path,
    rel_path: &Path,
    reader: &mut R,
    expected_size: u64,
    expected_digest_hex: &str,
    mode: u32,
    validate_header: F,
) -> io::Result<()>
where
    R: std::io::Read,
    F: FnOnce(&[u8]) -> Result<(), String>,
```
- **Unix implementation (`imp::write_confined_regular_file_atomic_from_reader`):**
  - Follows `imp::write_confined_regular_file_atomic` (`open_confined_dir_nofollow`, `fstatat(AT_SYMLINK_NOFOLLOW)` rejecting non-regular existing targets, unique `.tmp.write.<pid>.<seq>` with `O_CREAT | O_EXCL | O_NOFOLLOW`, `libc::fchmod(tmp_fd.as_raw_fd(), mode as libc::mode_t)` unlinking temp if `fchmod` fails).
  - Read loop with `[0u8; 64 * 1024]`: retry on `ErrorKind::Interrupted`; on `Ok(0)` break; check `written.checked_add(n as u64).is_none_or(|next| next > expected_size)` **before** calling `write_all` (returning `io::Error::new(io::ErrorKind::InvalidData, ...)` and unlinking temp); copy into `header_prefix[header_len..]` until `header_len == 64`; update `blake3::Hasher`; `tmp_file.write_all(&buf[..n])`.
  - After EOF: verify `written == expected_size`, call `validate_header(&header_prefix[..header_len])`, verify `hasher.finalize().to_hex().as_str() == expected_digest_hex` (each returning `io::ErrorKind::InvalidData` and unlinking temp on mismatch).
  - Call `tmp_file.flush()?`, `drop(tmp_file)`, then `renameat` into `leaf_c` (unlinking temp on `renameat` error).
- **Non-Unix stub (`#[cfg(not(unix))] mod imp`):** returns `io::ErrorKind::Unsupported`, matching `imp::write_confined_regular_file_atomic`.

2. **Extended `DtltoHostBridge` trait (`src/worker/executor.rs`, distinct method name to avoid `E0034` collision with `HostGuestDtltoBridge::run_batch_and_stream_results`):**
```rust
#[async_trait::async_trait]
pub trait DtltoHostBridge: Send + Sync {
    async fn submit_and_upload_missing(
        &self,
        submit: crate::proto::ThinLtoBatchSubmit,
        digest_to_host_file: HashMap<String, ConfinedHostFile>,
    ) -> Result<(), String>;

    async fn run_batch_and_collect_results(
        &self,
        batch_id: &str,
        parent_job_id: &str,
        job_count: usize,
    ) -> Result<DtltoBatchExecutionOutcome, String>;

    /// Signal inputs ready and stream each `ThinLtoJobResult` into `result_tx` as it arrives.
    /// Default implementation delegates to `run_batch_and_collect_results` and forwards results.
    async fn run_batch_and_stream_job_results(
        &self,
        batch_id: &str,
        parent_job_id: &str,
        job_count: usize,
        result_tx: tokio::sync::mpsc::Sender<crate::proto::ThinLtoJobResult>,
    ) -> Result<(), String> {
        let outcome = self
            .run_batch_and_collect_results(batch_id, parent_job_id, job_count)
            .await?;
        for res in outcome.results {
            if result_tx.send(res).await.is_err() {
                return Err("DTLTO result receiver dropped".to_string());
            }
        }
        Ok(())
    }

    async fn download_output_object(
        &self,
        digest: &str,
        expected_raw_size: u64,
    ) -> Result<Vec<u8>, String>;

    /// Materializes a CAS-backed `.o` directly to `emit_dir/out_rel`, verifying exact size,
    /// BLAKE3 digest, and target object header before atomic rename.
    async fn materialize_output_object_to_file(
        &self,
        digest: &str,
        expected_raw_size: u64,
        emit_dir: &Path,
        out_rel: &Path,
        target_triple: &str,
    ) -> Result<(), String> {
        let bytes = self
            .download_output_object(digest, expected_raw_size)
            .await?;
        let expected_digest = digest.to_string();
        let emit_dir_c = emit_dir.to_path_buf();
        let out_rel_c = out_rel.to_path_buf();
        let target_c = target_triple.to_string();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            if bytes.len() as u64 != expected_raw_size {
                return Err(format!(
                    "DTLTO output size mismatch: expected {expected_raw_size}, got {}",
                    bytes.len()
                ));
            }
            let actual_digest = blake3::hash(&bytes).to_hex().to_string();
            if actual_digest != expected_digest {
                return Err(format!(
                    "DTLTO output digest mismatch: expected {expected_digest}, got {actual_digest}"
                ));
            }
            if !crate::worker::clang::is_valid_object_for_target(&bytes, &target_c) {
                return Err(format!(
                    "DTLTO output is not a valid object for target {target_c}"
                ));
            }
            safe_fs::write_confined_regular_file_atomic(&emit_dir_c, &out_rel_c, &bytes, 0o644)
                .map_err(|e| format!("DTLTO failed atomic write to {}: {e}", out_rel_c.display()))
        })
        .await
        .map_err(|e| format!("DTLTO materialize task panicked: {e}"))?
    }

    async fn cancel_batch(&self, batch_id: &str, parent_job_id: &str, reason: &str);
}
```

3. **`GrpcDtltoHostBridge` overrides (`src/worker/runner.rs`):**
- `run_batch_and_stream_job_results`:
  - Keeps `_mb_guard` armed until return, removes `rx` from `active_rxs`, sends `ThinLtoBatchInputsReady`.
  - Loops `received < job_count` using biased `tokio::select!`:
    - `_ = result_tx.closed() => { self.cancel_batch_inner(batch_id, parent_job_id, "DTLTO result receiver dropped").await; return Err("DTLTO result receiver dropped".to_string()); }`
    - `ev = rx.recv() => { ... }` (validates `batch_id`/`parent_job_id` on `JobResult`, calls `result_tx.send(res).await` cancelling on `Err`, handles late `RequestBlobs` rejection and `None` stream close by cancelling and returning `Err`).
- `run_batch_and_collect_results`:
  - Allocates `let (tx, mut rx) = tokio::sync::mpsc::channel(job_count.max(1));`, calls `self.run_batch_and_stream_job_results(batch_id, parent_job_id, job_count, tx).await?`, and drains `rx` into `results` (zero deadlock even for `job_count == 0` or `job_count == 8_192`, zero `E0034` ambiguity!).
- `materialize_output_object_to_file`:
  - Validates `is_valid_blake3_hex(digest)`, `1..=MAX_BITCODE_OBJECT_BYTES`, and `crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&target_triple)` (documenting that streaming 64-byte header validation relies on DTLTO supporting Linux ELF64 targets only, where `is_valid_object_for_target` inspects bytes `0..64`).
  - Calls `pull_digests_into_cas_singleflight(&self.cas_pool, &self.sandbox_mgr, [digest.to_string()]).await`.
  - Inside `spawn_blocking` (keeping `pins` alive across the full copy!): opens confined CAS blob via `safe_fs::open_confined_regular_file` and streams directly into `emit_dir/out_rel` via `safe_fs::write_confined_regular_file_atomic_from_reader(..., |hdr| if crate::worker::clang::is_valid_object_for_target(hdr, &target_c) { Ok(()) } else { Err(...) })`. Zero whole-file `Vec<u8>` allocation!

4. **Deadlock-free pipelined coordination in `handle_dtlto_ipc_connection` (`src/worker/executor.rs`, `Distribute` path `:2196-2380`):**
- Constants: `const DTLTO_MATERIALIZE_CONCURRENCY: usize = 8;`, `const DTLTO_RESULT_CHANNEL_CAP: usize = 64;`.
- Exact state machine (NO ambiguous `join!`/`select!` choice):
  1. Create `let (result_tx, mut result_rx) = tokio::sync::mpsc::channel(DTLTO_RESULT_CHANNEL_CAP);`.
  2. Create and pin the producer future: `let mut producer_fut = Box::pin(dtlto_cfg.bridge.run_batch_and_stream_job_results(&batch_id, &job_id, job_count, result_tx));` and track `let mut producer_res: Option<Result<(), String>> = None;`.
  3. Track `seen: Vec<bool> = vec![false; job_count]`, `received_count: usize = 0`, `local_jobs: Vec<usize> = Vec::new()`, `remote_tasks: tokio::task::JoinSet<Result<(), String>> = JoinSet::new()`, `rx_closed = false`, `first_err: Option<String> = None`.
  4. Loop while `first_err.is_none() && (producer_res.is_none() || !rx_closed || !remote_tasks.is_empty())`:
     ```rust
     tokio::select! {
         biased;
         Some(joined) = remote_tasks.join_next(), if !remote_tasks.is_empty() => {
             match joined {
                 Ok(Ok(())) => {}
                 Ok(Err(e)) => { first_err = Some(e); }
                 Err(e) => { first_err = Some(format!("DTLTO remote materialize task panicked: {e}")); }
             }
         }
         res = &mut producer_fut, if producer_res.is_none() => {
             match res {
                 Ok(()) => { producer_res = Some(Ok(())); }
                 Err(e) => {
                     producer_res = Some(Err(e.clone()));
                     first_err = Some(e);
                 }
             }
         }
         maybe_res = result_rx.recv(), if !rx_closed && remote_tasks.len() < DTLTO_MATERIALIZE_CONCURRENCY => {
             match maybe_res {
                 Some(res) => {
                     // Validate batch_id, parent_job_id, job_index < job_count, !seen[idx].
                     // Mark seen[idx] = true; received_count += 1;
                     // If res.compile_locally -> local_jobs.push(idx);
                     // Else validate obj_raw_size (1..=MAX_BITCODE_OBJECT_BYTES) & obj_digest,
                     // then spawn onto remote_tasks:
                     //   - non-empty obj_zstd_inline -> decompress + verify size/digest/ELF + write_confined_regular_file_atomic
                     //   - empty obj_zstd_inline -> bridge_c.materialize_output_object_to_file(...)
                 }
                 None => { rx_closed = true; }
             }
         }
     }
     ```
  5. After loop exits:
     - **Drop `producer_fut` and `result_rx` first** (immediately stops even mock/non-watching bridges on consumer error!).
     - If `first_err.is_some()`: call `remote_tasks.abort_all(); while remote_tasks.join_next().await.is_some() {}` (ensuring zero lingering `spawn_blocking` writes race with cleanup!).
     - Else if `received_count != job_count`: set `first_err = Some(format!("DTLTO batch {batch_id} returned {received_count} results, expected {job_count}"))`.
  6. **Strict `cancel_batch` → clear `active_batch_id` → `resume_dtlto_slots` ordering:**
     - If `let Some(err) = first_err`:
       1. `dtlto_cfg.bridge.cancel_batch(&batch_id, &job_id, &err).await;` (**BEFORE** clearing `active_batch_id` and **BEFORE** `resume_dtlto_slots`!).
       2. `*abort_state.active_batch_id.lock().unwrap_or_else(|e| e.into_inner()) = None;`
       3. Call `resume_dtlto_slots(slot_control_tx.as_ref(), cgroup_guard).await` (returning `DtltoConnOutcome::Fatal` if `None`).
       4. Clean up intermediates (`cleanup_dtlto_intermediates_async`), send `LldDtltoIpcResponse { ok: false, fallback_whole_link: true, error: err.clone() }`, and return `DtltoConnOutcome::Done`.
     - On `Ok` (`first_err.is_none()`):
       1. `*abort_state.active_batch_id.lock().unwrap_or_else(|e| e.into_inner()) = None;`
       2. Call `resume_dtlto_slots(slot_control_tx.as_ref(), cgroup_guard).await` (returning `DtltoConnOutcome::Fatal` if `None`).
       3. Run Tier-1 `local_jobs` (if non-empty) using the existing Tier-1 execution block, then send `LldDtltoIpcResponse { ok: true, ... }` (or clean up & send `fallback_whole_link: true` if Tier-1 fails).

### Steps
1. Implement `write_confined_regular_file_atomic_from_reader` (Unix + non-Unix stub) in `src/worker/safe_fs.rs`.
2. Add defaulted `run_batch_and_stream_job_results` and `materialize_output_object_to_file` methods to `DtltoHostBridge` in `src/worker/executor.rs`.
3. Implement `run_batch_and_stream_job_results` and `materialize_output_object_to_file` on `GrpcDtltoHostBridge` in `src/worker/runner.rs` (refactoring `run_batch_and_collect_results` to delegate to `run_batch_and_stream_job_results` with `mpsc::channel(job_count.max(1))`).
4. Refactor the `Distribute` path of `handle_dtlto_ipc_connection` in `src/worker/executor.rs` to run the exact pipelined `select!` state machine above, preserving `cancel_batch` → clear `active_batch_id` → `resume_dtlto_slots` → Tier-1 `local_jobs` ordering.

### Tests
- `worker::safe_fs::tests::write_confined_from_reader_verifies_size_digest_header_and_cleans_tmp`:
  - Happy path writes valid 128 KiB multi-chunk ELF file atomically (`0o644`).
  - Size mismatch (shorter or longer than `expected_size`) returns `InvalidData` and leaves zero `.tmp.write.*` leftovers or target file.
  - BLAKE3 mismatch returns `InvalidData` and leaves zero leftovers.
  - Header validator failure returns `InvalidData` and leaves zero leftovers.
  - Pre-existing symlink target is rejected (`InvalidInput`) without following symlink.
- `worker::executor::tests::dtlto_pipelined_materialization_starts_before_batch_completes`: using a custom streaming `DtltoHostBridge` that sends job 0 immediately and blocks job 1 on a `Notify` triggered only when job 0's `.o` appears on disk in `emit_dir`, proves job 0 materializes *before* job 1 is sent (deadlock-free streaming proof!).
- `worker::executor::tests::dtlto_pipelined_materialization_aborts_and_cancels_on_corrupt_object`: verifies a corrupt/mismatched `.o` on job 0 immediately drops the blocked producer (even when job 1 is never sent), invokes `cancel_batch` BEFORE `resume_dtlto_slots`, cleans up intermediates, and sends `fallback_whole_link: true`.
- `worker::executor::tests::dtlto_pipelined_defers_local_fallback_jobs_until_after_resume`: verifies `compile_locally = true` results are collected during streaming and only executed after `resume_dtlto_slots`.

### Done when
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::safe_fs::tests
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::executor::tests::dtlto
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test m2a2_dtlto_coordinator_and_peer_e2e --test m2b_dtlto_link_leader_e2e --test m3_dtlto_cloud_cache_and_telemetry_e2e
```

**Commit:** `dtlto(m1): pipeline LinuxNs .o materialization with constant-memory streaming writes`
