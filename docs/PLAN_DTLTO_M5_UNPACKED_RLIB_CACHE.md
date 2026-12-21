# Plan: Milestone 5 — Worker Content-Addressed Unpacked `.rlib` Cache (Lever 2)

## Summary

Milestone 5 implements Lever 2 from [DESIGN_DTLTO_SCALE_AND_SPEED.md](file:///home/sebastien/.gemini/antigravity/brain/42138922-a82d-4ac0-9c8f-a508b258668b/DESIGN_DTLTO_SCALE_AND_SPEED.md): a bounded, pin-guarded, LRU-evicted, host-managed unpacked `.rlib` cache on LinuxNs workers keyed by `(rlib_blake3_digest, extract_embedded_llvmbc)` (including zero-I/O `PureNative` negative entries for native-only `.rlib`s), paired with mounting `/__shardc__/dtlto` read-only (`--ro-bind`) and staging `.bc` / native `.o` inputs from the trusted worker host over `dtlto.sock` (`LldDtltoIpcRequest::StageInputs`). This preserves the single canonical `/__shardc__/dtlto/<blake3>.bc` `MODULE_PATH` contract (100% peer & Cloud ThinLTO Object Cache compatibility), prevents cross-tenant `chmod` inode poisoning (`EROFS`), avoids re-hashing gigabytes of `.rlib`s by reusing `ExecuteRequest.input_manifest` digests (extracted *before* `input_manifest` moves into `SandboxManager::materialize`, plus an immutable path/mtime/size cache for Rust toolchain sysroot `.rlib`s), and turns repeated link-time `.rlib` extraction into microseconds of `hard_link()` syscalls.

## Prerequisites

- Milestones 1–4 merged on `main` (`d78269e` or later).
- Linux host with `cargo test` (and `bwrap` for sandboxed LinuxNs integration tests).

## Read First

- [DESIGN_DTLTO_SCALE_AND_SPEED.md](file:///home/sebastien/.gemini/antigravity/brain/42138922-a82d-4ac0-9c8f-a508b258668b/DESIGN_DTLTO_SCALE_AND_SPEED.md) — Section 3.6 ("Worker Content-Addressed Unpacked `.rlib` Cache"), Decision D7, and Section 6 Milestone 5.
- [src/worker/rlib_unpack.rs](file:///home/sebastien/travaux/many-rusts/src/worker/rlib_unpack.rs) — `unpack_rlibs_for_dtlto` (~L626–L960), `stream_slice_to_temp` (~L430–L498), `stage_bitcode_slice` (~L501), `stage_native_slice` (~L569), `scan_ar_members`, `is_excluded_builtins_rlib`, `is_skipped_rlib_member`.
- [src/worker/tree_cache.rs](file:///home/sebastien/travaux/many-rusts/src/worker/tree_cache.rs) — `WorkerTreeCache::open`, `put_bundle` (~L255–L348), `evict_locked` (~L408–L421), `parse_tree_dir_path`, `TreePinGuard`, `TempDirGuard`.
- [src/worker/safe_fs.rs](file:///home/sebastien/travaux/many-rusts/src/worker/safe_fs.rs) — `open_confined_regular_file` (`O_NOFOLLOW | O_NONBLOCK` + `fstat` `S_IFREG`).
- [src/worker/sandbox.rs](file:///home/sebastien/travaux/many-rusts/src/worker/sandbox.rs) — `SandboxManager` (~L20), `SandboxManager::new` (~L81–L135), `make_dirs_writable` (~L58), `collect_staged_ws_extra_files`, `validate_symlink_target` (~L836).
- [src/worker/bwrap.rs](file:///home/sebastien/travaux/many-rusts/src/worker/bwrap.rs) — `BwrapMountSpec` (~L19–L55), RO/RW mounts (~L1610–L1718), and all 13 `BwrapMountSpec` test literals.
- [src/worker/lld_driver.rs](file:///home/sebastien/travaux/many-rusts/src/worker/lld_driver.rs) — `ENV_LLD_DTLTO_*` (~L19–L34), `LldDtltoIpcRequest` / `LldDtltoIpcResponse` / `DtltoDriverConfig` (~L35–L58), `run_dtlto_distributor_inner` (~L2250), `send_cleanup_for_fallback_and_wait` (~L2338), `run_lld_driver_inner` (~L2639–L2790), env loading (~L2913–L2935), and 5 `DtltoDriverConfig` test literals (~L5298–L5549).
- [src/worker/executor.rs](file:///home/sebastien/travaux/many-rusts/src/worker/executor.rs) — `MAX_DTLTO_IPC_REQUEST_BYTES` / `MAX_DTLTO_IPC_ACCEPTS_PER_JOB` (~L47–L48), `DtltoLinkLeaderConfig` (~L408), `DtltoAbortState` / `DtltoConnOutcome` (~L1736–L1752), `cleanup_dtlto_intermediates` (~L2112), `cleanup_dtlto_abort_state` (~L2193), `handle_dtlto_ipc_connection` (~L2261–L2550), `should_strip_dtlto_env_key` (~L4282), LinuxNs env & `BwrapMountSpec` (~L5073–L5268), non-ns env removal (~L5305), IPC accept loop (~L6217–L6247), transparent retry (`~L6592`), and 6 test calls to `handle_dtlto_ipc_connection` (`~L15084–L16428`).
- [src/worker/runner.rs](file:///home/sebastien/travaux/many-rusts/src/worker/runner.rs) — `req.input_manifest` move into `materialize` (~L9627–L9665) and `DtltoLinkLeaderConfig` construction (~L10001–L10027).
- [src/guest/worker.rs](file:///home/sebastien/travaux/many-rusts/src/guest/worker.rs) — guest `DtltoLinkLeaderConfig` literal (~L2212).
- [tests/m2b_dtlto_link_leader_e2e.rs](file:///home/sebastien/travaux/many-rusts/tests/m2b_dtlto_link_leader_e2e.rs) — E2E `DtltoLinkLeaderConfig` literal (~L2546).

## What It Is, and What It Is Not

- **What works when done:**
  - Every LinuxNs worker opens a bounded, pin-guarded, LRU-evicted `RlibUnpackCache` under `<cas_dir>/rlib_unpack` (with `<cas_dir>/rlib_unpack_tmp` crash recovery), holding unpacked `0444` bitcode & native `.o` members and zero-file `PureNative` negative manifests keyed by `(rlib_blake3_digest, extract_embedded_llvmbc)`.
  - LinuxNs DTLTO leader jobs mount `/__shardc__/dtlto` with `--ro-bind <dtlto_host_dir> /__shardc__/dtlto` and set `SHARDC_LLD_DTLTO_HOST_STAGE=1`.
  - `shardc-lld-driver` sends `LldDtltoIpcRequest::StageInputs` over `/__shardc__/dtlto.sock` to the trusted worker host, which strictly validates and confines sandbox paths (rejecting symlink escapes, cross-root `deps -> emit` poisoning, and FIFOs), resolves `.rlib` BLAKE3 digests without re-hashing (from `ExecuteRequest.input_manifest` captured prior to materialization, or a host `(canonical_host_path, mtime, len) -> digest` memo cache for immutable toolchain/tree-bundle `.rlib`s), hardlinks cached `0444` members into `<dtlto_host_dir>` (with `EXDEV` copy fallback), stages positional `.o` bitcode files, supports cooperative cancellation/timeout with zero detached OS threads, and returns `rewritten_args` + counts.
  - KVM workers and non-LinuxNs local executors keep in-process `unpack_rlibs_for_dtlto` untouched.
- **What is out of scope:**
  - KVM guest-local scratch `.rlib` unpack cache (deferred per design doc Sec 3.6 & Sec 5.3).
  - Hybrid local-leader DTLTO (Milestones 6a / 6b).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D7** | Mount `/__shardc__/dtlto` itself as `--ro-bind` on LinuxNs leaders with host-IPC staging + `(rlib_digest, extract_embedded_llvmbc)` cache key. Preserves `/__shardc__/dtlto/<blake3>.bc` single-root `MODULE_PATH`, prevents cross-tenant `chmod` inode poisoning (`EROFS`), avoids re-hashing 4 GiB `.rlib`s, and keeps explicit vs transparent DTLTO cache entries disjoint. |
| **Sec 5.3** | LinuxNs workers only in M5; KVM unchanged. |

## Versions

No new dependencies.

## Phase Dependency Graph

```text
Phase 1 (RlibUnpackCache + Host Staging Engine + SandboxManager)
  [src/worker/rlib_unpack.rs, src/worker/sandbox.rs]
        │
        ▼
Phase 2 (--ro-bind /__shardc__/dtlto + Host-IPC StageInputs Wiring)
  [src/worker/bwrap.rs, src/worker/lld_driver.rs, src/worker/executor.rs,
   src/worker/runner.rs, src/guest/worker.rs, tests/m2b_dtlto_link_leader_e2e.rs]
```

*(Sequential because Phase 2 consumes `RlibUnpackCache`, `RlibUnpackPinGuard`, `HostStagePathRoots`, and `stage_dtlto_inputs_with_cache` introduced in Phase 1.)*

---

## Phase 1: Content-Addressed `RlibUnpackCache` & Host Staging Engine

**Goal:** Implement the bounded, pin-guarded, LRU-evicted `RlibUnpackCache` (with race-free `WorkerTreeCache`-style `0700 -> rename -> 0555` publication, `PureNative` negative caching, strict per-root symlink/FIFO confinement, and cooperative cancellation) and the host-side `stage_dtlto_inputs_with_cache` staging engine in `src/worker/rlib_unpack.rs`, and wire `rlib_unpack_cache` into `SandboxManager`.

**Edit:**
- `src/worker/rlib_unpack.rs`
- `src/worker/sandbox.rs`

**Contracts:**

In `src/worker/rlib_unpack.rs`:

```rust
pub const DEFAULT_RLIB_UNPACK_CACHE_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB
pub const RLIB_UNPACK_PIN_GRACE: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_SYSROOT_DIGEST_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RlibUnpackCacheKey {
    pub rlib_digest: String,
    pub extract_embedded_llvmbc: bool,
}

impl RlibUnpackCacheKey {
    /// Returns safe directory name `{rlib_digest}_e{0|1}` (67 ASCII chars).
    pub fn dir_name(&self) -> String {
        format!(
            "{}_e{}",
            self.rlib_digest,
            if self.extract_embedded_llvmbc { 1 } else { 0 }
        )
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CachedRlibMember {
    Bitcode {
        file_name: String, // single-component "m{idx}.bc"
        digest: String,    // 64-hex BLAKE3 of extracted bitcode payload
        size_bytes: u64,
    },
    Native {
        file_name: String, // single-component "m{idx}.o"
        digest: String,    // 64-hex BLAKE3 of native ELF member
        size_bytes: u64,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CachedRlibManifest {
    pub version: u32, // must be 1
    pub pure_native: bool,
    pub members: Vec<CachedRlibMember>,
}

#[derive(Debug)]
pub struct RlibUnpackPinGuard {
    cache: std::sync::Arc<RlibUnpackCache>,
    key: RlibUnpackCacheKey,
}

#[derive(Debug)]
pub struct RlibUnpackCache {
    inner: std::sync::Mutex<RlibUnpackCacheIndex>,
    root_dir: PathBuf, // <cas_dir>/rlib_unpack
    tmp_dir: PathBuf,  // <cas_dir>/rlib_unpack_tmp
    max_bytes: u64,
    pin_grace: std::time::Duration,
    /// Memoizes `(canonical_host_path, mtime_nanos, size_bytes) -> blake3_digest`
    /// for immutable host-mounted .rlib files not directly listed in `input_manifest`
    /// (e.g. Rust toolchain sysroot `libstd-*.rlib` / `libcore-*.rlib` or TreeBundle `.rlib`s).
    host_file_digests: std::sync::Mutex<HashMap<PathBuf, (u128, u64, String)>>,
}

/// Allowed host roots for translating in-sandbox paths during LinuxNs host-side DTLTO staging.
#[derive(Debug, Clone)]
pub struct HostStagePathRoots {
    pub job_dir: PathBuf,
    pub rustc_sysroot: PathBuf,
    pub canonical_ws_rel_dir: Option<String>,
    pub real_manifest_dir_mount: Option<String>,
    pub real_out_dir_mount: Option<String>,
}

#[derive(Debug)]
pub struct HostStageOutcome {
    pub outcome: UnpackRlibsOutcome,
    pub pins: Vec<RlibUnpackPinGuard>,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub pure_native_hits: usize,
}
```

Key methods on `RlibUnpackCache`:
```rust
impl RlibUnpackCache {
    pub fn open(cas_dir: &Path, max_bytes: u64) -> anyhow::Result<std::sync::Arc<Self>>;

    #[cfg(test)]
    pub(crate) fn open_with_grace(
        cas_dir: &Path,
        max_bytes: u64,
        pin_grace: std::time::Duration,
    ) -> anyhow::Result<std::sync::Arc<Self>>;

    /// Computes or returns cached BLAKE3 digest for an immutable host `.rlib` file (opening
    /// with `O_NONBLOCK`, checking `file.metadata().is_file()` via `fstat`, and streaming in
    /// 64 KiB chunks while checking `cancel`). When `memoize` is `true` (persistent
    /// `rustc_sysroot` files), memoizes `(canonical_path, mtime_nanos, len) -> blake3_digest`
    /// (clearing the map if it exceeds `MAX_SYSROOT_DIGEST_CACHE_ENTRIES`); when `false`
    /// (ephemeral per-job `job_dir` TreeBundle files), hashes without polluting the persistent
    /// sysroot map.
    pub fn resolve_immutable_rlib_digest(
        &self,
        host_path: &Path,
        memoize: bool,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<String, UnpackRlibsError>;

    /// Looks up `(rlib_digest, extract_embedded_llvmbc)` in cache (validating `key.rlib_digest`
    /// via `CasStore::validate_digest` first). On hit, pins the entry, validates on-disk
    /// `manifest.json` + member files (evicting/returning `None` if corrupt), updates LRU
    /// recency, and returns `(entry_dir, manifest, pin_guard)`.
    pub fn get_and_pin(
        self: &std::sync::Arc<Self>,
        key: &RlibUnpackCacheKey,
    ) -> Result<Option<(PathBuf, CachedRlibManifest, RlibUnpackPinGuard)>, UnpackRlibsError>;

    /// Returns a pinned cache entry for `key`, unpacking `rlib_host_path` on miss using
    /// `WorkerTreeCache`'s race-free locking protocol (holding `self.inner` across re-check,
    /// orphan trash move, `0o700 -> rename -> 0o555`, index insertion with `pin_count: 1`,
    /// and victim `0o700 -> rename` into `tmp_dir/evict-*`, deleting trash dirs outside mutex).
    pub fn get_or_unpack_and_pin(
        self: &std::sync::Arc<Self>,
        rlib_host_path: &Path,
        key: &RlibUnpackCacheKey,
        max_rlib_extract_bytes: u64,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<(PathBuf, CachedRlibManifest, RlibUnpackPinGuard, bool /* cache_hit */), UnpackRlibsError>;
}
```

Host staging entrypoint:
```rust
#[allow(clippy::too_many_arguments)]
pub fn stage_dtlto_inputs_with_cache(
    lld_args: &[String],
    sandbox_cwd: &str,
    dtlto_host_dir: &Path,
    canonical_dtlto_dir: &str,
    max_staged_bytes: u64,
    extract_embedded_llvmbc: bool,
    roots: &HostStagePathRoots,
    input_rlib_digests: &HashMap<String, String>,
    cache: &std::sync::Arc<RlibUnpackCache>,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<HostStageOutcome, UnpackRlibsError>
```

**Steps:**
1. **Refactor cooperative cancellation + shared direct `.rlib` extraction in `src/worker/rlib_unpack.rs`:**
   - Add an optional `cancel: Option<&AtomicBool>` parameter to `stream_slice_to_temp` (checked every 64 KiB read iteration; returns `Err(UnpackRlibsError::Fallback("DTLTO input staging cancelled".to_string()))` if `cancel.is_some_and(|c| c.load(Ordering::Acquire))`), and thread it cleanly through `stage_bitcode_slice` and `stage_native_slice` (existing `unpack_rlibs_for_dtlto` passes `None`).
   - Extract the `.rlib` archive extraction body currently inline at `rlib_unpack.rs:725–906` into a private helper `unpack_single_rlib_direct(mut file: File, orig_arg: &str, in_start_lib: bool, whole_archive: bool, extract_embedded_llvmbc: bool, ...)` taking an **already-opened** `File` (so both `unpack_rlibs_for_dtlto` and the uncached writable-root branch of `stage_dtlto_inputs_with_cache` share the exact same extraction logic without reopening writable paths!).
2. **Implement `RlibUnpackCache` and `RlibUnpackPinGuard` in `src/worker/rlib_unpack.rs`:**
   - Mirror `WorkerTreeCache` (`src/worker/tree_cache.rs:85–348, 408–421`) exactly:
     - `entry_dir_path(&self, key: &RlibUnpackCacheKey) -> Result<PathBuf, UnpackRlibsError>`: validate `CasStore::validate_digest(&key.rlib_digest)` BEFORE slicing `&key.rlib_digest[0..2]` / `[2..4]`; return `self.root_dir.join(&d[0..2]).join(&d[2..4]).join(key.dir_name())`.
     - `parse_cache_entry_path(root_dir: &Path, entry_path: &Path) -> Option<RlibUnpackCacheKey>`: verify depth-3 layout `<ab>/<cd>/<64hex>_e<0|1>` where `<ab> == &digest[0..2]` and `<cd> == &digest[2..4]` and `CasStore::validate_digest(digest).is_ok()`.
     - `load_and_validate_manifest(entry_dir: &Path) -> Option<(CachedRlibManifest, u64 /* total_bytes */)>`: verify `entry_dir.join("manifest.json")` via `fs::symlink_metadata` (`is_file()`) before reading, deserialize it, and enforce:
       - `manifest.version == 1`,
       - if `manifest.pure_native`, then `manifest.members.is_empty()`,
       - for every member: `file_name` is a single `Component::Normal` (no `/`, no `..`, not `"manifest.json"`), `CasStore::validate_digest(digest).is_ok()`, `entry_dir.join(file_name)` exists as a regular file (`symlink_metadata` `is_file()`), and its size matches `size_bytes`.
       - Return `(manifest, sum_of_member_sizes_plus_manifest_len)`.
     - `open_with_grace(cas_dir, max_bytes, pin_grace)` (and `open(cas_dir, max_bytes)` delegating with `RLIB_UNPACK_PIN_GRACE`):
       - Create `rlib_unpack` and `rlib_unpack_tmp`; sweep all stale files/dirs in `rlib_unpack_tmp` (calling `make_dirs_writable` before `remove_dir_all`).
       - Walk depth-3 dirs in `rlib_unpack`: validate via `parse_cache_entry_path` + `load_and_validate_manifest`. Any corrupt/incomplete entry is purged best-effort (`make_dirs_writable` + `remove_dir_all`). Valid entries are inserted into `RlibUnpackCacheIndex` ordered by directory mtime.
     - `get_and_pin(&Arc<Self>, key)`:
       - Validate `key.rlib_digest` first; compute `final_dir`.
       - Lock `self.inner`: if `entries.contains_key(key)`, check `load_and_validate_manifest(&final_dir)`:
         - If valid: increment `pin_count`, extend `grace_until = grace_until.max(now + self.pin_grace)`, update `last_used_seq`, return `Ok(Some((final_dir, manifest, RlibUnpackPinGuard { cache: Arc::clone(self), key: key.clone() })))`.
         - If corrupt/missing on disk: remove from `entries`, subtract `size_bytes` from `total_bytes`, move orphaned `final_dir` (after `chmod 0o700`) to `tmp_dir/evict-<uuid>`, drop lock, delete trash dir, return `Ok(None)` so caller re-unpacks cleanly.
     - `get_or_unpack_and_pin(&Arc<Self>, rlib_host_path, key, max_rlib_extract_bytes, cancel)`:
       - First call `get_and_pin(key)`. If `Some`, return `(dir, manifest, pin, true)`.
       - On miss (outside `self.inner` mutex):
         - Open `rlib_host_path` with `O_NONBLOCK` (`#[cfg(unix)]` `OpenOptionsExt::custom_flags(libc::O_NONBLOCK)`) and check `meta.is_file()` (prevents FIFO hang even on RO roots).
         - Create private temp dir `self.tmp_dir.join(format!("unpack-{}", Uuid::new_v4()))` at mode `0o700`, guarded by RAII `TempDirGuard` (calls `make_dirs_writable` + `remove_dir_all` on drop unless disarmed).
         - Run Pass 1 `scan_ar_members` validation (checking `cancel` on every member).
         - If `bitcode_members == 0`: write `manifest.json` (`version: 1, pure_native: true, members: []`).
         - Otherwise: extract each `RawBitcode` / `EmbeddedLlvmbc` to `m{idx}.bc` and `NativeElf` to `m{idx}.o` via `stream_slice_to_temp(..., Some(cancel))` (enforcing `max_rlib_extract_bytes` with `checked_add`), then write `manifest.json`.
         - Chmod every regular file in `temp_dir` (including `manifest.json`) to `0o444`, keeping `temp_dir` itself at **`0o700`** (NOT `0o555` yet — Linux cross-parent `rename(2)` requires `0o200` on the moved dir!).
       - Lock `self.inner` (exact `WorkerTreeCache::put_bundle` protocol):
         - Re-check if `inner.entries.contains_key(key)` and `load_and_validate_manifest(&final_dir)` is `Some((existing_manifest, _))`: if another thread won the race, increment `pin_count`, refresh grace/seq, drop `temp_dir` via `TempDirGuard`, and return `(final_dir, existing_manifest, pin, true)`!
         - Create sharded parent `final_dir.parent()`; if an orphaned `final_dir` exists on disk, `chmod 0o700` it and `fs::rename(&final_dir, &self.tmp_dir.join(format!("evict-{}", Uuid::new_v4())))` into `trash_dirs`.
         - `fs::rename(&temp_dir, &final_dir)`, disarm `TempDirGuard`, then `fs::set_permissions(&final_dir, Permissions::from_mode(0o555))`!
         - Insert `RlibUnpackEntry { size_bytes, pin_count: 1, grace_until: now + self.pin_grace, last_used_seq }` (where `size_bytes` is the sum of member file bytes plus `manifest_bytes.len()`, so `PureNative` entries have non-zero size matching restart reload), add to `total_bytes`, and run `evict_locked` (for unpinned entries with `now >= grace_until` in ascending `last_used_seq` order while `total_bytes > self.max_bytes`, `chmod 0o700` each victim and `rename` to `tmp_dir/evict-<uuid>` into `trash_dirs` while still holding mutex).
       - Outside mutex: delete all `trash_dirs` (`make_dirs_writable` + `remove_dir_all`) and return `(final_dir, manifest, pin, false)`.
     - `hardlink_or_copy_readonly(src: &Path, dst: &Path) -> std::io::Result<()>`: attempt `fs::hard_link(src, dst)`; on `io::Error::raw_os_error() == Some(libc::EXDEV)`, copy to a unique sibling temp file in `dst.parent()`, chmod `0o444`, and `fs::rename` to `dst`.
3. **Implement strict per-root sandbox-to-host path translation in `src/worker/rlib_unpack.rs`:**
   - Define `enum ResolvedSandboxFile`:
     - `ReadOnly { host_path: PathBuf, canonical_manifest_key: Option<String> }`
     - `Writable { root_dir: PathBuf, rel_path: PathBuf }` (always opened via `crate::worker::safe_fs::open_confined_regular_file(&root_dir, &rel_path)` — atomic `O_NOFOLLOW | O_NONBLOCK` + `fstat` `S_IFREG`, never cached!)
   - In `resolve_sandbox_arg_to_host_file(raw_arg: &str, sandbox_cwd: &str, roots: &HostStagePathRoots) -> Result<ResolvedSandboxFile, UnpackRlibsError>`:
     - Reject NUL bytes in both `raw_arg` and `sandbox_cwd`, and require `sandbox_cwd` to be absolute (starts with `/`). Lexically normalize `raw_arg` (joined onto `sandbox_cwd` if relative): resolve `.` and `..` using `Path::components()`, failing closed if `..` would escape above `/`.
     - Use component-aware `Path::strip_prefix` (NEVER `str::starts_with`!) and reject empty `rel` (and after `canonicalize`, also reject empty `canon_rel` such as `deps/self_link.rlib -> .`):
       - Read-only `job_dir` subdirs (`deps`, `native`, `sysroot`, `src`, `out`): strip `/__shardc__/<sub>` → `sub_root = roots.job_dir.join(sub)`. Verify `canon_sub = fs::canonicalize(&sub_root)` and `canon_target = fs::canonicalize(&sub_root.join(&rel))` satisfy `canon_target.starts_with(&canon_sub)` (strictly confining any symlink to **that same read-only subdir** — NEVER allowing `deps/trap.rlib -> ../emit/mutable.rlib`!). Compute `canonical_manifest_key = Some(format!("{CANONICAL_PREFIX}/{sub}/{}", canon_target.strip_prefix(&canon_sub)...))` so symlinked paths within a RO subdir still resolve to their canonical manifest key!
       - `/__shardc__/ws/...` when `roots.canonical_ws_rel_dir` is `Some(ws_rel)`:
         - Construct `ws_src_prefix = if ws_rel.is_empty() { PathBuf::from("/__shardc__/ws") } else { PathBuf::from(format!("/__shardc__/ws/{ws_rel}")) }`.
         - If path strips `ws_src_prefix` (non-empty `rel`): confine inside `roots.job_dir.join("src")` and set `canonical_manifest_key = Some(format!("{CANONICAL_PREFIX}/src/{canon_rel}"))`.
         - Else if `!ws_rel.is_empty()` and path strips `/__shardc__/ws` (for `ws_extra` files mounted at `/__shardc__/ws/<extra_rel>` per `bwrap.rs:1663–1671`): confine inside `roots.job_dir.join("ws_extra")` and set `canonical_manifest_key = Some(format!("{CANONICAL_PREFIX}/ws_extra/{canon_rel}"))`.
       - `real_manifest_dir_mount` (when `Some(m)`): strip `Path::new(m)` → confine inside `roots.job_dir.join("src")`, `canonical_manifest_key = Some(format!("{CANONICAL_PREFIX}/src/{canon_rel}"))`.
       - `real_out_dir_mount` (when `Some(m)`): strip `Path::new(m)` → confine inside `roots.job_dir.join("out")`, `canonical_manifest_key = Some(format!("{CANONICAL_PREFIX}/out/{canon_rel}"))`.
       - `roots.rustc_sysroot`: strip `&roots.rustc_sysroot` → verify `canon_target = fs::canonicalize(&norm_path)` starts with `fs::canonicalize(&roots.rustc_sysroot)`, return `ReadOnly { host_path: canon_target, canonical_manifest_key: None }`.
       - Writable roots (`/__shardc__/emit` → `roots.job_dir.join("emit")`, `/__shardc__/tmp` → `roots.job_dir.join("tmp")`): return `Writable { root_dir, rel_path: rel }`.
       - Everything else returns `Err(UnpackRlibsError::Fallback(...))`.
4. **Implement `stage_dtlto_inputs_with_cache`:**
   - Check `cancel.load(Ordering::Acquire)` at the top of each `lld_args` iteration and each member loop.
   - Mirror `unpack_rlibs_for_dtlto`'s exact flag / `--push-state` / `--pop-state` / `--whole-archive` / `--no-whole-archive` / `--start-lib` / `--end-lib` / `is_excluded_builtins_rlib` logic.
   - For `.rlib` positional arguments:
     - Resolve via `resolve_sandbox_arg_to_host_file`.
     - On `ResolvedSandboxFile::ReadOnly { host_path, canonical_manifest_key }`:
       - Resolve `rlib_digest`: check `canonical_manifest_key.as_deref().and_then(|k| input_rlib_digests.get(k)).cloned()`; if absent (e.g. `rustc_sysroot` or `TreeBundle`), call `cache.resolve_immutable_rlib_digest(&host_path, canonical_manifest_key.is_none(), cancel)?` (memoizing persistent `rustc_sysroot` files only, never ephemeral per-job `job_dir` TreeBundle paths).
       - Call `cache.get_or_unpack_and_pin(&host_path, &RlibUnpackCacheKey { rlib_digest, extract_embedded_llvmbc }, max_staged_bytes, cancel)?`.
       - Push `pin` into `pins`; track `cache_hits` / `cache_misses`.
       - If `manifest.pure_native`: increment `pure_native_hits` if `cache_hit`, push original `arg.clone()`, `continue`.
       - Reject if `in_start_lib`. Allocate `archive_idx` and stage each `CachedRlibMember`:
         - `Bitcode { file_name, digest, size_bytes }`:
           - If `bitcode_digest_counts` already has `digest`: increment suffix (`{digest}_{idx}.bc`), hardlink from **`dtlto_host_dir.join(format!("{digest}.bc"))`** (0 extra bytes even under `EXDEV`!), do NOT add `size_bytes` again.
           - Else: verify `staged_total_bytes.checked_add(size_bytes) <= max_staged_bytes`, create `dtlto_host_dir` lazily, `hardlink_or_copy_readonly(&entry_dir.join(file_name), &dtlto_host_dir.join(format!("{digest}.bc")))`, add `size_bytes`, insert `digest -> 1`.
           - Push `format!("{canonical_base}/{target_name}")`, increment `staged_bitcode_count`.
         - `Native { file_name, digest, size_bytes }`:
           - Verify `staged_total_bytes.checked_add(size_bytes) <= max_staged_bytes`, create `dtlto_host_dir.join("native")` lazily, `hardlink_or_copy_readonly(&entry_dir.join(file_name), &native_dir.join(format!("{archive_idx}_{cur_member_idx}_{digest}.o")))`, add `size_bytes`, increment `staged_native_count`.
           - Push `format!("{canonical_base}/native/{target_name}")`.
       - Emit `staged_members` directly if `whole_archive`, else wrapped in `--start-lib ... --end-lib`.
     - On `ResolvedSandboxFile::Writable { root_dir, rel_path }`:
       - Open atomically via `crate::worker::safe_fs::open_confined_regular_file(&root_dir, &rel_path)` (rejects symlinks & FIFOs!) and call `unpack_single_rlib_direct(file, ...)`.
   - For `.o` positional arguments:
     - Resolve via `resolve_sandbox_arg_to_host_file`.
     - Open safely (`open_confined_regular_file` for `Writable`, `O_NONBLOCK` + `meta.is_file()` for `ReadOnly`), check `is_llvm_bitcode_reader`, and if bitcode, stage via `stage_bitcode_slice(..., Some(cancel))`.
   - Pass all other args through unchanged.
5. **Wire `RlibUnpackCache` into `SandboxManager` (`src/worker/sandbox.rs`):**
   - Add `pub rlib_unpack_cache: Arc<crate::worker::rlib_unpack::RlibUnpackCache>` to `SandboxManager`.
   - In `SandboxManager::new`: compute `rlib_cache_max = (cas_max_bytes / 4).min(crate::worker::rlib_unpack::DEFAULT_RLIB_UNPACK_CACHE_MAX_BYTES).max(cas_max_bytes.min(256 * 1024 * 1024))` and open `RlibUnpackCache::open(&cas_dir, rlib_cache_max)`.

**Tests (in `src/worker/rlib_unpack.rs`):**
- `rlib_unpack_cache_hits_hardlinks_pure_native_and_extract_flag_isolation`:
  1. Stages mixed bitcode+native `.rlib`, pure-native `.rlib`, and positional `.o` bitcode via `stage_dtlto_inputs_with_cache`: verifies `cache_misses == 2, cache_hits == 0`, exact `/__shardc__/dtlto/<digest>.bc` & `/__shardc__/dtlto/native/0_...o` rewritten args, `0o444` mode + `nlink >= 2` on hardlinked `.bc` files, and pure-native `.rlib` passed through unchanged.
  2. Runs a second `stage_dtlto_inputs_with_cache` into a fresh `dtlto_host_dir_2`: verifies `cache_hits == 2, cache_misses == 0, pure_native_hits == 1`, and identical inode `ino()` matching the cache file.
  3. Verifies `extract_embedded_llvmbc = false` vs `true` on an ELF-with-`.llvmbc` `.rlib` uses distinct `_e0` vs `_e1` entries.
  4. Verifies duplicate bitcode digest across cached `.rlib` and positional `.o` creates `{digest}_1.bc` via hardlink without double-counting `staged_total_bytes`.
- `rlib_unpack_cache_lru_eviction_restart_and_concurrent_miss_race`:
  1. Uses `open_with_grace(..., Duration::ZERO)` with small `max_bytes` to verify pinned entries are NOT evicted while unpinned entries ARE evicted (renamed to `evict-*` and deleted) and cleanly re-unpacked on next access.
  2. Verifies `RlibUnpackCache::open` sweeps stale `rlib_unpack_tmp` dirs/files, purges corrupt `0o555` entries, and reloads valid committed entries across restarts.
  3. Spawns 8 threads behind a `std::sync::Barrier` racing `get_or_unpack_and_pin` on the same `.rlib` key: verifies all 8 succeed with zero errors and share the exact same committed inode.
- `host_stage_path_confinement_rejects_traversal_cross_root_symlink_and_fifo`:
  1. Rejects `..` traversal (`/__shardc__/deps/../../etc/passwd`).
  2. Rejects cross-root symlink `deps/trap.rlib -> ../emit/mutable.rlib` (preventing cross-tenant cache poisoning!).
  3. Rejects symlink inside writable `emit/` pointing outside `emit/`.
  4. Rejects a POSIX FIFO (`mkfifo`) created inside writable `emit/` without hanging (`O_NONBLOCK` + `S_IFREG`).
  5. Normalizes `/__shardc__/ws/<ws_rel>/foo.rlib`, `real_manifest_dir_mount/foo.rlib`, and `real_out_dir_mount/foo.rlib` to their canonical `/__shardc__/src/...` and `/__shardc__/out/...` manifest keys so `input_rlib_digests` hits cleanly.
  6. Respects pre-set `cancel = AtomicBool::new(true)` immediately with `UnpackRlibsError::Fallback`.

**Done when:**
- `RUSTFLAGS="-D warnings" cargo test --lib worker::rlib_unpack::tests` passes.
- `RUSTFLAGS="-D warnings" cargo test --lib worker::sandbox::tests` passes.
- `RUSTFLAGS="-D warnings" cargo check --all-targets` passes with 0 warnings.

**Commit:** `feat(worker): add content-addressed RlibUnpackCache and host DTLTO staging engine`

---

## Phase 2: `--ro-bind /__shardc__/dtlto` & Host-IPC `StageInputs` Integration

**Goal:** Mount `/__shardc__/dtlto` read-only (`--ro-bind`) on LinuxNs DTLTO leaders and wire `LldDtltoIpcRequest::StageInputs` end-to-end with non-detached cooperative cancellation across `bwrap.rs`, `lld_driver.rs`, `executor.rs`, `runner.rs`, `guest/worker.rs`, and `tests/m2b_dtlto_link_leader_e2e.rs`.

**Edit:**
- `src/worker/bwrap.rs`
- `src/worker/lld_driver.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `src/guest/worker.rs`
- `tests/m2b_dtlto_link_leader_e2e.rs`

**Contracts:**

In `src/worker/bwrap.rs`:
- Add `pub dtlto_read_only: bool` to `BwrapMountSpec<'a>`.
- At ~L1709: mount `spec.dtlto_host_dir` with `"--ro-bind"` when `spec.dtlto_read_only` is `true`, else `"--bind"`.

In `src/worker/lld_driver.rs`:
```rust
pub const ENV_LLD_DTLTO_HOST_STAGE: &str = "SHARDC_LLD_DTLTO_HOST_STAGE";
pub const MAX_DTLTO_IPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LldDtltoIpcRequest {
    StageInputs {
        lld_args: Vec<String>,
        cwd: String,
        extract_embedded_llvmbc: bool,
    },
    Distribute { dist_file_path: String },
    CleanupForFallback { reason: String },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LldDtltoIpcResponse {
    pub ok: bool,
    #[serde(default)]
    pub fallback_whole_link: bool,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub rewritten_args: Vec<String>,
    #[serde(default)]
    pub staged_bitcode_count: usize,
    #[serde(default)]
    pub staged_native_count: usize,
    #[serde(default)]
    pub staged_total_bytes: u64,
}
```
Add `host_stage: bool` to `DtltoDriverConfig<'a>`.

In `src/worker/executor.rs`:
```rust
pub(crate) const MAX_DTLTO_IPC_REQUEST_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_DTLTO_IPC_ACCEPTS_PER_JOB: usize = 6;
```
Add to `DtltoLinkLeaderConfig`:
```rust
pub rlib_unpack_cache: Option<Arc<crate::worker::rlib_unpack::RlibUnpackCache>>,
pub input_rlib_digests: Arc<HashMap<String, String>>,
```
Private host-stage context (inside `executor.rs`):
```rust
#[derive(Clone)]
struct DtltoHostStageContext {
    roots: crate::worker::rlib_unpack::HostStagePathRoots,
    input_rlib_digests: Arc<HashMap<String, String>>,
    cache: Arc<crate::worker::rlib_unpack::RlibUnpackCache>,
}
```
Update `DtltoAbortState` (~L1736):
```rust
struct DtltoAbortState {
    active_batch_id: std::sync::Mutex<Option<String>>,
    tier1_cancels: std::sync::Mutex<Vec<tokio::sync::oneshot::Sender<()>>>,
    tier1_tasks: tokio::sync::Mutex<tokio::task::JoinSet<Result<(), String>>>,
    stage_dirs: std::sync::Mutex<Vec<tempfile::TempDir>>,
    host_stage_cancel: std::sync::Mutex<Option<Arc<AtomicBool>>>,
    host_stage_done: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}
```
Update `DtltoConnOutcome::Done` (~L1744):
```rust
enum DtltoConnOutcome {
    Done {
        resumed_slots: Option<(u32, bool)>,
        stage_handled: bool,
        distribute_handled: bool,
        wall_ms: u64,
        local_fallback_jobs: u64,
        fallback_reason: Option<String>,
        acquired_rlib_pins: Vec<crate::worker::rlib_unpack::RlibUnpackPinGuard>,
    },
    Fatal(ExecutionOutcome),
}
```
Exact updated `handle_dtlto_ipc_connection` signature:
```rust
#[allow(clippy::too_many_arguments)]
async fn handle_dtlto_ipc_connection(
    mut stream: tokio::net::UnixStream,
    job_id: String,
    emit_dir: PathBuf,
    dtlto_dir: PathBuf,
    dtlto_cfg: DtltoLinkLeaderConfig,
    sandbox_mode: WorkerSandboxMode,
    min_memory_bytes: u64,
    remaining_timeout: Duration,
    slot_control_tx: Option<tokio::sync::mpsc::UnboundedSender<SlotControlMsg>>,
    cgroup_guard: Option<&crate::worker::cgroup::JobCgroupGuard>,
    tracked_emit_intermediates: Arc<std::sync::Mutex<HashSet<PathBuf>>>,
    abort_state: Arc<DtltoAbortState>,
    host_stage_ctx: Option<DtltoHostStageContext>,
    stage_already_handled: bool,
    distribute_already_handled: bool,
) -> DtltoConnOutcome
```

**Steps:**
1. **`src/worker/bwrap.rs`:**
   - Add `pub dtlto_read_only: bool` to `BwrapMountSpec<'a>` and switch `--bind` vs `--ro-bind` for `/__shardc__/dtlto` based on `spec.dtlto_read_only`.
   - Update all 13 existing `BwrapMountSpec` literals in `src/worker/bwrap.rs` (setting `dtlto_read_only: false`).
2. **`src/worker/lld_driver.rs`:**
   - Add `ENV_LLD_DTLTO_HOST_STAGE`, raise `MAX_DTLTO_IPC_RESPONSE_BYTES` to `16 * 1024 * 1024`, update stale `"exceeded 64 KiB limit"` error messages at ~L2282 and ~L2369 to format `MAX_DTLTO_IPC_RESPONSE_BYTES`, add `LldDtltoIpcRequest::StageInputs` and `#[serde(default)]` response fields on `LldDtltoIpcResponse` (plus concise `LldDtltoIpcResponse::ok_empty()` / `LldDtltoIpcResponse::err(fallback, error)` constructors; update all 5 existing `LldDtltoIpcResponse` test literals in `lld_driver.rs` at ~L5027, L5042, L5061, L5258, L5456), and add `host_stage: bool` to `DtltoDriverConfig` (parsed from `ENV_LLD_DTLTO_HOST_STAGE == "1"` at ~L2925; update all 5 test literals at ~L5298, L5358, L5486, L5519, L5549).
   - Add `stage_inputs_over_uds(sock_path: &Path, lld_args: &[String], cwd: &Path, extract_embedded_llvmbc: bool) -> Result<UnpackRlibsOutcome, UnpackRlibsError>` (write timeout 30s, read timeout `None`, bounded read `MAX_DTLTO_IPC_RESPONSE_BYTES + 1`).
   - In `run_lld_driver_inner` (~L2658): dispatch to `stage_inputs_over_uds(...)` when `dtlto_cfg.host_stage` is `true`, otherwise keep `unpack_rlibs_for_dtlto(...)`.
3. **`src/worker/executor.rs`:**
   - Update `MAX_DTLTO_IPC_REQUEST_BYTES` (`8 * 1024 * 1024`), `MAX_DTLTO_IPC_ACCEPTS_PER_JOB` (`6`), and the stale `"exceeded 16 KiB limit"` message at ~L2300 to format `MAX_DTLTO_IPC_REQUEST_BYTES`.
   - Update `should_strip_dtlto_env_key` (~L4282) and non-ns `.env_remove(...)` (~L5305) to include `ENV_LLD_DTLTO_HOST_STAGE`.
   - Add `rlib_unpack_cache` and `input_rlib_digests` to `DtltoLinkLeaderConfig` (update all 6 test literals at ~L15060–L16392).
   - Update `DtltoAbortState` and `cleanup_dtlto_abort_state` (~L2193): set `host_stage_cancel = true` and await `host_stage_done` (if present) BEFORE returning so outer job cancellation / timeout / early child exit NEVER leaves a detached blocking `stage_dtlto_inputs_with_cache` thread running alongside `cleanup_dtlto_intermediates_async` or `MaterializedSandbox::drop`!
   - In `LocalProcessExecutor::execute` (LinuxNs `if let Some(...) = bwrap_cfg` block, ~L5073–L5268):
     - Compute `dtlto_host_stage = dtlto_cfg_armed.is_some_and(|c| c.rlib_unpack_cache.is_some())`.
     - Set `dtlto_read_only: dtlto_host_stage` on `BwrapMountSpec`.
     - When `dtlto_host_stage`: push `(ENV_LLD_DTLTO_HOST_STAGE, "1")` to `env_vars`, build `Some(DtltoHostStageContext { ... })` using `derived_sysroot.clone()`, and return `dtlto_host_stage_ctx` out of the `if/else` tuple alongside `(cmd, private_fifo, cgroup_guard, seccomp_guard)` so it is in scope at the IPC accept loop (~L6217)!
     - Maintain `dtlto_stage_handled = false` and `dtlto_rlib_pins: Vec<RlibUnpackPinGuard> = Vec::new()` (extending `dtlto_rlib_pins` from `DtltoConnOutcome::Done { acquired_rlib_pins, .. }` and clearing `dtlto_rlib_pins.clear()` on transparent DTLTO fallback retry at ~L6592).
   - In `handle_dtlto_ipc_connection`:
     - Handle `LldDtltoIpcRequest::StageInputs { lld_args, cwd, extract_embedded_llvmbc }`:
       - If `stage_already_handled || distribute_already_handled` or `host_stage_ctx.is_none()`: send `ok: false, fallback_whole_link: true`, return `Done { stage_handled: true, .. }`.
       - Register `(cancel, done_rx)` in `abort_state.{host_stage_cancel, host_stage_done}` and spawn `stage_dtlto_inputs_with_cache` on `spawn_blocking` with a `DoneOnDrop(Option<oneshot::Sender<()>>)` guard.
       - Await `tokio::time::timeout(remaining_timeout, stage_handle)`:
         - On timeout: set `cancel.store(true, Ordering::Release)`, then await `done_rx` **in place without `.take()`ing it** (cancel-safe if outer `biased; tokio::select!` drops `dtlto_conn_fut` mid-await — `cleanup_dtlto_abort_state` will still see `Some(rx)` and await the same channel!):
           ```rust
           {
               let mut done_guard = abort_state.host_stage_done.lock().await;
               if let Some(rx) = done_guard.as_mut() {
                   let _ = rx.await;
               }
               *done_guard = None;
           }
           if let Ok(mut cancel_guard) = abort_state.host_stage_cancel.lock() {
               *cancel_guard = None;
           }
           ```
           Then run `cleanup_dtlto_intermediates_async`, send `ok: false, fallback_whole_link: true, error: "DTLTO host staging timed out"`, return `Done { stage_handled: true, .. }`.
         - On `Ok(Ok(staged))`: clear `host_stage_done` and `host_stage_cancel`, serialize `LldDtltoIpcResponse` once and verify `serialized.len() + 1 <= MAX_DTLTO_IPC_RESPONSE_BYTES` (accounting for the trailing `'\n'` line terminator!). If oversized, clean up `<dtlto_dir>`, send `ok: false, fallback_whole_link: true`, return `Done { stage_handled: true, .. }`. Otherwise write the already-serialized payload + `'\n'` to `stream` and return `Done { stage_handled: true, acquired_rlib_pins: staged.pins, .. }`.
         - On `Ok(Err(UnpackRlibsError::Fallback(reason)))` or join error: clear `host_stage_done` and `host_stage_cancel`, clean up partial `<dtlto_dir>` files via `cleanup_dtlto_intermediates_async`, send `ok: false, fallback_whole_link: true, error: reason`, return `Done { stage_handled: true, .. }`.
     - Update all 11 existing `LldDtltoIpcResponse` literals in `executor.rs` (~L2315–L3075) to use `ok_empty()` / `err(...)` (or default fields), all 9 existing `DtltoConnOutcome::Done` returns inside `handle_dtlto_ipc_connection`, the accept-loop match at ~L6170, all 6 test calls (~L15084–L16428), and all 4 `DtltoConnOutcome::Done` test matches (~L15249–L16287).
4. **`src/worker/runner.rs`, `src/guest/worker.rs`, and `tests/m2b_dtlto_link_leader_e2e.rs`:**
   - **CRITICAL (`src/worker/runner.rs:9627–9665`):** Extract `linux_ns_input_rlib_digests: HashMap<String, String>` from `req.input_manifest` **BEFORE** line `9632` moves `req.input_manifest` into `spawn_blocking` (collecting `f.kind == InputKind::Regular as i32 && f.canonical_path.ends_with(".rlib")`, mapping `format!("{CANONICAL_PREFIX}/{}", f.canonical_path)` → `f.digest.clone()`).
   - At ~L10030 (`DtltoLinkLeaderConfig`): pass `rlib_unpack_cache: Some(Arc::clone(&sandbox_mgr.rlib_unpack_cache))` and `input_rlib_digests: Arc::new(linux_ns_input_rlib_digests)`.
   - In `src/guest/worker.rs:2212` and `tests/m2b_dtlto_link_leader_e2e.rs:2546`: add `rlib_unpack_cache: None, input_rlib_digests: Arc::new(HashMap::new())`.

**Tests:**
- In `src/worker/bwrap.rs`:
  - Verify `dtlto_read_only: true` emits `["--ro-bind", dtlto_dir_str, "/__shardc__/dtlto"]` and `dtlto_read_only: false` emits `["--bind", ...]`.
  - When `bwrap` is available, run a sandboxed process verifying reading a `0o444` hardlinked file under `/__shardc__/dtlto` succeeds while BOTH writing to `/__shardc__/dtlto` and `chmod 0644 /__shardc__/dtlto/<file>` fail (`EROFS`), leaving the host cache inode untouched and `0o444`.
- In `src/worker/executor.rs`:
  - `dtlto_ipc_stage_inputs_uses_rlib_unpack_cache_and_rejects_duplicate_stage`: tests `handle_dtlto_ipc_connection` over a real Unix socket pair — cold miss populates `RlibUnpackCache`, second job hits cache with matching hardlinked inode, duplicate `StageInputs` on the same job is rejected cleanly, and `cleanup_dtlto_intermediates_async` unlinks staged `0o444` hardlinks without altering cache files.
  - `dtlto_ipc_stage_inputs_cancellation_awaits_blocking_task_before_cleanup`: mirrors `executor.rs:16378` — triggers timeout/abort during `StageInputs` and verifies the blocking task completes before `cleanup_dtlto_intermediates_async` / `cleanup_dtlto_abort_state` returns (zero detached threads).
- In `src/worker/lld_driver.rs`:
  - `lld_driver_host_stage_sends_stage_inputs_ipc_and_runs_dtlto`: mocks `dtlto.sock` handling `StageInputs` + `Distribute` and verifies `run_lld_driver_inner` with `host_stage: true` sends `StageInputs` instead of unpacking in-process, passes `rewritten_args` to `lld_bin`, and never writes to `dtlto_dir`.

**Done when:**
- `RUSTFLAGS="-D warnings" cargo test --lib worker::rlib_unpack::tests` passes.
- `RUSTFLAGS="-D warnings" cargo test --lib worker::bwrap::tests` passes.
- `RUSTFLAGS="-D warnings" cargo test --lib worker::lld_driver::tests` passes.
- `RUSTFLAGS="-D warnings" cargo test --lib dtlto_ipc_stage_inputs` passes.
- `RUSTFLAGS="-D warnings" cargo test --test m2b_dtlto_link_leader_e2e` passes.
- `RUSTFLAGS="-D warnings" cargo check --all-targets` passes with 0 warnings.

**Commit:** `feat(worker): mount /__shardc__/dtlto read-only and stage .rlib inputs over host IPC`
