# Plan: Phase B2 — EROFS Toolchain Store & Reproducible Guest Kernel/Rootfs Builder

This plan implements Milestone B2 of [DESIGN_PHASE_B_MICROVM_ISOLATION.md](DESIGN_PHASE_B_MICROVM_ISOLATION.md) in `many-rusts`: delivering (1) a content-addressed host EROFS toolchain image store (`ErofsToolchainStore`) with deterministic BLAKE3 hashing (covering canonical toolchain name, commit hash, sorted targets, cranelift, and M14a clippy flags), atomic `0444` LZ4HC image packing, startup reconciliation with 0ms AMI pre-packed image reuse (working identically with or without the M11e discovery cache), mount refcounting (`ErofsMountGuard`), proactive idle-VM unmount notifications, and refcount-0 GC for both M11d dynamic LRU evictions and superseded in-place target/component additions; and (2) reproducible containerized builders under `kvm/` producing minimal Firecracker-ready Linux `6.12.121` LTS guest kernels (`x86_64` `vmlinux` and `aarch64` `Image`) and minimal Ubuntu 22.04 LTS (`glibc 2.35`) read-only `.erofs` guest rootfs images (with upstream LLVM 19, `gcc`/`libc6-dev`, `bwrap`, multicall `shardc` binary input, `/run/shardc-tc/tc0..tc3` + `/mnt/scratch` mountpoints, and `stub.erofs`).

## Prerequisites

- Base commit: `origin/main` at `3ea01a7` (includes Phase A, M11d bounded dynamic toolchain LRU, M11e discovery cache, M14a remote clippy, M15a admin telemetry, and Phase B1).
- Isolated git worktree under `/home/sebastien/travaux/many-rusts/.claude/worktrees/phase-b2` (`feat/phase-b2-erofs-and-guest-image`), with parallel sub-worktrees for Phase 1 and Phase 2 cut from the plan commit.
- All Rust compilation, `clippy`, `cargo test`, and Docker guest-image builds run on `big-server-vm` under isolated `~/phase-b-build/<name>` directories (never locally on `ragnarok`, never inside `~/many-rusts-build/`, never on `precision-5770-vm` or `macbook-m4-vm`).

## Read First

- [docs/DESIGN_PHASE_B_MICROVM_ISOLATION.md](DESIGN_PHASE_B_MICROVM_ISOLATION.md) — Sections 2.2B, 3 (`B4`, `B5`, `B9`), 4 (`1A`), and 5 (Milestone B2).
- `src/worker/toolchain.rs` — `DiscoveredToolchain` (L175–185), `merge_toolchain_into` (L806–824), `install_toolchain_blocking` (L936–1018).
- `src/worker/discovery_cache.rs` — `discover_worker_capabilities_cached` (L843–869).
- `src/worker/runner.rs` — `DynamicToolchainTracker` (L88–161), startup discovery (L2928–2990), `InstallToolchain` handler (L3793–4125), `run_worker*` public wrappers (L2595–2810).
- `src/worker/mod.rs` — module declarations & re-exports (L1–20).
- `src/config.rs` — `WorkerConfig` (L324–413), env parsing (L940–1075), `worker_*_dir` helpers (L1316–1385).
- `src/cli.rs` — `Command::Worker` (L91–138, exhaustive test match L804–854); `src/main.rs` — `Command::Worker` dispatch & `--warm-discovery-cache` pattern (L321–491).
- `deploy/Dockerfile.worker` — existing `apt.llvm.org` LLVM 19 + `worker` user conventions.

## What It Is, and What It Is Not

**What works when Milestone B2 is done:**
- `ErofsToolchainStore` packs any `DiscoveredToolchain` sysroot into an immutable `0444` `<64-hex>.erofs` image (LZ4HC, deterministic timestamps/root ownership), reuses already-packed images in ~0ms on startup, sweeps stale `.tmp.*.erofs` and orphan `<64-hex>.erofs` files on startup, creates `stub.erofs`, tracks active VM mount refcounts via RAII `ErofsMountGuard`, triggers proactive unmount notifications on a broadcast channel when evicted or superseded images still have `refcount > 0`, unlinks them automatically once `refcount` hits `0`, and safely cancels `pending_gc` if the same hash is re-activated before refcount drops to `0`.
- `shardc worker --prepack-erofs-toolchains` (with `--kvm-data-dir` / `SHARDC_WORKER_KVM_DATA_DIR` and `--mkfs-erofs-path` / `SHARDC_WORKER_MKFS_EROFS_PATH`) pre-packs all discovered toolchains into `<kvm_data_dir>/toolchains/` and exits 0 (ready for Milestone B5 AMI builds).
- `run_worker_inner` integrates an optional `Arc<ErofsToolchainStore>` into startup discovery (works with or without M11e discovery cache) and into M11d `InstallToolchain`: marking evicted dynamic toolchains for GC, packing newly installed or in-place-updated sysroots into new `<hash>.erofs` images **before** sending `UpdateToolchains`, and superseding old hashes on in-place target/cranelift/clippy additions.
- Reproducible containerized builders under `kvm/` build minimal Linux `6.12.121` LTS Firecracker guest kernels (`x86_64` `vmlinux` and `aarch64` `Image`) with all required `CONFIG_*` flags verified, plus minimal Ubuntu 22.04 LTS (`glibc 2.35`) read-only `rootfs-<arch>.erofs` + `stub.erofs` + manifest + `SHA256SUMS`, verified by `kvm/verify-guest-artifacts.sh` (and real `x86_64` rootfs + kernel config smoke-tested in Docker on `big-server-vm`).

**What is out of scope (deferred to later Phase B milestones):**
- Guest PID 1 / unprivileged guest worker agent and two-port vsock protocol (Milestones B3a / B3b).
- Privileged VMM launcher, Firecracker process supervision, snapshot/restore, and live VM mounting (Milestones B4a / B4b).
- Cloud AMI Packer/AWS build scripts and systemd deployment units in `shardc-cloud` (Milestone B5).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **B4** | Immutable LZ4HC EROFS toolchain images (`<64-hex>.erofs`, `0444`), pre-packed at AMI build time for 0ms burst startup, mount-refcounted with refcount-0 GC + proactive idle-VM unmount for both M11d LRU evictions and in-place target/component superseding, mounted at `/run/shardc-tc/tc0..tc3` outside `/usr`. |
| **B5** | Minimal Linux `>= 6.10` (`6.12.121` LTS) guest kernel with `CONFIG_VMGENID=y`, `CONFIG_ACPI=y` (`x86_64`), userns, seccomp, cgroup v2 (`MEMCG`/`PIDS`/`CFS_BANDWIDTH`), EROFS+LZ4, vsock, virtio-balloon + `free_page_reporting`, virtio-rng, ext4, inotify; direct rootfs mount (`x86_64` `vmlinux`, `aarch64` `Image`). |
| **B9 / Q1A** | Ubuntu 22.04 LTS (`glibc 2.35`) minimal read-only guest rootfs with `gcc` + `libc6-dev`, upstream LLVM 19 (`apt.llvm.org`: `clang`, `lld`, `dsymutil`, `llvm-ar`), `bwrap`, multicall `shardc` binary input (`shardc-lld-driver` + `shardc-guest-init` symlinks), and unprivileged `shardc-guest` user (`1000:1000`). |
| **Sec 2.2B** | Single-filesystem layout rooted under `kvm_data_dir` (default `<data_dir>/worker/kvm`; `/var/lib/shardc-kvm` on KVM hosts) with `<kvm_data_dir>/toolchains/<64-hex>.erofs` and strict `<64-hex>.erofs` validation. |

## Versions

- **Rust crates:** No new Cargo dependencies (`blake3`, `serde`, `serde_json`, `tempfile`, `tokio`, `anyhow`, `tracing` are already in `Cargo.toml`).
- **Guest kernel source (in `kvm/kernel/`):** Linux `6.12.121` LTS (`https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.121.tar.xz`, SHA256 `7b2d2012e6ec4014dd5c4762100e110bc48ee03852ca687afde8a21e85d62608`).
- **Guest rootfs base (in `kvm/rootfs/`):** `ubuntu:22.04` (`glibc 2.35`) + `apt.llvm.org` LLVM `19` (`clang-19`, `lld-19`, `llvm-19`).

## Phase Dependency Graph

```text
Phase 1 (PARALLEL with Phase 2):           Phase 2 (PARALLEL with Phase 1, 3, 4):
  Core EROFS Toolchain Store                 Reproducible Guest Kernel (6.12.121)
  (`src/worker/toolchain.rs`,                & Ubuntu 22.04 Rootfs Builder (`kvm/`)
   `src/worker/erofs_store.rs`,              + real Docker verification on big-server-vm
   `src/worker/mod.rs`)                           │
          │                                       │
          ▼                                       │
Phase 3 (depends on Phase 1):                     │
  Config/CLI, `--prepack-erofs-toolchains`,       │
  & Worker Runner M11d/Discovery Integration      │
  (`src/config.rs`, `src/cli.rs`,                 │
   `src/main.rs`, `src/worker/runner.rs`,         │
   `src/worker/mod.rs`)                           │
          │                                       │
          ▼                                       │
Phase 4 (depends on Phase 3):                     │
  EROFS Store Integration E2E Suite               │
  (`tests/phase_b2_erofs_store_e2e.rs`)           │
          │                                       │
          └───────────────────┬───────────────────┘
                              ▼
                  Merge Phase 2 + Track A
```

**Disjoint Edit Lists:**
- **Phase 1 Edit list:** `src/worker/toolchain.rs`, `src/worker/erofs_store.rs` (new), `src/worker/mod.rs`.
- **Phase 2 Edit list:** `kvm/README.md`, `kvm/kernel/Dockerfile`, `kvm/kernel/build-kernel.sh`, `kvm/kernel/config-common.fragment`, `kvm/kernel/config-x86_64.fragment`, `kvm/kernel/config-aarch64.fragment`, `kvm/rootfs/Dockerfile`, `kvm/rootfs/build-rootfs.sh`, `kvm/verify-guest-artifacts.sh` (all new files under `kvm/`).
- **Phase 3 Edit list:** `src/config.rs`, `src/cli.rs`, `src/main.rs`, `src/worker/runner.rs`, `src/worker/mod.rs`.
- **Phase 4 Edit list:** `tests/phase_b2_erofs_store_e2e.rs` (new).

---

## Phase 1 (PARALLEL with Phase 2): Core Content-Addressed EROFS Toolchain Store

### Goal
Implement `DiscoveredToolchain::sysroot` and the content-addressed host EROFS toolchain store (`src/worker/erofs_store.rs`) with deterministic BLAKE3 hashing, atomic `0444` packing, startup orphan/temp cleanup, `stub.erofs`, RAII mount refcounting, proactive unmount notifications, and safe refcount-0 GC.

### Edit
- `src/worker/toolchain.rs`
- `src/worker/erofs_store.rs` (new file)
- `src/worker/mod.rs`

### Contracts

#### 1. `src/worker/toolchain.rs`
Add helper method on `DiscoveredToolchain`:
```rust
impl DiscoveredToolchain {
    /// Returns the toolchain sysroot directory derived from `rustc_bin` (`<sysroot>/bin/rustc`).
    pub fn sysroot(&self) -> Option<&Path> {
        self.rustc_bin.parent().and_then(Path::parent)
    }
}
```

#### 2. `src/worker/erofs_store.rs`
```rust
pub const STUB_EROFS_FILENAME: &str = "stub.erofs";
pub const EROFS_HASH_DOMAIN: &[u8] = b"shardc-erofs-tc-v1\0";

/// Validates that `hash` is a strict 64-character lowercase hexadecimal digest.
pub fn is_valid_erofs_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns the canonical lookup key for a discovered toolchain:
/// `rustup_toolchain_name` when present and non-empty, otherwise
/// `std::fs::canonicalize(sysroot).unwrap_or_else(|_| sysroot.to_path_buf())`
/// (falling back to `rustc_bin` if `sysroot()` is `None`).
pub fn canonical_toolchain_key(tc: &DiscoveredToolchain) -> String { ... }

/// Computes the deterministic 64-hex BLAKE3 content hash for a toolchain's EROFS image.
/// Incorporates: `EROFS_HASH_DOMAIN`, `canonical_toolchain_key(tc)`, `rustc_release`,
/// `commit_hash`, `host_triple`, `llvm_version`, target count + sorted+deduped `target_triples`,
/// `cranelift_supported`, and `clippy_supported`.
pub fn compute_toolchain_erofs_hash(tc: &DiscoveredToolchain) -> String { ... }

/// Abstraction for packing a directory into a read-only EROFS file (injectable for tests).
pub trait ErofsPacker: Send + Sync {
    fn pack_dir(&self, source_dir: &Path, output_file: &Path) -> anyhow::Result<()>;
}

/// Production `mkfs.erofs` packer invoking
/// `mkfs.erofs -zlz4hc -T 0 -U 00000000-0000-0000-0000-000000000000 --all-root <out> <src>`.
#[derive(Debug, Clone)]
pub struct MkfsErofsPacker {
    mkfs_bin: PathBuf,
}

impl MkfsErofsPacker {
    pub fn probe(explicit_path: Option<&Path>) -> anyhow::Result<Self> { ... }
    pub fn new(mkfs_bin: PathBuf) -> Self { Self { mkfs_bin } }
    pub fn mkfs_bin(&self) -> &Path { &self.mkfs_bin }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErofsToolchainImage {
    pub canonical_name: String,
    pub hash: String,
    pub path: PathBuf,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErofsPackOutcome {
    pub image: ErofsToolchainImage,
    /// `true` if packed from sysroot now; `false` if reused from disk (0ms AMI fast path).
    pub packed: bool,
    /// Previous hash for `canonical_name` superseded by this update, if any.
    pub superseded_hash: Option<String>,
    /// GC action taken on `superseded_hash`, if it is no longer referenced by any active toolchain.
    pub superseded_gc: Option<ErofsGcAction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErofsGcAction {
    UnlinkedImmediately { hash: String },
    PendingUnmount { hash: String, active_mounts: usize },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErofsReconcileReport {
    pub reused_count: usize,
    pub packed_count: usize,
    pub unlinked_orphans: usize,
    pub swept_temp_files: usize,
    pub images: Vec<ErofsToolchainImage>,
}

/// RAII mount refcount guard held by a microVM while a toolchain EROFS image is attached.
/// Dropping the last guard on a `pending_gc` image unlinks `<hash>.erofs` automatically.
/// Implements manual `std::fmt::Debug` (displaying `hash`, `path`, `size_bytes`).
pub struct ErofsMountGuard { ... }

impl ErofsMountGuard {
    pub fn hash(&self) -> &str { ... }
    pub fn path(&self) -> &Path { ... }
    pub fn size_bytes(&self) -> u64 { ... }
}

/// Implements manual `std::fmt::Debug` (displaying `toolchains_dir`).
pub struct ErofsToolchainStore { ... }

impl ErofsToolchainStore {
    pub fn open(toolchains_dir: PathBuf, explicit_mkfs_erofs: Option<&Path>) -> anyhow::Result<Self> { ... }
    pub fn with_packer(toolchains_dir: PathBuf, packer: Arc<dyn ErofsPacker>) -> anyhow::Result<Self> { ... }
    pub fn toolchains_dir(&self) -> &Path { ... }
    pub fn ensure_stub_erofs(&self) -> anyhow::Result<PathBuf> { ... }
    pub fn ensure_packed_toolchain(&self, tc: &DiscoveredToolchain) -> anyhow::Result<ErofsPackOutcome> { ... }
    pub fn reconcile_discovered_toolchains(&self, toolchains: &[DiscoveredToolchain]) -> anyhow::Result<ErofsReconcileReport> { ... }
    pub fn mark_toolchain_evicted(&self, canonical_name: &str) -> Option<ErofsGcAction> { ... }
    pub fn acquire_mount(&self, hash: &str) -> anyhow::Result<ErofsMountGuard> { ... }
    pub fn image_for_toolchain(&self, canonical_name: &str) -> Option<ErofsToolchainImage> { ... }
    pub fn image_by_hash(&self, hash: &str) -> Option<ErofsToolchainImage> { ... }
    pub fn active_mount_count(&self, hash: &str) -> usize { ... }
    pub fn pending_gc_hashes(&self) -> Vec<String> { ... }
    /// Subscribes to proactive unmount notifications (emits `<64-hex>` hashes marked `pending_gc`
    /// while `active_mounts > 0`; consumed by Milestone B4b to send `UnmountToolchain` to idle VMs).
    pub fn subscribe_gc_unmounts(&self) -> tokio::sync::broadcast::Receiver<String> { ... }
}
```

### Steps
1. Add `DiscoveredToolchain::sysroot(&self) -> Option<&Path>` in `src/worker/toolchain.rs`.
2. Create `src/worker/erofs_store.rs` implementing all contracts above with these exact invariants:
   - **Length-prefixed hash encoding:** Feed `EROFS_HASH_DOMAIN` followed by each string field as `(len as u64).to_le_bytes()` + bytes, then `(targets.len() as u64).to_le_bytes()` followed by each sorted+deduped target string length-prefixed, then `cranelift_supported as u8` and `clippy_supported as u8`.
   - **Strict lock order & TOCTOU-free pack/unlink invariants:**
     - Maintain `pack_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>` (per-hash mutex, plus `"stub"` key for `ensure_stub_erofs`) and `state: Mutex<StoreState>` holding `active_by_name: HashMap<String, String>` (`canonical_name -> active_hash`) and `images: HashMap<String, ImageEntry>` where `ImageEntry` stores `{ canonical_name: String, path: PathBuf, size_bytes: u64, mount_refcount: usize, pending_gc: bool }`.
     - **Strict lock hierarchy:** NEVER acquire a `pack_lock` while holding `state.lock()`. Always acquire `pack_lock(hash)` FIRST, then `state.lock()` briefly when needed.
     - **Unlink under `state.lock()`:** Perform `let _ = std::fs::remove_file(&path);` **while holding `state.lock()`** in both `mark_hash_for_gc_locked` (when `mount_refcount == 0`) and `ErofsMountGuard::drop` (when `mount_refcount` drops to `0` and `pending_gc == true`). Because local `unlink` is O(1), holding `state.lock()` eliminates both ghost-registration and delayed-unlink-deletes-new-image races!
     - **`ensure_packed_toolchain(tc)` exact sequence:**
       1. Compute `canonical_name = canonical_toolchain_key(tc)`, `hash = compute_toolchain_erofs_hash(tc)`, and derive `sysroot = tc.sysroot()` (error if `None` or `!sysroot.is_dir()`).
       2. Acquire `pack_lock(&hash)`.
       3. Lock `state`: if `images.get_mut(&hash)` exists:
          - If `final_path` is a regular file with `len > 0`, set `entry.pending_gc = false`, `entry.canonical_name = canonical_name.clone()`, `entry.size_bytes = meta.len()`, rebind `active_by_name`, run `mark_hash_for_gc_locked` on any unreferenced `old_hash != hash`, and return `packed = false` immediately!
          - Otherwise (external deletion on disk): if `entry.mount_refcount == 0`, remove the stale entry from `images`; if `entry.mount_refcount > 0`, remember whether `pending_gc` was `true` and clear `entry.pending_gc = false` so a concurrent guard drop cannot unlink the freshly packed file before Step 6 (if Step 5 packing fails and `hash` is not referenced by `active_by_name`, re-lock `state` and restore `pending_gc = true` / remove if `mount_refcount == 0`).
       4. Drop `state.lock()` (still holding `pack_lock(&hash)` — no `pending_gc` guard can concurrently unlink `final_path`).
       5. Check if `final_path` already exists on disk with `is_file() && len > 0` (0ms AMI pre-packed reuse). If so, `packed = false`; else pack `sysroot` via `self.packer.pack_dir(sysroot, &tmp_path)` into `<toolchains_dir>/.tmp.<pid>.<seq>.erofs`, verify `tmp_path` exists with `len > 0`, `chmod 0444` on Unix, and `std::fs::rename(&tmp_path, &final_path)` (removing `tmp_path` on any failure), setting `packed = true`.
       6. Re-lock `state`, verify `final_path` metadata (`len > 0`), insert/update `images[hash]` with `{ canonical_name, path: final_path, size_bytes, mount_refcount: 0, pending_gc: false }` (preserving existing `mount_refcount` if present), bind `active_by_name[canonical_name] = hash`, and if an `old_hash != hash` is no longer referenced by any entry in `active_by_name`, call `mark_hash_for_gc_locked(&old_hash)`.
     - **Eviction (`mark_toolchain_evicted(canonical_name)`):** Lock `state`, remove `canonical_name` from `active_by_name`; if no other entry in `active_by_name` references `old_hash`, run `mark_hash_for_gc_locked(&old_hash)`:
       - If `mount_refcount == 0`: remove from `images`, unlink `path` (ignoring `NotFound`) while holding `state.lock()`, return `UnlinkedImmediately { hash }`.
       - If `mount_refcount > 0`: set `entry.pending_gc = true`, send `hash` on `gc_unmount_tx` (`tokio::sync::broadcast::channel(256)`), return `PendingUnmount { hash, active_mounts }`.
     - **Mount acquisition (`acquire_mount(hash)`):** Lock `state`; reject if `hash` is not in `images`, or `entry.pending_gc == true`, or `!entry.path.is_file()`. Otherwise increment `entry.mount_refcount` and return `ErofsMountGuard`.
     - **`ErofsMountGuard::drop`:** Lock `state`; decrement `mount_refcount`; if `mount_refcount == 0 && entry.pending_gc`, remove from `images` and unlink `path` (ignoring `NotFound`) while holding `state.lock()`.
     - **`image_by_hash(hash)`:** Reads `canonical_name`, `path`, `size_bytes` directly from `images[hash]` (works cleanly for both active and `pending_gc` mounted images).
   - **Startup reconciliation (`reconcile_discovered_toolchains` — startup-only before any mounts exist):**
     - Ensure `toolchains_dir` exists (`create_dir_all`).
     - Sweep any regular file in `toolchains_dir` whose filename starts with `.tmp.` and ends with `.erofs` (`swept_temp_files += 1`).
     - Pack/reuse each toolchain in `toolchains` via `ensure_packed_toolchain`, collecting the set of reconciled `canonical_name`s and `ErofsToolchainImage`s.
     - Evict any stale `active_by_name` entries not present in `toolchains` (defensive if called twice).
     - Re-scan `toolchains_dir`: for every entry named `<stem>.erofs` where `is_valid_erofs_hash(stem)` and `stem` is NOT in `images` (active set), unlink it (`unlinked_orphans += 1`). Never delete `stub.erofs` or unrelated non-`<64-hex>.erofs` files.
   - **`ensure_stub_erofs`:** Acquire `pack_lock("stub")`; if `<toolchains_dir>/stub.erofs` exists with `len > 0`, return it; otherwise create an empty `TempDir`, pack via `self.packer` to `.tmp.<pid>.<seq>.erofs`, `chmod 0444`, rename to `stub.erofs`.
   - **`MkfsErofsPacker::probe`:** Mirror `src/worker/bwrap.rs:116-147`: if `explicit_path` is `Some(p)`, reject empty path, resolve bare command via `PATH` or use explicit path directly; if `None`, search `PATH` for `mkfs.erofs` and fall back to `/usr/bin/mkfs.erofs`, `/usr/sbin/mkfs.erofs`, `/sbin/mkfs.erofs` (for systemd services where `/sbin` is omitted from `PATH`). Canonicalize and verify regular file + Unix executable bit (`mode & 0o111 != 0`), failing closed with `"mkfs.erofs not found; install erofs-utils or set --mkfs-erofs-path"`.
3. Export `pub mod erofs_store;` in `src/worker/mod.rs`.
4. Add thorough unit tests in `src/worker/erofs_store.rs` using a fast mock `ErofsPacker` (plus a gated real `mkfs.erofs` test if `mkfs.erofs` is on `PATH`).

### Tests
In `src/worker/erofs_store.rs`:
- `erofs_hash_is_deterministic_and_sensitive_to_targets_cranelift_and_clippy`: verifies 64-hex format, target order independence (`["b", "a"] == ["a", "b"]`), dedup independence, and hash change when toggling `cranelift_supported`, `clippy_supported`, adding a target, or changing `commit_hash`/`canonical_name`.
- `reconcile_reuses_existing_images_sweeps_temps_and_unlinks_orphans_preserving_stub`: pre-creates valid `<hash>.erofs`, stale `.tmp.123.1.erofs`, orphan `<64-hex>.erofs`, and `stub.erofs`; verifies 0 packer invocations for pre-packed toolchain, stale temp swept, orphan unlinked, and `stub.erofs` preserved.
- `packed_image_is_atomic_and_read_only_0444`: verifies `0o444` permissions on Unix and no leftover `.tmp.*` files on success or packer error.
- `eviction_with_zero_mounts_unlinks_immediately_and_with_mounts_defers_until_drop`: verifies `UnlinkedImmediately` when `refcount == 0`, and `PendingUnmount` + broadcast notification + `acquire_mount` rejection while `pending_gc` + automatic unlink on last `ErofsMountGuard` drop when `refcount > 0`.
- `in_place_target_or_clippy_add_supersedes_old_image_and_gcs_on_unmount`: acquires mount on `<hash1>`, packs updated toolchain producing `<hash2>`, verifies `<hash1>` stays on disk until guard drops (emitting proactive unmount notification) and `<hash2>` is active immediately, then unlinks `<hash1>` when guard drops while keeping `<hash2>`.
- `reactivating_pending_gc_hash_cancels_unlink_on_guard_drop`: holds mount on `<hash1>`, evicts it (`pending_gc = true`), re-packs/re-activates `<hash1>`, drops original mount guard, and verifies `<hash1>.erofs` remains on disk and mountable.

### Done When
On `big-server-vm` in `~/phase-b-build/b2-p1`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib worker::erofs_store::tests` passes.
- `cargo test --lib worker::toolchain::tests` passes.

### Commit
`feat(phase-b2): add content-addressed EROFS toolchain store with refcounted GC`

---

## Phase 2 (PARALLEL with Phase 1): Reproducible Guest Kernel & Rootfs Builder (`kvm/`)

### Goal
Create reproducible containerized builders under `kvm/` for the minimal Linux `6.12.121` LTS Firecracker guest kernel (`x86_64` `vmlinux` and `aarch64` `Image`) and Ubuntu 22.04 LTS (`glibc 2.35`) read-only `rootfs-<arch>.erofs` + `stub.erofs` images, plus an automated artifact verifier, and smoke-test them in Docker on `big-server-vm`.

### Edit
- `kvm/README.md` (new)
- `kvm/kernel/config-common.fragment` (new)
- `kvm/kernel/config-x86_64.fragment` (new)
- `kvm/kernel/config-aarch64.fragment` (new)
- `kvm/kernel/Dockerfile` (new)
- `kvm/kernel/build-kernel.sh` (new, `chmod +x`)
- `kvm/rootfs/Dockerfile` (new)
- `kvm/rootfs/build-rootfs.sh` (new, `chmod +x`)
- `kvm/verify-guest-artifacts.sh` (new, `chmod +x`)

### Contracts

#### 1. Kernel config requirements (`kvm/kernel/config-*.fragment`)
All disabled options MUST use canonical `# CONFIG_<SYM> is not set` syntax for `scripts/kconfig/merge_config.sh`.
- **`config-common.fragment`** (applied on top of `allnoconfig` + arch fragment via `scripts/kconfig/merge_config.sh -m` + `make olddefconfig`):
  - Core & Expert parents: `CONFIG_64BIT=y`, `CONFIG_SMP=y`, `CONFIG_EXPERT=y`, `CONFIG_BASE_FULL=y`, `CONFIG_PRINTK=y`, `CONFIG_TTY=y`, `CONFIG_UNIX98_PTYS=y`, `CONFIG_BINFMT_ELF=y`, `CONFIG_BINFMT_SCRIPT=y`, `CONFIG_MULTIUSER=y`, `CONFIG_SYSVIPC=y`, `CONFIG_PROC_SYSCTL=y`, `CONFIG_FILE_LOCKING=y`, `CONFIG_FHANDLE=y`, `CONFIG_FUTEX=y`, `CONFIG_EPOLL=y`, `CONFIG_EVENTFD=y`, `CONFIG_SIGNALFD=y`, `CONFIG_TIMERFD=y`, `CONFIG_SHMEM=y`, `CONFIG_POSIX_TIMERS=y`, `CONFIG_ADVISE_SYSCALLS=y`, `CONFIG_MEMBARRIER=y`, `CONFIG_AIO=y`, `CONFIG_COMPACTION=y`, `# CONFIG_IO_URING is not set`, `# CONFIG_MODULES is not set`, `# CONFIG_BLK_DEV_INITRD is not set`.
  - Namespaces, seccomp & cgroups: `CONFIG_NAMESPACES=y`, `CONFIG_UTS_NS=y`, `CONFIG_IPC_NS=y`, `CONFIG_USER_NS=y`, `CONFIG_PID_NS=y`, `CONFIG_NET=y`, `CONFIG_INET=y` (required so `bwrap --unshare-all` can configure `lo` `127.0.0.1` via `RTM_NEWADDR`; zero external NICs because `CONFIG_VIRTIO_NET` is unset), `CONFIG_NET_NS=y`, `CONFIG_UNIX=y`, `CONFIG_SECCOMP=y`, `CONFIG_SECCOMP_FILTER=y`, `CONFIG_BPF_JIT=y`, `# CONFIG_BPF_SYSCALL is not set`, `CONFIG_CGROUPS=y`, `CONFIG_MEMCG=y`, `CONFIG_CGROUP_PIDS=y`, `CONFIG_CGROUP_SCHED=y`, `CONFIG_FAIR_GROUP_SCHED=y`, `CONFIG_CFS_BANDWIDTH=y`, `CONFIG_CGROUP_FREEZER=y`, `CONFIG_PROC_FS=y`, `CONFIG_SYSFS=y`.
  - Filesystems (including required Kconfig parent gates `CONFIG_BLK_DEV=y` and `CONFIG_MISC_FILESYSTEMS=y`): `CONFIG_BLOCK=y`, `CONFIG_BLK_DEV=y`, `CONFIG_TMPFS=y`, `CONFIG_TMPFS_POSIX_ACL=y`, `CONFIG_TMPFS_XATTR=y`, `CONFIG_DEVTMPFS=y`, `CONFIG_DEVTMPFS_MOUNT=y`, `CONFIG_EXT4_FS=y`, `CONFIG_EXT4_FS_POSIX_ACL=y`, `CONFIG_INOTIFY_USER=y`, `CONFIG_MISC_FILESYSTEMS=y`, `CONFIG_EROFS_FS=y`, `CONFIG_EROFS_FS_XATTR=y`, `CONFIG_EROFS_FS_POSIX_ACL=y`, `CONFIG_EROFS_FS_ZIP=y`, `# CONFIG_EROFS_FS_ZIP_LZMA is not set`, `CONFIG_OVERLAY_FS=y`.
  - VirtIO & VMGenID (including required parent `CONFIG_VIRT_DRIVERS=y`; zero `virtio-net`!): `CONFIG_VIRT_DRIVERS=y`, `CONFIG_VIRTIO=y`, `CONFIG_VIRTIO_MENU=y`, `CONFIG_VIRTIO_MMIO=y`, `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y`, `CONFIG_VIRTIO_BLK=y`, `CONFIG_VSOCKETS=y`, `CONFIG_VIRTIO_VSOCKETS=y`, `CONFIG_VIRTIO_BALLOON=y`, `CONFIG_BALLOON_COMPACTION=y`, `CONFIG_PAGE_REPORTING=y`, `CONFIG_HW_RANDOM=y`, `CONFIG_HW_RANDOM_VIRTIO=y`, `CONFIG_VMGENID=y`, `# CONFIG_VIRTIO_NET is not set`.
- **`config-x86_64.fragment`:** `CONFIG_HYPERVISOR_GUEST=y`, `CONFIG_PARAVIRT=y`, `CONFIG_KVM_GUEST=y`, `CONFIG_PVH=y`, `CONFIG_PCI=y` (required by Linux 6.12 `ACPI depends on PCI`), `CONFIG_PM=y`, `CONFIG_ACPI=y`, `CONFIG_ACPI_REDUCED_HARDWARE_ONLY=y`, `CONFIG_SERIAL_8250=y`, `CONFIG_SERIAL_8250_CONSOLE=y`, `CONFIG_NR_CPUS=32`, `CONFIG_NO_HZ_IDLE=y`, `CONFIG_HIGH_RES_TIMERS=y`.
- **`config-aarch64.fragment`:** `CONFIG_ARM64=y`, `CONFIG_OF=y`, `# CONFIG_PCI is not set`, `CONFIG_SERIAL_AMBA_PL011=y`, `CONFIG_SERIAL_AMBA_PL011_CONSOLE=y`, `CONFIG_NR_CPUS=32`, `CONFIG_NO_HZ_IDLE=y`, `CONFIG_HIGH_RES_TIMERS=y`, `CONFIG_ARM_PSCI_FW=y`, `CONFIG_RTC_CLASS=y`, `CONFIG_RTC_DRV_PL031=y`.
- **`kvm/kernel/Dockerfile` & `kvm/kernel/build-kernel.sh`:**
  - `kvm/kernel/Dockerfile` installs build deps: `build-essential`, `bc`, `bison`, `flex`, `libelf-dev`, `libssl-dev`, `python3`, `xz-utils`, `ca-certificates`, `curl`, and `gcc-aarch64-linux-gnu` (needed for cross-arch `aarch64` `olddefconfig` `CC_HAS_*` probes and cross-compilation on `x86_64` hosts!).
  - Pinned `LINUX_VERSION=6.12.121` and `LINUX_SHA256=7b2d2012e6ec4014dd5c4762100e110bc48ee03852ca687afde8a21e85d62608` (verifies `sha256sum` before extracting!).
  - Supports `--arch x86_64|aarch64`, `--out-dir <dir>`, `--config-only` (runs `merge_config.sh` + `make olddefconfig` + mandatory `CONFIG_*` verification without full kernel compile; passes `ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-` when building `aarch64` on `x86_64`; full build produces `vmlinux` on `x86_64` or `Image` on `aarch64` using `KBUILD_BUILD_TIMESTAMP="1970-01-01 00:00:00"`, `KBUILD_BUILD_USER=shardc`, `KBUILD_BUILD_HOST=shardc`, `SOURCE_DATE_EPOCH=0`).
  - Always verifies every mandatory `CONFIG_*=y` symbol (including `CONFIG_HW_RANDOM_VIRTIO=y`, `CONFIG_VMGENID=y`, `CONFIG_EROFS_FS_ZIP=y`, `CONFIG_INET=y`, and `CONFIG_ACPI=y` on `x86_64` / `CONFIG_OF=y` on `aarch64`, plus `CONFIG_VIRTIO_NET` is NOT set) in the resulting `.config`, failing loudly if any dependency caused a symbol to drop during `olddefconfig`.
  - Emits `<out-dir>/vmlinux-x86_64` (or `<out-dir>/Image-aarch64`, omitted in `--config-only` mode), `<out-dir>/kernel-<arch>.config`, and atomically upserts ONLY the files emitted by this run (`kernel-<arch>.config`, plus the kernel binary when not `--config-only`) into `<out-dir>/SHA256SUMS` (preserving entries for other artifacts/architectures, deduplicating by basename, sorting by filename, and atomically replacing via `mv` from a temp file in `<out-dir>`).

#### 2. Guest Rootfs Builder (`kvm/rootfs/Dockerfile` & `kvm/rootfs/build-rootfs.sh`)
- **Two-image strategy (critical for `erofs-utils >= 1.5`):**
  - **Rootfs stage:** `ubuntu:22.04` (`glibc 2.35`, `ARG UBUNTU_BASE_IMAGE=ubuntu:22.04`, `ARG LLVM_VERSION=19`), built with `docker build --platform linux/amd64` (`x86_64`) or `linux/arm64` (`aarch64`).
  - **Packer stage / container:** `ubuntu:24.04` (`erofs-utils 1.7.1`, which supports `mkfs.erofs -U`, `fsck.erofs`, and `dump.erofs --ls --path=...`, unlike Ubuntu 22.04's `erofs-utils 1.4`).
- Installs in the `ubuntu:22.04` rootfs stage:
  - `gcc`, `libc6-dev`, `binutils`, `bubblewrap`, plus upstream LLVM 19 from `apt.llvm.org/jammy/ llvm-toolchain-jammy-19 main`: `clang-19`, `lld-19`, `llvm-19`.
  - Symlinks: `/usr/bin/clang -> clang-19`, `/usr/bin/clang++ -> clang++-19`, `/usr/bin/ld.lld -> ld.lld-19`, `/usr/bin/ld64.lld -> ld64.lld-19`, `/usr/bin/dsymutil -> dsymutil-19`, `/usr/bin/llvm-ar -> llvm-ar-19`.
  - Creates unprivileged guest worker user `shardc-guest` (`uid=1000`, `gid=1000`, home `/home/shardc-guest`, shell `/usr/sbin/nologin`) in `/etc/passwd` & `/etc/group`.
  - Installs input `shardc` binary (staged by `build-rootfs.sh` into a temporary Docker build context so `--shardc-bin` works for any host path!) at `/usr/local/bin/shardc` (`0755`), plus symlinks `/usr/local/bin/shardc-lld-driver -> /usr/local/bin/shardc` and `/usr/local/bin/shardc-guest-init -> /usr/local/bin/shardc`.
  - Creates clean empty mountpoint directories: `/proc`, `/sys`, `/sys/fs/cgroup`, `/dev`, `/tmp` (`1777`), `/run`, `/run/shardc-tc/tc0`, `/run/shardc-tc/tc1`, `/run/shardc-tc/tc2`, `/run/shardc-tc/tc3`, `/mnt/scratch`.
  - Captures `guest-manifest-<arch>.json` tool versions (`glibc_version`, `gcc_version`, `clang_version`, `lld_version`, `dsymutil_version`, `llvm_ar_version`, `bwrap_version`) inside the `ubuntu:22.04` rootfs container, strips `/var/lib/apt/lists/*`, `/var/cache/apt/*`, `/usr/share/doc/*`, `/usr/share/man/*`, `/usr/share/info/*`, `/var/log/*`.
- **Clean rootfs export & deterministic EROFS packing (in `build-rootfs.sh`):**
  - Exports the `ubuntu:22.04` rootfs image cleanly via `docker create` + `docker export` (preserving Ubuntu 22.04's `/bin -> usr/bin`, `/lib -> usr/lib`, `/lib64 -> usr/lib64`, `/sbin -> usr/sbin` usr-merge symlinks without leaking host `/proc`/`/sys`/`/dev`), extracts inside the `ubuntu:24.04` packer container, removes `/.dockerenv`, `/etc/resolv.conf`, `/etc/hosts`, empties `/proc`, `/sys`, `/dev`, `/tmp`, `/run/shardc-tc/*`, `/mnt/scratch`, strips setuid/setgid bits (`chmod -R a-s` where applicable without breaking symlinks), and packs:
    - `rootfs-<arch>.erofs` via `mkfs.erofs -zlz4hc -T 0 -U 00000000-0000-0000-0000-000000000000 --all-root ...` (`chmod 0444`)
    - `stub.erofs` (empty directory packed with `mkfs.erofs -zlz4hc -T 0 -U 00000000-0000-0000-0000-000000000000 --all-root ...`, `chmod 0444`)
    - Finalizes `guest-manifest-<arch>.json` with `arch`, `os` (`ubuntu-22.04`), probed versions, `shardc_sha256`, `rootfs_sha256`, `rootfs_bytes`, `stub_sha256`, `stub_bytes`, and atomically upserts the `<sha256>  <basename>` lines for `rootfs-<arch>.erofs`, `stub.erofs`, and `guest-manifest-<arch>.json` into `<out-dir>/SHA256SUMS` (using the same deduplicating, filename-sorted atomic upsert as `build-kernel.sh` so kernel + rootfs builds into the same `--out-dir` compose cleanly).
- `build-rootfs.sh` CLI: `./kvm/rootfs/build-rootfs.sh --shardc-bin <path> --arch <x86_64|aarch64> --out-dir <dir>` (zero root/loop-mount privileges required!).

#### 3. Verification Script (`kvm/verify-guest-artifacts.sh`)
- CLI: `./kvm/verify-guest-artifacts.sh --arch <x86_64|aarch64> --dir <dir> [--check-kernel-config] [--check-kernel-bin] [--check-rootfs]`
- Verifies:
  1. `SHA256SUMS` checksums if present.
  2. Kernel config: asserts every mandatory `CONFIG_*=y` symbol (including arch-specific `CONFIG_ACPI=y` + `CONFIG_PCI=y` on `x86_64`, `CONFIG_OF=y` on `aarch64`, `CONFIG_VMGENID=y`, `CONFIG_EROFS_FS_ZIP=y`, `CONFIG_VIRTIO_BLK=y`, `CONFIG_VIRTIO_VSOCKETS=y`, `CONFIG_VIRTIO_BALLOON=y`, `CONFIG_BALLOON_COMPACTION=y`, `CONFIG_PAGE_REPORTING=y`, `CONFIG_USER_NS=y`, `CONFIG_IPC_NS=y`, `CONFIG_SECCOMP_FILTER=y`, `CONFIG_MEMCG=y`, `CONFIG_CGROUP_PIDS=y`, `CONFIG_CFS_BANDWIDTH=y`, `CONFIG_NET=y`, `CONFIG_INET=y`, `CONFIG_NET_NS=y`, `CONFIG_EXT4_FS=y`, `CONFIG_INOTIFY_USER=y`, `CONFIG_HW_RANDOM_VIRTIO=y`) and asserts `CONFIG_VIRTIO_NET=y` is ABSENT.
  3. Kernel binary (when `--check-kernel-bin`): verifies non-empty `vmlinux-x86_64` ELF (`\x7fELF`) or `Image-aarch64` ARM64 magic (`ARMd` at offset `0x38`).
  4. Rootfs & stub (when `--check-rootfs`, uses an `ubuntu:24.04` `erofs-utils` Docker container when host lacks `dump.erofs >= 1.5` / `fsck.erofs`): runs `fsck.erofs` on `rootfs-<arch>.erofs` and `stub.erofs`, confirms `guest-manifest-<arch>.json` reports `glibc` `2.35` and LLVM `19`+, and verifies via `dump.erofs --path=<path>` (for individual file/symlink inodes, without `--ls`) and `dump.erofs --ls --path=<dir>` (for directories) presence of `/usr/local/bin/shardc`, `/usr/local/bin/shardc-lld-driver`, `/usr/local/bin/shardc-guest-init`, `/usr/bin/bwrap`, `/usr/bin/gcc`, `/usr/bin/clang`, `/usr/bin/ld.lld`, `/usr/bin/ld64.lld`, `/usr/bin/dsymutil`, `/usr/bin/llvm-ar`, `/run/shardc-tc/tc0`, `/run/shardc-tc/tc3`, `/mnt/scratch`.

### Steps
1. Create `kvm/kernel/config-common.fragment`, `config-x86_64.fragment`, `config-aarch64.fragment`, `Dockerfile`, and `build-kernel.sh`.
2. Create `kvm/rootfs/Dockerfile` and `build-rootfs.sh`.
3. Create `kvm/verify-guest-artifacts.sh` and concise `kvm/README.md` documenting commands and artifact outputs.
4. Smoke-test on `big-server-vm` (`~/phase-b-build/b2-p2`) using Docker:
   - Run `bash -n` on all `.sh` scripts.
   - Run `./kvm/kernel/build-kernel.sh --arch x86_64 --out-dir /tmp/b2-kvm-smoke --config-only` and `--arch aarch64 --out-dir /tmp/b2-kvm-smoke --config-only` to prove BOTH `x86_64` and `aarch64` Linux `6.12.121` kernel configs resolve cleanly via `olddefconfig` with ALL required `CONFIG_*=y` symbols enabled and `CONFIG_VIRTIO_NET` disabled!
   - Run `./kvm/kernel/build-kernel.sh --arch x86_64 --out-dir /tmp/b2-kvm-smoke` to compile a real `vmlinux-x86_64` binary and verify it with `./kvm/verify-guest-artifacts.sh`.
   - Build a dummy/real `shardc` binary input (e.g. a small static or release ELF binary) and run `./kvm/rootfs/build-rootfs.sh --shardc-bin ... --arch x86_64 --out-dir /tmp/b2-kvm-smoke`, then run `./kvm/verify-guest-artifacts.sh --arch x86_64 --dir /tmp/b2-kvm-smoke --check-kernel-config --check-kernel-bin --check-rootfs`, confirming `glibc 2.35`, LLVM 19, `bwrap`, valid EROFS, and clean `stub.erofs`.
   - Clean up `/tmp/b2-kvm-smoke` on `big-server-vm` after verification (do NOT commit built binary artifacts into git!).

### Done When
On `big-server-vm` in `~/phase-b-build/b2-p2`:
- `bash -n kvm/kernel/build-kernel.sh kvm/rootfs/build-rootfs.sh kvm/verify-guest-artifacts.sh` passes.
- `build-kernel.sh --arch aarch64 --config-only` passes `verify-guest-artifacts.sh --arch aarch64 --check-kernel-config`.
- Full `x86_64` kernel build (`vmlinux-x86_64`) + `x86_64` rootfs build (`rootfs-x86_64.erofs`, `stub.erofs`, `guest-manifest-x86_64.json`) pass `verify-guest-artifacts.sh --arch x86_64 --check-kernel-config --check-kernel-bin --check-rootfs`.
- `git status` in the worktree contains ONLY the listed files under `kvm/` (zero compiled artifacts committed).

### Commit
`feat(phase-b2): add reproducible Linux 6.12 guest kernel and Ubuntu 22.04 EROFS rootfs builders`

---

## Phase 3 (depends on Phase 1): Config/CLI, `--prepack-erofs-toolchains`, & Worker Runner Integration

### Goal
Wire `kvm_data_dir` and `mkfs_erofs_path` config/env/CLI flags, implement `shardc worker --prepack-erofs-toolchains` for Milestone B5 AMI baking, and integrate `ErofsToolchainStore` into `run_worker_inner` startup discovery and M11d `InstallToolchain` eviction/superseding.

### Edit
- `src/config.rs`
- `src/cli.rs`
- `src/main.rs`
- `src/worker/runner.rs`
- `src/worker/mod.rs`

### Contracts

#### 1. `src/config.rs`
Add to `WorkerConfig` (right after `discovery_cache_file: Option<PathBuf>`):
```rust
    /// Root directory for single-filesystem KVM artifacts (EROFS toolchain store, base snapshot,
    /// scratch disks, jailer chroots). Defaults to `<data_dir>/worker/kvm`.
    pub kvm_data_dir: Option<PathBuf>,
    /// Optional explicit path to `mkfs.erofs` (defaults to `PATH` lookup).
    pub mkfs_erofs_path: Option<PathBuf>,
```
Defaults in `WorkerConfig::default()`: `kvm_data_dir: None`, `mkfs_erofs_path: None`.
Env vars in `Config::load_with_env` (matching `SHARDC_WORKER_DISCOVERY_CACHE_FILE` at `src/config.rs:950-956` — empty string explicitly clears to `None`):
- `SHARDC_WORKER_KVM_DATA_DIR` -> `config.worker.kvm_data_dir = if val.is_empty() { None } else { Some(PathBuf::from(val)) }`
- `SHARDC_WORKER_MKFS_EROFS_PATH` -> `config.worker.mkfs_erofs_path = if val.is_empty() { None } else { Some(PathBuf::from(val)) }`
Empty-path normalization in `Config::load_with_env` (mirroring `bwrap_path` / `discovery_cache_file`).
Path helpers on `Config`:
```rust
    pub fn worker_kvm_data_dir(&self) -> PathBuf {
        self.worker
            .kvm_data_dir
            .clone()
            .unwrap_or_else(|| self.resolved_data_dir().join("worker").join("kvm"))
    }

    pub fn worker_erofs_toolchains_dir(&self) -> PathBuf {
        self.worker_kvm_data_dir().join("toolchains")
    }
```

#### 2. `src/cli.rs` and `src/main.rs`
Add to `Command::Worker` (right after `warm_discovery_cache: bool`):
```rust
        #[arg(long)]
        kvm_data_dir: Option<PathBuf>,
        #[arg(long)]
        mkfs_erofs_path: Option<PathBuf>,
        #[arg(long)]
        prepack_erofs_toolchains: bool,
```
Update exhaustive matches at `src/cli.rs:804` and `src/main.rs:321`.
In `src/main.rs`, apply `kvm_data_dir` and `mkfs_erofs_path` **before** `if warm_discovery_cache` (L447), and handle `warm_discovery_cache` and `prepack_erofs_toolchains` together so passing either flag alone or BOTH flags together works seamlessly in a single AMI-baking command:
```rust
                    if let Some(dir) = kvm_data_dir {
                        config.worker.kvm_data_dir = if dir.as_os_str().is_empty() {
                            None
                        } else {
                            Some(dir)
                        };
                    }
                    if let Some(path) = mkfs_erofs_path {
                        config.worker.mkfs_erofs_path = if path.as_os_str().is_empty() {
                            None
                        } else {
                            Some(path)
                        };
                    }
                    if warm_discovery_cache || prepack_erofs_toolchains {
                        let cache_path = config.worker_discovery_cache_path();
                        let res = shardc::worker::discovery_cache::discover_worker_capabilities_cached(
                            Some(&cache_path),
                            config.worker.clang_path.as_deref(),
                            config.worker.dsymutil_path.as_deref(),
                            config.worker.llvm_ar_path.as_deref(),
                            warm_discovery_cache,
                            warm_discovery_cache,
                        )?;
                        if warm_discovery_cache {
                            let clang_ver = res
                                .clang
                                .as_ref()
                                .map(|c| c.info.clang_version.as_str())
                                .unwrap_or("none");
                            let dsymutil_str = res
                                .dsymutil_bin
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| "none".to_string());
                            let llvm_ar_str = res
                                .llvm_ar_bin
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| "none".to_string());
                            println!(
                                "Wrote worker discovery cache to {}: {} toolchains, clang={clang_ver}, dsymutil={dsymutil_str}, llvm-ar={llvm_ar_str}",
                                cache_path.display(),
                                res.toolchains.len(),
                            );
                        }
                        if prepack_erofs_toolchains {
                            let store = shardc::worker::erofs_store::ErofsToolchainStore::open(
                                config.worker_erofs_toolchains_dir(),
                                config.worker.mkfs_erofs_path.as_deref(),
                            )?;
                            let report = store.reconcile_discovered_toolchains(&res.toolchains)?;
                            let stub_path = store.ensure_stub_erofs()?;
                            println!(
                                "Pre-packed EROFS toolchains in {}: {} packed, {} reused, {} orphans removed, stub={}",
                                store.toolchains_dir().display(),
                                report.packed_count,
                                report.reused_count,
                                report.unlinked_orphans,
                                stub_path.display(),
                            );
                        }
                        return Ok(0);
                    }
```

#### 3. `src/worker/runner.rs` & `src/worker/mod.rs`
- Add public wrapper (re-exported in `src/worker/mod.rs`):
```rust
pub async fn run_worker_with_erofs_store(
    config: &Config,
    shutdown: oneshot::Receiver<()>,
    erofs_store: Arc<crate::worker::erofs_store::ErofsToolchainStore>,
) -> anyhow::Result<()> {
    run_worker_inner(config, shutdown, None, None, None, Some(erofs_store)).await
}
```
- Extend `run_worker_inner` with `erofs_store: Option<Arc<ErofsToolchainStore>>` (existing wrappers pass `None`).
- Extract a clean, testable synchronization helper used live by `run_worker_inner` for both startup and `InstallToolchain`:
  - **Startup reconciliation** (right after `discovered` is ready, before `toolchains = Arc::new(RwLock::new(discovered))`): if `let Some(ref store) = erofs_store`, run `store.reconcile_discovered_toolchains(&discovered)` + `store.ensure_stub_erofs()` in `tokio::task::spawn_blocking`, logging packed/reused/orphan counts (failing startup if packing fails).
  - **M11d eviction hook** (in `InstallToolchain` after `evicted_victims` are removed from `toolchains` and `UpdateToolchains` is sent, **unconditionally BEFORE** `uninstall_toolchain_blocking(&victim)` so proactive unmount begins immediately and `.erofs` images never leak even if `rustup toolchain uninstall` fails): for each evicted `victim` name, call `store.mark_toolchain_evicted(&victim)` (logging whether unlinked immediately or marked `PendingUnmount`).
  - **M11d install / in-place update hook** (in `InstallToolchain` after `install_toolchain_blocking` returns `Some(tc)`):
    1. Build the post-merge candidate `DiscoveredToolchain` without duplicating private `merge_into_existing`: under `toolchains_c.read()`, find any matching existing entry by the 5-field dedup key `(rustc_release, commit_hash, host_triple, llvm_version, rustc_bin)` (`src/worker/toolchain.rs:810-815`), put its clone (if any) into a 1-element `Vec<DiscoveredToolchain>`, call `merge_toolchain_into(&mut tmp, tc.clone())`, and take `tmp.into_iter().next().unwrap()` as `candidate` (so the hash reflects the exact union of targets/cranelift/clippy **without** publishing the un-packed toolchain yet!).
    2. If `let Some(ref store) = erofs_store_c`, pack it in `spawn_blocking` via `store.ensure_packed_toolchain(&candidate)` **before** mutating `toolchains_c` and sending `UpdateToolchains`. If packing fails, log warning and skip advertising the toolchain (never advertise an un-packed toolchain to Coordinator when an EROFS store is active!).
    3. Only after packing succeeds, acquire `toolchains_c.write()`, call `merge_toolchain_into(&mut guard, tc)`, record in `dynamic_tracker_c`, bump `toolchain_gen_c`, and send `UpdateToolchains`.

### Steps
1. Add `kvm_data_dir`, `mkfs_erofs_path`, env vars, empty-path normalization, and `worker_kvm_data_dir()` / `worker_erofs_toolchains_dir()` in `src/config.rs`, plus unit test.
2. Add `--kvm-data-dir`, `--mkfs-erofs-path`, `--prepack-erofs-toolchains` to `Command::Worker` in `src/cli.rs`, update `src/cli.rs:804` and add CLI unit test.
3. Wire the flags and `if prepack_erofs_toolchains` fast path in `src/main.rs`.
4. Wire `Option<Arc<ErofsToolchainStore>>` into `run_worker_inner`, startup discovery, and `InstallToolchain` (eviction + pack-before-advertise + in-place supersede) in `src/worker/runner.rs`, and re-export `run_worker_with_erofs_store` in `src/worker/mod.rs`.
5. Add unit tests in `src/config.rs`, `src/cli.rs`, and `src/worker/runner.rs`.

### Tests
- `src/config.rs`: `kvm_erofs_config_defaults_toml_and_env` (defaults `<data_dir>/worker/kvm/toolchains`, TOML overrides, `SHARDC_WORKER_KVM_DATA_DIR` & `SHARDC_WORKER_MKFS_EROFS_PATH` env overrides, empty string clears to `None`).
- `src/cli.rs`: `cli_parses_kvm_erofs_worker_flags` (`--kvm-data-dir`, `--mkfs-erofs-path`, `--prepack-erofs-toolchains`).
- `src/worker/runner.rs`: `erofs_store_startup_and_eviction_hook_helpers` (verifies startup reconcile + eviction hook + post-merge candidate hash reflects union of targets/clippy/cranelift before `UpdateToolchains`).

### Done When
On `big-server-vm` in `~/phase-b-build/b2-p3`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib config::tests` passes.
- `cargo test --lib cli::tests` passes.
- `cargo test --lib worker::erofs_store::tests` passes.
- `cargo test --lib worker::runner::tests` passes.

### Commit
`feat(phase-b2): wire EROFS toolchain store into config, prepack CLI, and worker runner`

---

## Phase 4 (depends on Phase 3): EROFS Store Integration E2E Suite

### Goal
Verify the full EROFS toolchain store lifecycle end-to-end against a real `Coordinator` + `run_worker_with_erofs_store` and the `shardc worker --prepack-erofs-toolchains` CLI binary.

### Edit
- `tests/phase_b2_erofs_store_e2e.rs` (new file)

### Steps
1. Create `tests/phase_b2_erofs_store_e2e.rs` using mock `ErofsPacker` (deterministic, fast, zero host `mkfs.erofs` requirement) plus a real executable shim script for `--mkfs-erofs-path` to exercise the real `shardc` CLI `--prepack-erofs-toolchains` path end-to-end!
2. Implement the 5 E2E tests below.
3. Verify on `big-server-vm` alongside `m11e` / `phase_b1` regression suites and `clippy`.

### Tests
1. `b2_e2e_worker_startup_packs_and_reuses_erofs_images_with_and_without_discovery_cache`:
   - Starts a live Coordinator + `run_worker_with_erofs_store` with a counting mock `ErofsPacker` (cold discovery cache miss -> packs every discovered toolchain once + creates `stub.erofs`).
   - Restarts a second `run_worker_with_erofs_store` pointing at the same `toolchains_dir` (both WITH the warm discovery cache AND with a deleted discovery cache) and verifies **0 new packer calls** (0ms AMI reuse path) and all discovered toolchains registered in `store.image_for_toolchain(...)`.
2. `b2_e2e_in_place_target_and_clippy_update_supersedes_image_and_gcs_on_unmount`:
   - Simulates a mounted toolchain `<hash1>` (holding `ErofsMountGuard`), subscribes to `store.subscribe_gc_unmounts()`, packs an in-place updated toolchain adding a target and `clippy_supported = true` -> `<hash2>`.
   - Verifies `<hash2>.erofs` exists (`0444`), `<hash1>` triggers a proactive unmount notification, `<hash1>.erofs` remains on disk while mounted (and rejects new `acquire_mount`), and `<hash1>.erofs` is unlinked immediately upon dropping the guard while `<hash2>.erofs` stays intact.
3. `b2_e2e_m11d_dynamic_eviction_defers_unlink_until_vm_unmount_and_survives_reactivation`:
   - Tests full M11d eviction -> `mark_toolchain_evicted` -> proactive unmount channel -> refcount `1 -> 0` unlink, AND re-activation cancelling `pending_gc` while a mount is still held.
4. `b2_e2e_cli_prepack_erofs_toolchains_runs_and_is_idempotent`:
   - Invokes the real compiled `shardc` binary (`env!("CARGO_BIN_EXE_shardc")`) with isolated `XDG_CONFIG_HOME=<tmp>/xdg-cfg` (and clearing conflicting `SHARDC_*` env vars) and `worker --kvm-data-dir <tmp> --mkfs-erofs-path <shim> --discovery-cache-file <tmp/cache.json> --prepack-erofs-toolchains` twice.
   - Asserts exit code 0 both times: run 1 packs `N >= 1` toolchains + creates `stub.erofs`; run 2 reports `0 packed, N reused` (proving 0ms idempotent AMI pre-pack).
5. `b2_e2e_orphan_and_stale_tmp_cleanup_preserves_stub_and_active_images`:
   - Plants stale `.tmp.999.1.erofs`, orphan `<64-hex>.erofs`, and valid `stub.erofs`, runs `run_worker_with_erofs_store`, and verifies stale temp + orphan are removed while `stub.erofs` and all active `<hash>.erofs` remain intact.

### Done When
On `big-server-vm` in `~/phase-b-build/b2`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --test phase_b2_erofs_store_e2e` passes (all 5 tests).
- `cargo test --test phase_b1_tenant_protocol_and_affinity_e2e` passes.
- `cargo test --lib worker::erofs_store::tests` and `cargo test --lib worker::runner::tests` pass.

### Commit
`test(phase-b2): add E2E tests for EROFS toolchain store, GC lifecycle, and prepack CLI`
