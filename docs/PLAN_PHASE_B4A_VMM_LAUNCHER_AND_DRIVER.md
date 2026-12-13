# Implementation Plan: Milestone B4a — Privileged VMM Launcher, Base Snapshot & Single-VM Firecracker Driver

## Summary

Milestone B4a delivers the privileged/unprivileged host KVM foundation for Firecracker microVMs (`>= v1.16.2` + `jailer`): (1) KVM host configuration, symlink-safe `safe_fs` hardlink/removal primitives (TOCTOU-free `/proc/self/fd` `linkat` + `O_NOFOLLOW` recursive removal), fail-closed KVM startup probe (`>= 1.16.2`, `/dev/kvm`, `mkfs.erofs`, `mkfs.ext4`, same-FS `st_dev` check), length-prefixed `SCM_RIGHTS` UDS launcher wire protocol + client, and zero-dependency HTTP/1.1-over-`UnixStream` Firecracker REST API client, (2) the minimal privileged VMM Launcher Helper (`src/vmm_launcher.rs` + `shardc vmm-launcher` CLI contract locking the systemd interface for Milestone B5) enforcing fixed root dirs, `SO_PEERCRED` caller authentication, strict `<64-hex>.erofs` / `vm_id` validation, unique per-VM UID/GID allocation, pre-load sparse/reflink `ext4` scratch disk provisioning, `jailer --new-pid-ns` chroot & parent/per-VM host cgroup v2 (`memory.max` ~85% host RAM, optional `memory.swap.max = 0`, dynamic `cpu.max`, `cgroup.kill`) management, `fchown(0, 0)` + `0444` base-snapshot promotion, post-load `ConnectVsock` `SCM_RIGHTS` handoff, and symlink-safe teardown, (3) `SingleVmFirecrackerDriver` + `MicroVmHandle` handling one-time host-boot local base snapshot creation (~400ms), guest-authoritative `ProbeCapabilities`, ~5–30ms snapshot-restore clones, `ResetCheck`, and live `PATCH /drives/tcN` + `MountToolchain`/`UnmountToolchain` swaps, and (4) comprehensive unit + integration tests (unprivileged mock-ops tests always run in `cargo test`, plus an opt-in live-KVM E2E test).

## Prerequisites
- Milestones B1, B2, and B3a merged on `origin/main` (`e51ac2b`).
- Isolated worktree `/home/sebastien/travaux/many-rusts/.claude/worktrees/phase-b4a` on branch `feat/phase-b4a-vmm-launcher` (cut from `e51ac2b`).
- Warm remote build seed on `big-server-vm:~/phase-b-build/b4a-base`.

## Read First
- `docs/DESIGN_PHASE_B_MICROVM_ISOLATION.md` — Sections 2.2B, 2.2C, 2.2D, Decisions B1, B3, B4, B5, B8, B10, Milestone B4a (L215–L218)
- `src/config.rs` — `WorkerConfig` (L328–L424, L975–L990, L1100–L1115, L1383–L1392)
- `src/cli.rs` — `Command::Worker` (L125–L153), `KNOWN_SUBCOMMANDS` (L484–L503), exhaustive `Command::Worker` test match (L865)
- `src/main.rs` — startup & `init_tracing` (L90–L158), `Config::load` (L236), `Command::Worker` dispatch & override validation (L354, L461–L496)
- `src/worker/safe_fs.rs` — `open_confined_regular_file` and `imp` (L1–L260)
- `src/worker/erofs_store.rs` — `STUB_EROFS_FILENAME`, `is_valid_erofs_hash`, `MkfsErofsPacker::probe`, `ErofsToolchainStore::acquire_mount`, `ensure_stub_erofs`
- `src/worker/cgroup.rs` — `CGROUP_CPU_PERIOD_USEC`, `compute_jobs_memory_max_bytes`, `parse_meminfo_total_bytes`, `parse_memory_events_oom_killed`, `cleanup_cgroup_dir_retry` (L539–L550), `memory.swap.max` `NotFound` handling (L797, L864, L1072), `CgroupCpuController::format_cpu_max`
- `src/worker/guest_client.rs` — `GuestControlClient::from_stream` (L83–L277), `GuestDataClient::from_stream` (L414)
- `src/guest_proto.rs` — `GUEST_CONTROL_VSOCK_PORT`, `GUEST_DATA_VSOCK_PORT`, `GUEST_TOOLCHAIN_SLOT_COUNT`, `firecracker_vsock_connect_handshake`, `GuestStream::Unix`, `ResetCheckRequest`, `MountToolchainRequest`, `UnmountToolchainRequest`, `GuestCapabilities`

## What It Is, and What It Is Not
- **What works when done:**
  - `shardc vmm-launcher` runs as the minimal privileged host daemon speaking length-prefixed JSON + `SCM_RIGHTS` FD passing over a `SO_PEERCRED`-authenticated UDS, with a locked systemd `ExecStart` CLI contract for Milestone B5.
  - `probe_kvm_host_prerequisites` fails closed if `/dev/kvm`, Firecracker `>= v1.16.2`, `jailer >= v1.16.2`, `mkfs.erofs`, `mkfs.ext4`, kernel/rootfs, or single-FS `st_dev` invariants are missing.
  - `SingleVmFirecrackerDriver` cold-boots a base VM once, probes `GuestCapabilities`, pauses and promotes the root-owned `0444` local base snapshot (`vm.state` + `vm.mem`), restores tenant clones with fresh sparse/reflink `ext4` scratch disks, runs `ResetCheck`, connects both Control and Data ports via `ConnectVsock`, and attaches/detaches live EROFS toolchain slots (`tc0..tc3`).
  - All security/protocol/HTTP/cgroup/scratch/driver integration tests pass unprivileged via `cargo test`, plus an opt-in live-KVM real Firecracker E2E test (`SHARDC_KVM_E2E=1`).
- **What is out of scope:**
  - Multi-tenant warm VM pool supervisor, LRU/pressure eviction, multi-VM spill, idle `drop_caches` scheduler, and `src/worker/runner.rs` `kvm-microvm` dispatch (Milestone B4b).
  - Guest streaming pipelining / bitcode / slot-control extensions (Milestone B3b, running in parallel).
  - Packer AMI build scripts & systemd packaging (Milestone B5 in `shardc-cloud`).

## Decisions This Plan Relies On
| ID | Summary |
|---|---|
| B1 | Firecracker `>= v1.16.2` + `jailer` (mitigating CVE-2026-122192 & CVE-2026-1386) |
| B3 | Unprivileged `worker` supervisor + minimal privileged VMM launcher (`shardc vmm-launcher`) with unique per-VM UID & GID + `SCM_RIGHTS` UDS FD handoff |
| B4 | Single-FS layout (`toolchains`, `base`, `chroots` on same `st_dev`), RO `0444` hardlinks (`root/drives` `0755 0:0`), atomic `renameat` swap for `PATCH /drives/tcN` |
| B5 | Host-boot local base snapshot (~400ms, promoted `fchown(0, 0)` + `0444` so recycled `boot_vm_uid` can NEVER poison base snapshot), Linux `>= 6.10` (`CONFIG_VMGENID=y`, no `acpi=off` on `x86_64`), post-`ResetCheck` worker spawn |
| B8 | `virtio-balloon` `free_page_reporting: true` enabled at boot + parent host VMM cgroup (`memory.max` ~85% host RAM, `memory.swap.max = 0` when supported) |
| B10 | Default `vm_max_vcpus = 32` (`1..=32`), `vm_max_mem_mib = min(16384, 75% host RAM)`, `vm_scratch_size_mib = 16384` (16 GiB sparse ext4), `vm_scratch_cas_max_bytes = 2 GiB` |

## Versions
Zero new Cargo dependencies. Uses existing `libc = "0.2.191"`, `tokio = "1.54.1"`, `serde = "1.0.229"`, `serde_json = "1.0.154"`, `anyhow = "1.0.105"`, `thiserror = "2.0.21"`, `async-trait = "0.1.92"`, `tempfile = "3.27.0"`, `tracing = "0.1.44"`, `uuid = "1.29.3"`.

## Phase Dependency Graph & Parallelism
```text
Phase 1: Foundation — Safe FS, KVM Config, Startup Probe, Launcher SCM_RIGHTS Proto & Firecracker HTTP Client
  Edits: src/worker/safe_fs.rs, src/config.rs,
         src/worker/kvm_probe.rs (new), src/worker/vmm_launcher_proto.rs (new),
         src/worker/firecracker.rs (new), src/worker/mod.rs
     │
     ├──────────────────────────────┐
     ▼                              ▼
Phase 2 (PARALLEL):            Phase 3 (PARALLEL):
Privileged VMM Launcher        Single-VM Firecracker Driver
Daemon & CLI Contract          (Base Snapshot, Clone & Slots)
  Edits:                         Edits:
  src/vmm_launcher.rs (new),     src/worker/vm_driver.rs (new),
  src/lib.rs, src/cli.rs,        src/worker/mod.rs
  src/main.rs
     │                              │
     └──────────────┬───────────────┘
                    ▼
Phase 4: End-to-End Integration & Live-KVM Verification
  Edits: tests/phase_b4a_vmm_launcher_and_driver_e2e.rs (new)
```
- Phases 2 and 3 have **100% disjoint Edit lists** and run in parallel in separate worktrees (`phase-b4a-p2`, `phase-b4a-p3`) after Phase 1 commits and passes verification.
- Entire Milestone B4a has **0 overlapping files** with Milestone B3b.

---

## Phase 1: Foundation — Safe FS Primitives, KVM Config, Startup Probe, Launcher Wire Protocol & Firecracker HTTP/1.1 Client

### Goal
Add symlink-safe hardlink/removal primitives to `safe_fs.rs`, KVM worker config fields/validators/helpers to `config.rs`, fail-closed `kvm_probe.rs`, length-prefixed `SCM_RIGHTS` launcher protocol + client (`vmm_launcher_proto.rs`), and the zero-dependency HTTP/1.1-over-UDS Firecracker API client (`firecracker.rs`).

### Edit
- `src/worker/safe_fs.rs`
- `src/config.rs`
- `src/worker/kvm_probe.rs` (new file)
- `src/worker/vmm_launcher_proto.rs` (new file)
- `src/worker/firecracker.rs` (new file)
- `src/worker/mod.rs`

### Contracts

#### 1. `src/worker/safe_fs.rs` — Symlink-Safe Privileged FS Primitives
```rust
/// Opens `rel_path` strictly beneath `root_dir` as a directory fd using
/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` at every component.
/// Supports `rel_path == Path::new("")` (opening `root_dir` itself with `O_DIRECTORY | O_NOFOLLOW`).
#[cfg(unix)]
pub fn open_confined_dir_nofollow(root_dir: &Path, rel_path: &Path) -> io::Result<std::os::fd::OwnedFd>;

/// Verifies `src_rel` under `src_root` is a regular file (`open_confined_regular_file`: `O_NOFOLLOW`, `S_IFREG`)
/// on the exact same filesystem (`st_dev`) as `dst_root`'s parent dir (returning `EXDEV` if mismatched).
/// Parent directory of `dst_rel` under `dst_root` MUST already exist (opened via `open_confined_dir_nofollow`).
/// If `enforce_readonly_0444`, calls `fchmod(src_fd, 0o444)` on the verified open fd.
/// Atomically installs a hardlink at `dst_rel` under `dst_root`:
/// - On Linux: uses `linkat(AT_FDCWD, "/proc/self/fd/{src_fd}", dst_dir_fd, target_name, AT_SYMLINK_FOLLOW)`
///   to link the exact verified inode (eliminating name-based TOCTOU on `worker`-writable `toolchains/`!).
///   (On non-Linux Unix: uses `linkat(src_parent_fd, src_leaf, dst_dir_fd, target_name, 0)`.)
/// - When `replace_existing` is true: links to a unique sibling temp name `.tmp.<pid>.<atomic_seq>` inside
///   `dst_dir_fd`, then calls `renameat(dst_dir_fd, tmp_name, dst_dir_fd, dst_leaf)` (unlinking `tmp_name` on error).
/// - When `replace_existing` is false: links directly to `dst_leaf` (failing with `EEXIST` if present).
pub fn hardlink_confined_regular_file(
    src_root: &Path,
    src_rel: &Path,
    dst_root: &Path,
    dst_rel: &Path,
    replace_existing: bool,
    enforce_readonly_0444: bool,
) -> io::Result<()>;

/// Symlink-safely removes `rel_path` (directory tree or single non-directory entry/symlink) strictly
/// beneath `root_dir` using `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` + `fdopendir(dir_fd.into_raw_fd())`
/// + `readdir` + `unlinkat(0 | AT_REMOVEDIR)` with a hard recursion cap (`MAX_REMOVE_DEPTH = 64`).
/// Rejects empty `rel_path` (never removes `root_dir` itself) or non-`Normal` components.
/// Returns `Ok(())` if `rel_path` does not exist (`ENOENT`).
/// Handles non-directory/symlink targets (`ENOTDIR`/`ELOOP` -> `unlinkat(parent, leaf, 0)`) and directory
/// unlinking (`EISDIR`/`EPERM` on macOS -> descend and `unlinkat(parent, leaf, AT_REMOVEDIR)`).
pub fn remove_dir_all_confined(root_dir: &Path, rel_path: &Path) -> io::Result<()>;

/// Race-free, symlink-proof Unix Domain Socket connect strictly beneath `root_dir` (critical when
/// root `vmm-launcher` connects to `vm_uid`-owned `run/firecracker.socket` or `v.sock` so a compromised
/// Firecracker process cannot symlink them to `/run/systemd/private` or `/var/run/docker.sock`!):
/// - Opens parent dir via `open_confined_dir_nofollow` (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`).
/// - On Linux (`#[cfg(target_os = "linux")]`): opens leaf via `openat(parent_fd, leaf, O_PATH | O_NOFOLLOW | O_CLOEXEC)`,
///   verifies `fstat(path_fd)` has `(st_mode & S_IFMT) == S_IFSOCK` (returning `InvalidInput`/`NotFound` otherwise),
///   and calls `std::os::unix::net::UnixStream::connect(format!("/proc/self/fd/{}", path_fd.as_raw_fd()))`!
/// - On non-Linux Unix: verifies `symlink_metadata` has no symlinks on every component and leaf is `is_socket()` before connecting.
#[cfg(unix)]
pub fn connect_confined_unix_stream(
    root_dir: &Path,
    rel_path: &Path,
) -> io::Result<std::os::unix::net::UnixStream>;
```
- **Cross-platform `libc` hygiene note:** Cast mode literals (`0o444 as libc::mode_t`) and `timeval` / `msghdr` / `cmsghdr` integer fields explicitly so `cargo clippy --all-targets -- -D warnings` passes cleanly on both Linux and macOS.

#### 2. `src/config.rs` — KVM Worker Configuration, Validators & Single-FS Path Helpers
- Constants:
  ```rust
  pub const DEFAULT_VM_MAX_VCPUS: u32 = 32;
  pub const MAX_FIRECRACKER_VCPUS: u32 = 32;
  pub const MIN_VM_MEM_MIB: u32 = 256;
  pub const MAX_VM_MEM_MIB: u32 = 262_144; // 256 GiB
  pub const DEFAULT_VM_AUTO_MEM_CAP_MIB: u32 = 16 * 1024; // 16 GiB
  pub const MIN_VM_SCRATCH_SIZE_MIB: u64 = 256;
  pub const MAX_VM_SCRATCH_SIZE_MIB: u64 = 1_048_576; // 1 TiB
  pub const DEFAULT_VM_SCRATCH_SIZE_MIB: u64 = 16 * 1024; // 16 GiB
  pub const DEFAULT_VMM_PARENT_CGROUP: &str = "shardc-vmm";
  pub const DEFAULT_VMM_MEMORY_MAX_FRACTION: f64 = 0.85;
  pub const DEFAULT_VMM_OVERHEAD_MIB: u64 = 256;
  pub const DEFAULT_VM_UID_BASE: u32 = 300_000;
  pub const DEFAULT_VM_UID_COUNT: u32 = 1024;
  ```
- New `WorkerConfig` fields (note `WorkerConfig` uses struct-level `#[serde(default)]` + `impl Default for WorkerConfig` at L328–L424, NOT field-level `#[serde(default = ...)]`):
  - `pub kvm_launcher_socket: Option<PathBuf>` (`SHARDC_WORKER_KVM_LAUNCHER_SOCKET`)
  - `pub kvm_kernel_path: Option<PathBuf>` (`SHARDC_WORKER_KVM_KERNEL_PATH`)
  - `pub kvm_rootfs_path: Option<PathBuf>` (`SHARDC_WORKER_KVM_ROOTFS_PATH`)
  - `pub firecracker_path: Option<PathBuf>` (`SHARDC_WORKER_FIRECRACKER_PATH`)
  - `pub jailer_path: Option<PathBuf>` (`SHARDC_WORKER_JAILER_PATH`)
  - `pub vm_max_vcpus: u32` (default `32`, `SHARDC_WORKER_VM_MAX_VCPUS`)
  - `pub vm_max_mem_mib: u32` (default `0` = auto `min(16384, 75% host RAM MiB)`, `SHARDC_WORKER_VM_MAX_MEM_MIB`)
  - `pub vm_scratch_size_mib: u64` (default `16384`, `SHARDC_WORKER_VM_SCRATCH_SIZE_MIB`)
  - `pub vm_scratch_cas_max_bytes: u64` (default `crate::guest_proto::DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES`; `0` allowed and treated as `DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES` matching `src/guest/init.rs:832`, `SHARDC_WORKER_VM_SCRATCH_CAS_MAX_BYTES`)
- Public validation & resolution helpers on `src/config.rs` (also called by `src/main.rs` after applying CLI overrides!):
  - `pub fn validate_worker_kvm_config(worker: &WorkerConfig) -> anyhow::Result<()>` (validates `1..=MAX_FIRECRACKER_VCPUS`, `vm_max_mem_mib == 0 || (MIN_VM_MEM_MIB..=MAX_VM_MEM_MIB).contains(&vm_max_mem_mib)`, `(MIN_VM_SCRATCH_SIZE_MIB..=MAX_VM_SCRATCH_SIZE_MIB).contains(&vm_scratch_size_mib)`).
  - `pub fn normalize_optional_path(path: Option<PathBuf>) -> Option<PathBuf>` (converts empty `PathBuf` to `None`).
  - `pub fn resolve_vm_mem_mib(configured_mib: u32, host_total_bytes: u64) -> u32`: if `configured_mib > 0` returns `configured_mib.clamp(MIN_VM_MEM_MIB, MAX_VM_MEM_MIB)`, else computes `((host_total_bytes as u128 * 75 / 100) / (1024 * 1024))` (using `u128` to avoid overflow!) clamped to `MIN_VM_MEM_MIB..=DEFAULT_VM_AUTO_MEM_CAP_MIB`.
  - `pub fn default_kvm_kernel_filename_for_arch(arch: &str) -> anyhow::Result<&'static str>` (`"x86_64" => "vmlinux-x86_64"`, `"aarch64" => "Image-aarch64"`).
  - `pub fn default_kvm_rootfs_filename_for_arch(arch: &str) -> anyhow::Result<&'static str>` (`"x86_64" => "rootfs-x86_64.erofs"`, `"aarch64" => "rootfs-aarch64.erofs"`).
- New `Config` path helpers (all under `worker_kvm_data_dir()` on the same filesystem):
  - `pub fn worker_kvm_base_dir(&self) -> PathBuf` (`<kvm_data_dir>/base`)
  - `pub fn worker_kvm_chroot_base_dir(&self) -> PathBuf` (`<kvm_data_dir>/chroots`)
  - `pub fn worker_kvm_launcher_socket(&self) -> PathBuf` (`kvm_launcher_socket` or `<kvm_data_dir>/vmm-launcher.sock`)
  - `pub fn worker_kvm_kernel_path(&self) -> PathBuf` (`kvm_kernel_path` or `<base>/<default_kernel_filename>`)
  - `pub fn worker_kvm_rootfs_path(&self) -> PathBuf` (`kvm_rootfs_path` or `<base>/<default_rootfs_filename>`)

#### 3. `src/worker/kvm_probe.rs` — Fail-Closed KVM Host Startup Probe
```rust
pub const MIN_FIRECRACKER_VERSION: (u32, u32, u32) = (1, 16, 2);

#[derive(Debug, Clone)]
pub struct KvmHostProbeConfig<'a> {
    pub toolchains_dir: &'a Path,
    pub base_dir: &'a Path,
    pub chroot_base_dir: &'a Path,
    pub kernel_path: &'a Path,
    pub rootfs_path: &'a Path,
    pub explicit_firecracker: Option<&'a Path>,
    pub explicit_jailer: Option<&'a Path>,
    pub explicit_mkfs_erofs: Option<&'a Path>,
    pub explicit_mkfs_ext4: Option<&'a Path>,
    /// Default `true` in production; set `false` only in unprivileged unit/E2E tests without `/dev/kvm`.
    pub check_kvm_device: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvmHostProbeResult {
    pub firecracker_path: PathBuf,
    pub firecracker_version: (u32, u32, u32),
    pub jailer_path: PathBuf,
    pub jailer_version: (u32, u32, u32),
    pub mkfs_erofs_path: PathBuf,
    pub mkfs_ext4_path: PathBuf,
    pub kernel_path: PathBuf,
    pub rootfs_path: PathBuf,
    pub fs_dev_id: u64,
}

/// Parses the first line of `firecracker --version` / `jailer --version` (e.g.,
/// `"Firecracker v1.16.2\n..."`, `"Jailer v1.16.2-dev+abc"`) into `(major, minor, patch)`.
pub fn parse_firecracker_semver(output: &str) -> anyhow::Result<(u32, u32, u32)>;

/// Pure helper verifying all `(label, dev_id)` pairs share the exact same filesystem device ID.
pub fn verify_same_filesystem_dev_ids(entries: &[(&str, u64)]) -> anyhow::Result<u64>;

/// Fail-closed host probe verifying:
/// 1. Linux x86_64 or little-endian aarch64 (non-Linux bails cleanly).
/// 2. When `cfg.check_kvm_device`: `/dev/kvm` exists and opens `O_RDWR | O_CLOEXEC`.
/// 3. `firecracker --version` >= 1.16.2 and `jailer --version` >= 1.16.2 (and matching major.minor).
/// 4. `mkfs.erofs` (reusing `MkfsErofsPacker::probe(cfg.explicit_mkfs_erofs)`) and `mkfs.ext4`
///    (checking `PATH` plus `/usr/sbin/mkfs.ext4`, `/sbin/mkfs.ext4`) exist and are executable.
/// 5. `kernel_path` and `rootfs_path` exist and are regular files.
/// 6. `toolchains_dir`, `base_dir`, and `chroot_base_dir` exist and share one `st_dev` via
///    `verify_same_filesystem_dev_ids`.
pub fn probe_kvm_host_prerequisites(cfg: &KvmHostProbeConfig<'_>) -> anyhow::Result<KvmHostProbeResult>;
```

#### 4. `src/worker/vmm_launcher_proto.rs` — Launcher Wire Protocol, `SCM_RIGHTS` & Client
- Constants & exact structs:
  ```rust
  pub const MAX_LAUNCHER_FRAME_BYTES: usize = 256 * 1024; // 256 KiB
  pub const LAUNCHER_PROTOCOL_VERSION: u32 = 1;

  /// Validates `vm_id`: 1..=64 ASCII alphanumeric or `-`, never starting with `-`.
  pub fn is_valid_vm_id(vm_id: &str) -> bool;

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "snake_case")]
  pub enum SpawnVmMode {
      BootBase,
      RestoreClone,
  }

  #[derive(Debug, Clone)]
  pub struct SpawnVmParams {
      pub vm_id: String,
      pub mode: SpawnVmMode,
      pub vcpu_count: u32,
      pub mem_size_mib: u32,
      pub scratch_size_mib: u64,
      pub initial_cpu_slots: u32,
  }

  #[derive(Debug)]
  pub struct SpawnedVm {
      pub vm_id: String,
      pub vm_uid: u32,
      pub vm_gid: u32,
      pub api_stream: tokio::net::UnixStream,
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct VmCgroupStatus {
      pub oom_killed: bool,
      pub alive: bool,
  }
  ```
- Exact JSON-serialized wire enums (`#[derive(Debug, Clone, Serialize, Deserialize)]`, `#[serde(tag = "op", rename_all = "snake_case")]`):
  ```rust
  pub enum LauncherRequest {
      Ping,
      EnsureScratchTemplate { size_mib: u64 },
      /// Prepares `<chroot_root>` and spawns jailed Firecracker.
      /// Returns `LauncherResponse::Spawned { vm_id, vm_uid, vm_gid }` WITH 1 attached `SCM_RIGHTS` FD
      /// (connected to `<chroot_root>/run/firecracker.socket`).
      SpawnVm {
          vm_id: String,
          mode: SpawnVmMode,
          vcpu_count: u32,
          mem_size_mib: u32,
          scratch_size_mib: u64,
          initial_cpu_slots: u32,
      },
      /// Invoked AFTER `PUT /snapshot/load` (or `InstanceStart`) binds `./v.sock`.
      /// Opens `<chroot_root>/v.sock` and returns `LauncherResponse::Ok` WITH 1 attached `SCM_RIGHTS` FD.
      ConnectVsock { vm_id: String },
      /// Promotes `<boot_chroot_root>/snapshot/{vm.state,vm.mem}` -> `<base_dir>/snapshot/{vm.state,vm.mem}`
      /// (`fchown(0, 0)` + `fchmod(0o444)`).
      PromoteBaseSnapshot { boot_vm_id: String },
      /// Atomically swaps `<chroot_root>/drives/tc{slot}.erofs` to `<toolchains_dir>/<erofs_hash>.erofs`
      /// (or `<toolchains_dir>/stub.erofs` when `erofs_hash` is `None`).
      SwapToolchainDrive { vm_id: String, slot: u8, erofs_hash: Option<String> },
      UpdateVmCpuMax { vm_id: String, cpu_slots: u32 },
      QueryVmCgroupStatus { vm_id: String },
      DestroyVm { vm_id: String },
  }

  pub enum LauncherResponse {
      Pong { protocol_version: u32 },
      Ok,
      Spawned { vm_id: String, vm_uid: u32, vm_gid: u32 },
      CgroupStatus { oom_killed: bool, alive: bool },
      Error { message: String },
  }
  ```
- **Low-level `SCM_RIGHTS` & peer-cred helpers (`#[cfg(unix)]`):**
  - Use a `#[repr(C)]` `cmsghdr`-aligned union/struct buffer (e.g., `#[repr(C)] union CmsgSpace { _align: libc::cmsghdr, buf: [u8; 64] }`, asserting `size_of::<CmsgSpace>() >= CMSG_SPACE(size_of::<RawFd>())`) — NEVER an unaligned `[u8; N]` cast to `*mut libc::cmsghdr`!
  - `pub fn send_msg_with_optional_fd(sock_fd: RawFd, payload: &[u8], attached_fd: Option<RawFd>) -> io::Result<()>`:
    - Uses `libc::MSG_NOSIGNAL` on `#[cfg(target_os = "linux")]` (and sets `SO_NOSIGPIPE` on non-Linux Unix) so a closed peer never triggers `SIGPIPE`.
    - Sends 4-byte BE length header + payload, attaching the `SCM_RIGHTS` cmsg on the first `sendmsg` call only, looping on `EINTR` and short writes for remaining bytes.
  - `pub fn recv_msg_with_optional_fd(sock_fd: RawFd, max_bytes: usize) -> io::Result<(Vec<u8>, Option<OwnedFd>)>`:
    - Uses `libc::MSG_CMSG_CLOEXEC` on `#[cfg(target_os = "linux")]` (and calls `fcntl(fd, F_SETFD, FD_CLOEXEC)` immediately on non-Linux Unix).
    - Loops until all 4 header bytes are read (collecting any `SCM_RIGHTS` FDs into `Vec<OwnedFd>` so EVERY received FD is automatically closed on any error path!).
    - Rejects `(msg.msg_flags & libc::MSG_CTRUNC) != 0` and rejects `received_fds.len() > 1`.
    - Validates `1..=max_bytes` BEFORE allocating body buffer, then reads exact remaining body bytes (also rejecting any unexpected cmsg FDs arriving during body reads).
  - `pub fn peer_credentials(sock_fd: RawFd) -> io::Result<(u32, u32)>`:
    - On `#[cfg(target_os = "linux")]`: `getsockopt(sock_fd, SOL_SOCKET, SO_PEERCRED, &mut ucred)`.
    - On non-Linux Unix (`#[cfg(not(target_os = "linux"))]`): `libc::getpeereid(sock_fd, &mut euid, &mut egid)`.
  - `pub fn set_socket_io_timeout(sock_fd: RawFd, remaining: Duration) -> io::Result<()>`: sets `SO_RCVTIMEO` and `SO_SNDTIMEO` (clamped to `>= 1ms`) against an overall `Instant` deadline.
- **`VmmLauncherClient` exact async API:**
  ```rust
  #[derive(Debug, Clone)]
  pub struct VmmLauncherClient {
      socket_path: PathBuf,
  }

  impl VmmLauncherClient {
      pub fn new(socket_path: PathBuf) -> Self;
      pub fn socket_path(&self) -> &Path;
      pub async fn ping(&self, timeout: Duration) -> anyhow::Result<u32>;
      pub async fn ensure_scratch_template(&self, size_mib: u64, timeout: Duration) -> anyhow::Result<()>;
      pub async fn spawn_vm(&self, params: &SpawnVmParams, timeout: Duration) -> anyhow::Result<SpawnedVm>;
      pub async fn connect_vsock(&self, vm_id: &str, timeout: Duration) -> anyhow::Result<tokio::net::UnixStream>;
      pub async fn promote_base_snapshot(&self, boot_vm_id: &str, timeout: Duration) -> anyhow::Result<()>;
      pub async fn swap_toolchain_drive(&self, vm_id: &str, slot: u8, erofs_hash: Option<&str>, timeout: Duration) -> anyhow::Result<()>;
      pub async fn update_vm_cpu_max(&self, vm_id: &str, cpu_slots: u32, timeout: Duration) -> anyhow::Result<()>;
      pub async fn query_vm_cgroup_status(&self, vm_id: &str, timeout: Duration) -> anyhow::Result<VmCgroupStatus>;
      pub async fn destroy_vm(&self, vm_id: &str, timeout: Duration) -> anyhow::Result<()>;
  }
  ```
  - Every RPC executes on a fresh blocking UDS connection inside `tokio::task::spawn_blocking` with overall `Instant` deadline recomputed before send and recv; rejects (and closes via `OwnedFd` drop) any unexpected attached FD on RPCs that expect none (`Ping`, `EnsureScratchTemplate`, `PromoteBaseSnapshot`, `SwapToolchainDrive`, `UpdateVmCpuMax`, `QueryVmCgroupStatus`, `DestroyVm`); converts expected `OwnedFd` (`SpawnVm`, `ConnectVsock`) via `std::os::unix::net::UnixStream::from(fd)` -> `set_nonblocking(true)` -> `tokio::net::UnixStream::from_std(...)`.

#### 5. `src/worker/firecracker.rs` — Zero-Dependency HTTP/1.1-over-`UnixStream` Firecracker API Client
```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirecrackerMachineConfig {
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub smt: bool,
    pub track_dirty_pages: bool,
}

pub struct FirecrackerApiClient {
    reader: tokio::io::BufReader<tokio::net::UnixStream>,
}

impl FirecrackerApiClient {
    pub fn from_stream(stream: tokio::net::UnixStream) -> Self {
        Self {
            reader: tokio::io::BufReader::new(stream),
        }
    }
    // ... all 12 async methods below
}
```
- Storing `BufReader<tokio::net::UnixStream>` directly inside `FirecrackerApiClient` preserves any bytes read ahead across keep-alive requests (`self.reader.get_mut()` for writes, `&mut self.reader` for reads).
- **Exact Firecracker `>= v1.16.2` REST API Contract Table (all 12 methods):**
  | Method | HTTP & Path | Exact JSON Request Body |
  |---|---|---|
  | `put_machine_config(&mut self, cfg: &FirecrackerMachineConfig, timeout)` | `PUT /machine-config` | `{"vcpu_count":u32,"mem_size_mib":u32,"smt":bool,"track_dirty_pages":bool}` |
  | `put_boot_source(&mut self, kernel_image_path: &str, boot_args: &str, timeout)` | `PUT /boot-source` | `{"kernel_image_path":str,"boot_args":str}` |
  | `put_drive(&mut self, drive_id: &str, path_on_host: &str, is_root_device: bool, is_read_only: bool, timeout)` | `PUT /drives/{drive_id}` | `{"drive_id":str,"path_on_host":str,"is_root_device":bool,"is_read_only":bool}` |
  | `patch_drive(&mut self, drive_id: &str, path_on_host: &str, timeout)` | `PATCH /drives/{drive_id}` | `{"drive_id":str,"path_on_host":str}` |
  | `put_vsock(&mut self, guest_cid: u32, uds_path: &str, timeout)` | `PUT /vsock` | `{"guest_cid":u32,"uds_path":str}` |
  | `put_balloon(&mut self, amount_mib: u32, deflate_on_oom: bool, stats_polling_interval_s: u32, free_page_reporting: bool, timeout)` | `PUT /balloon` | `{"amount_mib":u32,"deflate_on_oom":bool,"stats_polling_interval_s":u32,"free_page_reporting":bool}` |
  | `put_entropy(&mut self, timeout)` | `PUT /entropy` | `{}` |
  | `instance_start(&mut self, timeout)` | `PUT /actions` | `{"action_type":"InstanceStart"}` |
  | `pause_vm(&mut self, timeout)` | `PATCH /vm` | `{"state":"Paused"}` |
  | `resume_vm(&mut self, timeout)` | `PATCH /vm` | `{"state":"Resumed"}` |
  | `create_snapshot(&mut self, snapshot_path: &str, mem_file_path: &str, timeout)` | `PUT /snapshot/create` | `{"snapshot_type":"Full","snapshot_path":str,"mem_file_path":str}` |
  | `load_snapshot(&mut self, snapshot_path: &str, mem_file_path: &str, resume_vm: bool, timeout)` | `PUT /snapshot/load` | `{"snapshot_path":str,"mem_backend":{"backend_type":"File","backend_path":str},"track_dirty_pages":false,"resume_vm":bool}` |
- Reads HTTP status line + headers capped at `64 KiB` (`\r\n\r\n`), parses `Content-Length` (case-insensitive, default `0` for `204 No Content`) or `Transfer-Encoding: chunked`, reads body capped at `64 KiB`, returns `Ok(())` on `200..=299` or descriptive error with status + body on non-`2xx`.

### Steps
1. Add `open_confined_dir_nofollow` (`#[cfg(unix)]`), `hardlink_confined_regular_file`, `remove_dir_all_confined`, and `connect_confined_unix_stream` (`#[cfg(unix)]`) in `src/worker/safe_fs.rs`.
2. Add KVM `WorkerConfig` fields, env overrides, validators (`validate_worker_kvm_config`, `normalize_optional_path`), `resolve_vm_mem_mib`, arch filename helpers, and `Config` path helpers in `src/config.rs`.
3. Create `src/worker/kvm_probe.rs`, `src/worker/vmm_launcher_proto.rs`, and `src/worker/firecracker.rs`.
4. Export `pub mod firecracker;`, `pub mod kvm_probe;`, `pub mod vmm_launcher_proto;` in `src/worker/mod.rs`.
5. Add unit tests in all 5 modules.

### Tests
- `src/worker/safe_fs.rs`: `hardlink_connect_and_remove_dir_all_confined_reject_symlink_escapes` (verifies `0444`, atomic replace, symlink src/dst rejection, `connect_confined_unix_stream` connects to a confined UDS AND rejects a symlink pointing to an outside listening UDS, non-dir/symlink removal, and subtree symlink safety).
- `src/worker/kvm_probe.rs`: `parse_firecracker_semver_and_same_fs_enforce_min_1_16_2` (tests `v1.16.2`, `v1.16.2-dev+abc`, `v1.17.0`, rejects `v1.16.1`, `v1.14.0`, multiline output; tests `verify_same_filesystem_dev_ids` match vs mismatch).
- `src/worker/vmm_launcher_proto.rs`: `scm_rights_roundtrip_and_vm_id_validation` (tests real `UnixStream::pair()` FD passing + bidirectional traffic over received FD, unexpected extra FD rejection, `peer_credentials`, and `is_valid_vm_id`).
- `src/worker/firecracker.rs`: `firecracker_http_client_handles_keepalive_204_and_400_fault_over_uds` (verifies multiple sequential keep-alive requests over 1 UDS connection asserting exact JSON schemas for all key endpoints including `PUT /entropy` `{}`, `PUT /snapshot/load` `mem_backend`, and HTTP `400` error propagation).
- `src/config.rs`: `kvm_worker_config_defaults_validation_and_mem_resolution` (verifies `resolve_vm_mem_mib` `u128` 75%/16GiB cap, `validate_worker_kvm_config` bounds, and single-FS path helpers).

### Done When
On `big-server-vm` in `~/phase-b-build/b4a-p1`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib worker::safe_fs::tests && cargo test --lib worker::kvm_probe::tests && cargo test --lib worker::vmm_launcher_proto::tests && cargo test --lib worker::firecracker::tests && cargo test --lib config::tests::kvm_worker_config_defaults_validation_and_mem_resolution` pass.

### Commit
`feat(phase-b4a): add KVM config, safe_fs helpers, startup probe, launcher SCM_RIGHTS proto, and Firecracker client`

---

## Phase 2 (PARALLEL with Phase 3): Privileged VMM Launcher Daemon (`shardc vmm-launcher`) & CLI

### Goal
Implement the minimal privileged VMM Launcher Helper (`src/vmm_launcher.rs`) with strict privilege/security boundaries and wire `Command::VmmLauncher` (locking Milestone B5's systemd contract) + validated KVM `Command::Worker` flags in `src/cli.rs` and `src/main.rs`.

### Edit
- `src/vmm_launcher.rs` (new file)
- `src/lib.rs`
- `src/cli.rs`
- `src/main.rs`

### Contracts

#### 1. `src/vmm_launcher.rs`
```rust
pub const DEFAULT_API_SOCK_READY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct VmmLauncherConfig {
    pub socket_path: PathBuf,
    pub kvm_data_dir: PathBuf, // contains toolchains/, base/, chroots/ on ONE filesystem
    pub kernel_path: PathBuf,  // default <base_dir>/<vmlinux-x86_64|Image-aarch64>
    pub rootfs_path: PathBuf,  // default <base_dir>/rootfs-<arch>.erofs
    pub firecracker_path: PathBuf,
    pub jailer_path: PathBuf,
    pub mkfs_ext4_path: PathBuf,
    pub allowed_worker_uid: u32,
    pub allowed_worker_gid: u32,
    /// MUST be `false` in production `Command::VmmLauncher` CLI; only `true` in root-run test harnesses.
    pub allow_root_worker: bool,
    pub vm_uid_base: u32,
    pub vm_uid_count: u32,
    pub parent_cgroup_rel: String,
    pub vmm_memory_max_fraction: f64,
    pub vmm_overhead_mib: u64,
    pub api_sock_ready_timeout: Duration,
}

impl VmmLauncherConfig {
    /// Validates:
    /// - `self.allowed_worker_uid > 0 || self.allow_root_worker`
    /// - `self.vm_uid_base >= 1000`, `self.vm_uid_count >= 1`, `let end_uid = self.vm_uid_base.checked_add(self.vm_uid_count)` (no overflow)
    /// - `!(self.vm_uid_base..end_uid).contains(&self.allowed_worker_uid)` (prevents jailed VMM from `ptrace`/signaling the host worker supervisor!)
    /// - `!self.parent_cgroup_rel.is_empty()` and every component of `Path::new(&self.parent_cgroup_rel)` is `Component::Normal`
    /// - `self.vmm_memory_max_fraction.is_finite() && (0.10..=0.95).contains(&self.vmm_memory_max_fraction)`
    /// - `firecracker_path`, `kernel_path`, and `rootfs_path` each have a valid `file_name()` and non-empty `parent()` (`parent().is_some_and(|p| !p.as_os_str().is_empty())`).
    pub fn validate(&self) -> anyhow::Result<()>;
    pub fn toolchains_dir(&self) -> PathBuf { self.kvm_data_dir.join("toolchains") }
    pub fn base_dir(&self) -> PathBuf { self.kvm_data_dir.join("base") }
    pub fn chroots_dir(&self) -> PathBuf { self.kvm_data_dir.join("chroots") }
    pub fn scratch_template_path(&self, size_mib: u64) -> PathBuf {
        self.base_dir().join(format!("scratch-template-{size_mib}mib.ext4"))
    }
}

pub trait VmmLauncherOps: Send + Sync {
    fn setup_parent_cgroup(&self, cfg: &VmmLauncherConfig) -> anyhow::Result<()>;
    fn create_scratch_template(&self, template_path: &Path, size_mib: u64, mkfs_ext4_path: &Path) -> anyhow::Result<()>;
    fn clone_scratch_disk(&self, template_path: &Path, dst_path: &Path, size_mib: u64, vm_uid: u32, vm_gid: u32) -> anyhow::Result<()>;
    /// Symlink-safe ownership change (`lchown` / `fchownat(..., AT_SYMLINK_NOFOLLOW)` — NEVER symlink-following!).
    fn chown_path_nofollow(&self, path: &Path, uid: u32, gid: u32) -> anyhow::Result<()>;
    /// Ownership change directly on an already-opened verified `File` fd (`fchown`) for `PromoteBaseSnapshot`.
    fn fchown_file(&self, file: &std::fs::File, uid: u32, gid: u32) -> anyhow::Result<()>;
    fn spawn_jailed_firecracker(
        &self,
        cfg: &VmmLauncherConfig,
        vm_id: &str,
        vm_uid: u32,
        vm_gid: u32,
        mem_size_mib: u32,
        initial_cpu_slots: u32,
    ) -> anyhow::Result<std::process::Child>;
    fn update_vm_cpu_max(&self, cfg: &VmmLauncherConfig, vm_id: &str, cpu_slots: u32) -> anyhow::Result<()>;
    fn query_vm_cgroup_status(&self, cfg: &VmmLauncherConfig, vm_id: &str) -> anyhow::Result<VmCgroupStatus>;
    fn kill_and_remove_vm_cgroup(&self, cfg: &VmmLauncherConfig, vm_id: &str, child: Option<&mut std::process::Child>) -> anyhow::Result<()>;
}

pub async fn run_vmm_launcher_server(
    cfg: VmmLauncherConfig,
    ops: Arc<dyn VmmLauncherOps>,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()>;

/// Synchronous CLI entrypoint invoked BEFORE main Tokio runtime and BEFORE `Config::load`.
/// Builds its own `tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()`,
/// wires `SIGINT`/`SIGTERM` -> `shutdown_rx`, and runs `run_vmm_launcher_server`.
/// On non-Linux targets, bails cleanly with an explicit unsupported-OS error.
pub fn run_vmm_launcher_cli(cfg: VmmLauncherConfig) -> anyhow::Result<()>;
```
- **Exact Security & OS Invariants in `src/vmm_launcher.rs`:**
  1. **Startup & async listener:**
     - Validates `cfg.validate()`, verifies `toolchains/`, `base/`, `chroots/` exist on the same `st_dev` (creating dirs if missing), calls `ops.setup_parent_cgroup(&cfg)` (on Linux: enables `+cpu +memory +pids` on every ancestor AND on `/sys/fs/cgroup/<parent_cgroup_rel>/cgroup.subtree_control` **itself** so `jailer --parent-cgroup <parent> --cgroup memory.max=... --cgroup cpu.max=...` never hits `ENOENT`, sets `memory.max` via `compute_jobs_memory_max_bytes`, and writes `memory.swap.max = 0` **ignoring `ErrorKind::NotFound`**!).
     - Only removes pre-existing `socket_path` if `std::fs::symlink_metadata(&socket_path)` reports `file_type().is_socket()` (rejecting symlinks or regular files!).
     - Binds **`tokio::net::UnixListener`** so `tokio::select!` cleanly handles `shutdown_rx` (treating both `Ok(())` and `Err(_)` as shutdown!).
     - Sets mode `0o600` BEFORE calling `ops.chown_path_nofollow(&socket_path, allowed_worker_uid, allowed_worker_gid)`.
     - On each accepted stream: `let std_stream = stream.into_std()?; std_stream.set_nonblocking(false)?;` and handles the RPC inside `spawn_blocking` with `SO_RCVTIMEO`/`SO_SNDTIMEO` (15s) and `peer_credentials` verification (`uid == cfg.allowed_worker_uid`).
  2. **Scratch template & fast sparse/reflink clone:**
     - Shared `ensure_scratch_template(size_mib)` helper validates `MIN_VM_SCRATCH_SIZE_MIB <= size_mib <= MAX_VM_SCRATCH_SIZE_MIB` (covering BOTH `EnsureScratchTemplate` and `SpawnVm` so `0` is rejected and `size_mib * 1024 * 1024` cannot overflow!).
     - `create_scratch_template`: creates sparse temp file `<base_dir>/.scratch-template-<size_mib>mib.tmp.<pid>`, `set_len(size_mib * 1024 * 1024)`, runs `mkfs_ext4_path` with `["-F", "-q", "-m", "0", "-O", "^has_journal", "-E", "lazy_itable_init=0,lazy_journal_init=0,nodiscard", "-L", "shardc-scratch", tmp_path]`, `chmod 0o444`, atomic `rename` to `<base_dir>/scratch-template-<size_mib>mib.ext4`.
     - `clone_scratch_disk`: opens `dst_path` with `O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC` (mode `0600`), tries `ioctl(dst_fd, FICLONE = 0x4004_9409u32 as libc::Ioctl, src_fd)` on Linux; on `EOPNOTSUPP`/`EXDEV`/`EINVAL`/`ENOTTY`/`ENOSYS`, falls back to sparse `SEEK_DATA`/`SEEK_HOLE` copy (treating `lseek(..., SEEK_DATA)` returning `ENXIO` as trailing hole to EOF -> break, and handling `EINVAL`/`EOPNOTSUPP` on `lseek` with a plain full copy fallback) + `ftruncate(dst_fd, total_bytes)`; finishes with `fchmod(dst_fd, 0o600)` and `fchown(dst_fd, vm_uid, vm_gid)`.
     - `SpawnVm` automatically ensures `scratch_template_path(scratch_size_mib)` exists if missing (creating it atomically under a per-launcher mutex).
  3. **Duplicate-`vm_id` reservation & chroot layout (`<chroots>/<exec_basename>/<vm_id>/root/`):**
     - Validates `is_valid_vm_id`, `1 <= vcpu_count <= MAX_FIRECRACKER_VCPUS`, `MIN_VM_MEM_MIB <= mem_size_mib <= MAX_VM_MEM_MIB`, `MIN_VM_SCRATCH_SIZE_MIB <= scratch_size_mib <= MAX_VM_SCRATCH_SIZE_MIB`, and checks `<chroot_root>/run/firecracker.socket` path length `< 108` bytes (Linux `sun_path` limit!).
     - **CRITICAL duplicate & concurrency guard:** Atomically reserves `vm_id` in state `VmEntryState::Starting` (allocating unique `(vm_uid, vm_gid)`) in the launcher state map **BEFORE** creating any directories or touching disk; if `vm_id` is already present, returns `Error` immediately **without** touching disk or running rollback! All other per-VM RPCs (`ConnectVsock`, `PromoteBaseSnapshot`, `SwapToolchainDrive`, `UpdateVmCpuMax`, `QueryVmCgroupStatus`, `DestroyVm`) reject any entry still in `Starting` state until `SpawnVm` transitions it to `Running`. On any later failure in that `SpawnVm` attempt, rolls back ONLY the newly reserved entry's cgroup/chroot/UID.
     - Creates ONLY: `<chroots>/<exec_basename>/<vm_id>` (`0700` `0:0`), `root` (`0755` `0:0`), `root/run` (`0700` `vm_uid:vm_gid`), `root/drives` (`0755` `0:0` — NOT `0555`, so root and unprivileged tests can swap & tear down while Firecracker as `vm_uid != 0` still cannot write!), and `root/snapshot` (`0700` `vm_uid:vm_gid` in `BootBase`; `0755` `0:0` in `RestoreClone`). MUST NOT pre-create `root/dev`, `root/old_root`, or `root/<exec_basename>` (which `jailer` creates itself and fails on `EEXIST`).
     - Hardlinks via `safe_fs::hardlink_confined_regular_file(..., replace_existing: false, enforce_readonly_0444: true)`:
       - `BootBase`: `kernel_path` -> `root/kernel`, `rootfs_path` -> `root/drives/rootfs.erofs`, `<toolchains_dir>/stub.erofs` -> `root/drives/tc0.erofs..tc3.erofs`.
       - `RestoreClone`: `rootfs_path` -> `root/drives/rootfs.erofs`, `<toolchains_dir>/stub.erofs` -> `root/drives/tc0.erofs..tc3.erofs`, `<base_dir>/snapshot/{vm.state,vm.mem}` -> `root/snapshot/{vm.state,vm.mem}`.
     - Provisions `root/drives/scratch.ext4` via `ops.clone_scratch_disk(...)`.
  4. **`jailer --new-pid-ns` spawn, parent exit, symlink-proof UDS connect & cgroup v2 invariants:**
     - Spawns `jailer` with `stdin(Stdio::null())`, `stdout(Stdio::null())`, `stderr(Stdio::null())` (prevents 64 KiB pipe deadlock!), passing `--id <vm_id> --exec-file <fc> --uid <u > --gid <g> --chroot-base-dir <chroots> --cgroup-version 2 --parent-cgroup <parent> --cgroup memory.max=<(u64::from(mem_size_mib) + cfg.vmm_overhead_mib) * 1024 * 1024> --cgroup cpu.max=<CgroupCpuController::format_cpu_max(initial_cpu_slots).trim()> --new-pid-ns` AND appending `--cgroup memory.swap.max=0` **ONLY if `/sys/fs/cgroup/<parent_cgroup_rel>/memory.swap.max` exists**, followed by `-- --api-sock /run/firecracker.socket`.
     - While polling `safe_fs::connect_confined_unix_stream(&chroot_root, Path::new("run/firecracker.socket"))` (NEVER raw `UnixStream::connect` — prevents `vm_uid` symlink escalation to host root UDS!; retry ONLY transient `NotFound | ConnectionRefused` and fail immediately on `InvalidInput` / non-socket / symlink!) up to `cfg.api_sock_ready_timeout`: calls `child.try_wait()` — if `jailer` exited with status `0`, marks `child = None` (normal `--new-pid-ns` parent exit!) and keeps polling; if `jailer` exited with non-zero status, fails fast and rolls back immediately!
     - `query_vm_cgroup_status`: computes `alive` strictly from `/sys/fs/cgroup/<parent>/<vm_id>/cgroup.procs` non-empty (or `cgroup.events` containing `"populated 1"`), and `oom_killed` via `crate::worker::cgroup::parse_memory_events_oom_killed`.
     - `kill_and_remove_vm_cgroup`: writes `"1\n"` to `cgroup.kill` (if present), falls back to reading `cgroup.procs` and `libc::kill(pid, SIGKILL)`, polls until `cgroup.procs` is empty (up to 5s), reaps `child` if still `Some`, and removes the cgroup dir with `EBUSY` retry (matching `src/worker/cgroup.rs:539–550`). If killing the cgroup fails, `DestroyVm` returns an error and does **NOT** recycle `(vm_uid, vm_gid)`!
  5. **Root-owned `PromoteBaseSnapshot` (eliminates cross-tenant snapshot poisoning!):**
     - Verifies `boot_vm_id` is active (`Running`) in `BootBase` mode.
     - For each of `vm.state` and `vm.mem`: opens `<boot_chroot_root>/snapshot/<name>` via `safe_fs::open_confined_regular_file` (`O_NOFOLLOW`, `S_IFREG`), calls `ops.fchown_file(&file, 0, 0)?` and `fchmod(file, 0o444)`, atomically installs it into `<base_dir>/snapshot/<name>` (`0755`, owned `0:0`) via `safe_fs::hardlink_confined_regular_file(..., replace_existing: true, enforce_readonly_0444: true)`, and re-opens the promoted `<base_dir>/snapshot/<name>` via `open_confined_regular_file` to re-confirm `ops.fchown_file(&promoted, 0, 0)?` + `0o444` (eliminating even a theoretical reopen window) so no recyclable `boot_vm_uid` ever owns the promoted base snapshot inodes!
  6. **`ConnectVsock` & `SwapToolchainDrive`:**
     - `ConnectVsock { vm_id }`: connects via **`safe_fs::connect_confined_unix_stream(&chroot_root, Path::new("v.sock"))`** (retry ONLY transient `NotFound | ConnectionRefused` every 10ms up to 2s; fail immediately on `InvalidInput`/symlink!), returns `LauncherResponse::Ok` with attached FD via `SCM_RIGHTS`.
     - `SwapToolchainDrive { vm_id, slot, erofs_hash }`: validates `slot < 4` and `is_valid_erofs_hash` when `Some`; atomically replaces `root/drives/tc{slot}.erofs` from `<toolchains_dir>/<hash>.erofs` or `<toolchains_dir>/stub.erofs`.

#### 2. `src/cli.rs` & `src/main.rs` — Exact Locked CLI Contract (consumed by Milestone B5)
- `src/lib.rs`: add `pub mod vmm_launcher;`.
- `src/cli.rs`:
  - Add `"vmm-launcher"` to `KNOWN_SUBCOMMANDS` (L484).
  - Add KVM flags to `Command::Worker`:
    - `#[arg(long)] kvm_launcher_socket: Option<PathBuf>`, `kvm_kernel_path: Option<PathBuf>`, `kvm_rootfs_path: Option<PathBuf>`, `firecracker_path: Option<PathBuf>`, `jailer_path: Option<PathBuf>`, `vm_max_vcpus: Option<u32>`, `vm_max_mem_mib: Option<u32>`, `vm_scratch_size_mib: Option<u64>`.
  - Add exact `Command::VmmLauncher` variant:
    ```rust
    VmmLauncher {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        kvm_data_dir: PathBuf,
        #[arg(long)]
        kernel_path: Option<PathBuf>,
        #[arg(long)]
        rootfs_path: Option<PathBuf>,
        #[arg(long, default_value = "/usr/local/bin/firecracker")]
        firecracker_path: PathBuf,
        #[arg(long, default_value = "/usr/local/bin/jailer")]
        jailer_path: PathBuf,
        #[arg(long, default_value = "/usr/sbin/mkfs.ext4")]
        mkfs_ext4_path: PathBuf,
        /// Unprivileged host `worker` UID permitted to call this launcher (MUST be > 0).
        #[arg(long)]
        worker_uid: u32,
        #[arg(long)]
        worker_gid: u32,
        #[arg(long, default_value_t = crate::config::DEFAULT_VM_UID_BASE)]
        vm_uid_base: u32,
        #[arg(long, default_value_t = crate::config::DEFAULT_VM_UID_COUNT)]
        vm_uid_count: u32,
        #[arg(long, default_value = crate::config::DEFAULT_VMM_PARENT_CGROUP)]
        parent_cgroup: String,
        #[arg(long, default_value_t = crate::config::DEFAULT_VMM_MEMORY_MAX_FRACTION)]
        vmm_memory_max_fraction: f64,
        #[arg(long, default_value_t = crate::config::DEFAULT_VMM_OVERHEAD_MIB)]
        vmm_overhead_mib: u64,
    },
    ```
  - Update exhaustive `Command::Worker` test match in `src/cli.rs:865`.
- `src/main.rs`:
  - **CRITICAL (no nested Tokio runtime, no `/root/.config` `Config::load`):** When `Invocation::Command(cli)` has `Command::VmmLauncher { .. }`, initialize tracing (`init_tracing(false)`), construct `VmmLauncherConfig` with `allow_root_worker: false` and `api_sock_ready_timeout: shardc::vmm_launcher::DEFAULT_API_SOCK_READY_TIMEOUT`, and call `shardc::vmm_launcher::run_vmm_launcher_cli(launcher_cfg)` synchronously **BEFORE** building `tokio::runtime::Runtime` (`L114`) and **BEFORE** `Config::load` (`L236`)! Add `Command::VmmLauncher { .. } => unreachable!("handled before main Tokio runtime")` inside the main `match cli.command`.
  - In `Command::Worker`: apply the new KVM CLI overrides (normalizing empty paths via `normalize_optional_path`) AND call `validate_worker_kvm_config(&config.worker)?` right after applying overrides so invalid CLI values fail closed!

### Steps
1. Create `src/vmm_launcher.rs` implementing `VmmLauncherConfig`, `VmmLauncherOps`, `RealVmmLauncherOps` (Linux), `run_vmm_launcher_server`, and `run_vmm_launcher_cli`.
2. Export `pub mod vmm_launcher;` in `src/lib.rs`.
3. Add `Command::VmmLauncher` + KVM `Command::Worker` flags in `src/cli.rs`, and wire pre-runtime `Command::VmmLauncher` dispatch + validated `Command::Worker` overrides in `src/main.rs`.
4. Add unit tests in `src/vmm_launcher.rs` and `src/cli.rs`.

### Tests
- `src/cli.rs`: `cli_parses_vmm_launcher_and_kvm_worker_flags`.
- `src/vmm_launcher.rs`:
  - `launcher_enforces_uid_auth_vm_id_erofs_hash_snapshot_fchown_and_scm_rights_handoff` (runs real `run_vmm_launcher_server` with mock `VmmLauncherOps` over real UDS; verifies `Ping`, `SpawnVm` returns working `SCM_RIGHTS` API FD and rejects duplicate `vm_id` without harming the running VM, `ConnectVsock` returns working `SCM_RIGHTS` vsock FD AND rejects a symlinked `v.sock` pointing outside `<chroot_root>`, `SwapToolchainDrive` rejects traversal/bad hash/`slot >= 4` and swaps inside `0755` `root/drives`, `PromoteBaseSnapshot` calls `fchown_file(0, 0)` and hardlinks `0444`, `DestroyVm` removes chroot symlink-safely and recycles UID/GID, and `VmmLauncherConfig::validate` rejects `worker_uid == 0`, `worker_uid` overlapping `vm_uid_base..vm_uid_base+vm_uid_count`, bad cgroup, and bad fraction).
  - `sparse_ext4_scratch_clone_copies_holes_quickly` (gated cleanly on `#[cfg(target_os = "linux")]` if calling Linux `FICLONE`, verifies sparse `SEEK_DATA`/`SEEK_HOLE` copy preserves virtual size & data blocks of a sparse file with holes without allocating full disk size).

### Done When
On `big-server-vm` in `~/phase-b-build/b4a-p2`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib vmm_launcher::tests` passes.
- `cargo test --lib cli::tests` passes.

### Commit
`feat(phase-b4a): implement privileged VMM launcher daemon with SCM_RIGHTS and CLI contract`

---

## Phase 3 (PARALLEL with Phase 2): Single-VM Firecracker Driver (Base Snapshot, Clone Restore & Live Toolchain Slots)

### Goal
Implement `src/worker/vm_driver.rs` orchestrating one-time host-boot base snapshot creation + guest-authoritative `ProbeCapabilities`, ~5–30ms snapshot-restore clones with `ResetCheck` + two-port Control/Data vsock clients, and live `PATCH /drives/tcN` + `MountToolchain`/`UnmountToolchain` toolchain slot attachment.

### Edit
- `src/worker/vm_driver.rs` (new file)
- `src/worker/mod.rs`

### Contracts

#### 1. `src/worker/vm_driver.rs`
```rust
#[derive(Debug, Clone)]
pub struct MicroVmDriverConfig {
    pub launcher_socket: PathBuf,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub scratch_size_mib: u64,
    pub scratch_cas_max_bytes: u64,
    pub staging_dir: Option<PathBuf>,
    pub rpc_timeout: Duration,
    pub boot_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct BaseSnapshotInfo {
    pub capabilities: crate::guest_proto::GuestCapabilities,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub boot_duration_ms: u64,
}

pub struct MicroVmHandle { ... }

impl MicroVmHandle {
    pub fn vm_id(&self) -> &str;
    pub fn tenant_id(&self) -> &str;
    pub fn vm_uid(&self) -> u32;
    pub fn vm_gid(&self) -> u32;
    pub fn data_client(&self) -> &crate::worker::guest_client::GuestDataClient;
    /// True if EITHER `data_client.is_tainted()` OR `control_tainted` (set on Control `Framing`/`Timeout`
    /// errors, NOT on clean `Policy` errors like `EBUSY` from `unmount_toolchain_slot`!).
    pub fn is_tainted(&self) -> bool;
    pub fn mounted_slot_hash(&self, slot: u8) -> Option<&str>;

    /// Attaches `guard` into `slot` (`0..4`):
    /// 0. Reject immediately if `slot >= 4` or `mounted_slots[slot].is_some()` (must unmount first!).
    /// 1. `launcher.swap_toolchain_drive(vm_id, slot, Some(guard.hash()), rpc_timeout)`
    /// 2. `fc.patch_drive("tc{slot}", "/drives/tc{slot}.erofs", rpc_timeout)`
    ///    (on error: best-effort swap back to `None` before returning `Err`!)
    /// 3. `control.mount_toolchain(MountToolchainRequest { slot, expected_hash, expected_size_bytes }, rpc_timeout)`
    ///    (on error: set `control_tainted` if `Framing`/`Timeout`; best-effort swap back to `None` + `patch_drive` before returning `Err`!)
    /// 4. Store `guard` in `mounted_slots[slot]` and return `ack.mount_path`.
    pub async fn mount_toolchain_slot(
        &mut self,
        slot: u8,
        guard: crate::worker::erofs_store::ErofsMountGuard,
    ) -> anyhow::Result<String>;

    /// Detaches `slot` (`0..4`):
    /// 0. Reject if `slot >= 4` or `mounted_slots[slot].is_none()`.
    /// 1. `control.unmount_toolchain(UnmountToolchainRequest { slot }, rpc_timeout)`:
    ///    - On `Policy` error (e.g. `EBUSY`): keep `mounted_slots[slot]` intact, do NOT taint, return `Err`!
    ///    - On `Framing`/`Timeout`: set `control_tainted = true`, keep guard until `destroy()`, return `Err`.
    /// 2. `launcher.swap_toolchain_drive(vm_id, slot, None, rpc_timeout)`
    ///    - On error: set `control_tainted = true`, keep `mounted_slots[slot]` guard intact until `destroy()`, return `Err`.
    /// 3. `fc.patch_drive("tc{slot}", "/drives/tc{slot}.erofs", rpc_timeout)`
    ///    - On error: set `control_tainted = true`, keep `mounted_slots[slot]` guard intact until `destroy()`, return `Err`.
    /// 4. Drop `ErofsMountGuard` (decrementing refcount -> triggers deferred GC unlink if pending).
    pub async fn unmount_toolchain_slot(&mut self, slot: u8) -> anyhow::Result<()>;

    pub async fn update_cpu_max(&self, cpu_slots: u32) -> anyhow::Result<()>;
    /// Asks guest PID 1 to drop clean page caches; sets `control_tainted = true` on `Framing`/`Timeout` errors.
    pub async fn drop_caches(&mut self) -> anyhow::Result<()>;
    pub async fn query_cgroup_status(&self) -> anyhow::Result<VmCgroupStatus>;
    pub async fn destroy(mut self) -> anyhow::Result<()>;
}

pub struct SingleVmFirecrackerDriver {
    cfg: MicroVmDriverConfig,
    launcher: VmmLauncherClient,
}

impl SingleVmFirecrackerDriver {
    pub fn new(cfg: MicroVmDriverConfig) -> Self;

    /// - x86_64: `"console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rootfstype=erofs ro init=/usr/local/bin/shardc-guest-init"` (NO `acpi=off`!)
    /// - aarch64: `"console=ttyAMA0 reboot=k panic=1 root=/dev/vda rootfstype=erofs ro init=/usr/local/bin/shardc-guest-init"`
    pub fn default_boot_args_for_arch(arch: &str) -> anyhow::Result<&'static str>;

    /// Generates compact valid `vm_id` (`"{prefix}-{16_hex_chars}"`, 20–21 chars total) so
    /// `<chroots>/firecracker/<vm_id>/root/run/firecracker.socket` stays well under Linux's 108-byte `sun_path` cap.
    pub fn generate_vm_id(prefix: &str) -> String;

    /// One-time host-boot base snapshot creation (~400ms):
    /// 1. `launcher.ensure_scratch_template(scratch_size_mib, boot_timeout)`
    /// 2. `boot_id = generate_vm_id("boot")`; `launcher.spawn_vm(&SpawnVmParams { vm_id: boot_id, mode: BootBase, vcpu_count, mem_size_mib, scratch_size_mib, initial_cpu_slots: 1 }, boot_timeout)`
    /// 3. Exact Firecracker configuration order (guarantees `/dev/vda`..`/dev/vdf`!):
    ///    - `put_machine_config(&FirecrackerMachineConfig { vcpu_count, mem_size_mib, smt: false, track_dirty_pages: false })`
    ///    - `put_boot_source("/kernel", default_boot_args_for_arch(std::env::consts::ARCH)?)`
    ///    - `put_drive("rootfs", "/drives/rootfs.erofs", true, true)` (`/dev/vda`)
    ///    - `put_drive("scratch", "/drives/scratch.ext4", false, false)` (`/dev/vdb`)
    ///    - for `slot in 0..4`: `put_drive(&format!("tc{slot}"), &format!("/drives/tc{slot}.erofs"), false, true)` (`/dev/vdc..vdf`)
    ///    - `put_vsock(3, "./v.sock")`
    ///    - `put_balloon(0, false, 0, true)` (`free_page_reporting: true`)
    ///    - `put_entropy()`
    ///    - `instance_start()`
    /// 4. Retry loop up to `boot_timeout` (fresh `launcher.connect_vsock` FD + short 250ms `firecracker_vsock_connect_handshake(..., 5200)` per attempt, sleeping 15ms between failures) until guest PID 1 responds; call `GuestControlClient::from_stream(GuestStream::Unix(stream)).probe_capabilities(rpc_timeout)` (NEVER `ResetCheck`!); drop control stream.
    /// 5. `fc.pause_vm()`, `fc.create_snapshot("/snapshot/vm.state", "/snapshot/vm.mem")`.
    /// 6. `launcher.promote_base_snapshot(&boot_id)`.
    /// 7. ALWAYS call `launcher.destroy_vm(&boot_id)` (on both success and every error path!).
    pub async fn create_base_snapshot(&self) -> anyhow::Result<BaseSnapshotInfo>;

    /// Restores a fresh per-tenant clone (~5–30ms):
    /// 1. Fail closed if `tenant_id.is_empty()`.
    /// 2. `vm_id = generate_vm_id("vm")`; `launcher.spawn_vm(&SpawnVmParams { vm_id, mode: RestoreClone, vcpu_count, mem_size_mib, scratch_size_mib, initial_cpu_slots: initial_cpu_slots.max(1) }, boot_timeout)`.
    /// 3. `fc.load_snapshot("/snapshot/vm.state", "/snapshot/vm.mem", true)`.
    /// 4. Bounded retry loop (up to `min(boot_timeout, 3s)`, fresh `connect_vsock` FD + 250ms handshake on port 5200, 10ms backoff) -> `GuestControlClient::from_stream(GuestStream::Unix(ctrl_stream))` -> `reset_check(ResetCheckRequest { wall_clock_unix_ns, host_entropy_bytes: host_csprng_64_bytes(), scratch_cas_max_bytes }, rpc_timeout)`.
    /// 5. Bounded retry loop (up to `min(boot_timeout, 3s)`, fresh `connect_vsock` FD + 250ms handshake on port 5201, 10ms backoff) -> `GuestDataClient::from_stream(GuestStream::Unix(data_stream), self.cfg.staging_dir.clone())`.
    /// 6. On ANY error after `spawn_vm`, immediately call `launcher.destroy_vm(&vm_id)` before returning `Err`!
    pub async fn restore_tenant_vm(
        &self,
        tenant_id: &str,
        initial_cpu_slots: u32,
    ) -> anyhow::Result<MicroVmHandle>;
}
```
- **Host CSPRNG entropy helper:** reads 64 bytes via `libc::getrandom` on Linux (handling `EINTR` & short reads; `/dev/urandom` fallback on non-Linux Unix).

### Steps
1. Create `src/worker/vm_driver.rs` implementing `MicroVmDriverConfig`, `BaseSnapshotInfo`, `MicroVmHandle`, and `SingleVmFirecrackerDriver`.
2. Export `pub mod vm_driver;` in `src/worker/mod.rs`.
3. Add unit tests in `src/worker/vm_driver.rs`.

### Tests
- `src/worker/vm_driver.rs`:
  - `driver_boot_args_exclude_acpi_off_on_x86_64_and_support_aarch64`.
  - `driver_base_snapshot_and_restore_clone_sequence_against_mock_launcher_and_firecracker` (verifies exact Firecracker API call order `machine-config` -> `boot-source` -> `rootfs/scratch/tc0..tc3` -> `vsock` -> `balloon(free_page_reporting=true)` -> `entropy` -> `InstanceStart` -> `ProbeCapabilities` (NO `ResetCheck`!) -> `Paused` -> `create_snapshot` -> `PromoteBaseSnapshot` -> `DestroyVm`; verifies `restore_tenant_vm` fails closed on empty `tenant_id`, runs `load_snapshot` -> `ResetCheck` with 64-byte entropy & non-zero clock -> connects Data port -> `mount_toolchain_slot` (rejecting double-mount) -> `unmount_toolchain_slot` (keeping guard and NOT tainting on `EBUSY`) -> `destroy`, and destroys VM automatically on mid-restore error).

### Done When
On `big-server-vm` in `~/phase-b-build/b4a-p3`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib worker::vm_driver::tests` passes.

### Commit
`feat(phase-b4a): add single-VM Firecracker snapshot, restore, and toolchain-slot driver`

---

## Phase 4 (depends on Phases 2 & 3 merged): End-to-End Integration & Live-KVM Verification

### Goal
Verify the full Milestone B4a stack (`VmmLauncher` + `VmmLauncherClient` + `SingleVmFirecrackerDriver` + `ErofsToolchainStore` + real `GuestControlClient`/`GuestDataClient` + guest agent) end-to-end — both unprivileged over mock-jailer/simulated-vsock in default `cargo test` AND with an opt-in live-KVM E2E test (`SHARDC_KVM_E2E=1`).

### Edit
- `tests/phase_b4a_vmm_launcher_and_driver_e2e.rs` (new file)

### Steps
1. Create `tests/phase_b4a_vmm_launcher_and_driver_e2e.rs` (gating Linux-only tests cleanly on `#[cfg(target_os = "linux")]` and using a short `TempDir` under `/tmp` so UDS `sun_path` stays well under 108 bytes):
   - Unprivileged integration tests (always run on Linux by `cargo test --test phase_b4a_vmm_launcher_and_driver_e2e`):
     1. `b4a_e2e_launcher_driver_base_snapshot_restore_and_live_toolchain_mount_with_real_guest_agent`: wires real `run_vmm_launcher_server` (with mock `VmmLauncherOps` spawning a local mock Firecracker UDS server + `SimulatedFirecrackerVsockMux` backed by real `run_guest_init_server` + real `env!("CARGO_BIN_EXE_shardc") __internal-guest-worker --allow-toolchain-dir-override`) + real `SingleVmFirecrackerDriver` + real `ErofsToolchainStore` (calling `ensure_stub_erofs()` before `create_base_snapshot`); runs `create_base_snapshot` -> `restore_tenant_vm` -> `mount_toolchain_slot` -> real `rustc` compile inside `bwrap --seccomp` -> `unmount_toolchain_slot` -> `drop_caches` -> `destroy` and verifies chroot cleaned up & EROFS refcount returns to `0`.
     2. `b4a_e2e_launcher_rejects_malicious_paths_and_cleans_up_symlink_attack_safely`: verifies `SwapToolchainDrive` rejects traversal/non-hex hashes, `SpawnVm` rejects invalid `vm_id`, and `DestroyVm` removes a chroot containing a symlink pointing to a canary file outside `<chroots>` without touching the canary.
     3. `b4a_e2e_kvm_probe_fails_closed_on_missing_or_old_firecracker_and_cross_fs`: creates mock executable scripts printing `Firecracker v1.16.1` vs `Firecracker v1.16.2` / `Jailer v1.16.2` and runs `probe_kvm_host_prerequisites` with `check_kvm_device: false` + `verify_same_filesystem_dev_ids` to verify fail-closed version & cross-FS enforcement.
   - Opt-in live-KVM E2E test (`#[ignore = "requires /dev/kvm, root/sudo jailer, Firecracker >= 1.16.2, and B2 kernel/rootfs artifacts (run with SHARDC_KVM_E2E=1)"]`):
     4. `b4a_live_kvm_firecracker_boot_snapshot_restore_mount_erofs_and_compile_rustc`: boots real B2 Linux 6.12 guest kernel + Ubuntu 22.04 EROFS rootfs under real `jailer` + `firecracker >= v1.16.2`, creates local base snapshot (~400ms), probes real guest capabilities, restores a tenant clone (~5–30ms), runs `ResetCheck`, attaches a real packed Rust toolchain `.erofs` on `tc0`, compiles & links a real Rust binary inside the Firecracker microVM, executes the resulting binary on the host, unmounts `tc0`, drops caches, and destroys the VM cleanly.
2. Run all unprivileged checks + regressions on `big-server-vm`.

### Done When
On `big-server-vm` in `~/phase-b-build/b4a`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --test phase_b4a_vmm_launcher_and_driver_e2e` passes (all 3 unprivileged E2E tests).
- `cargo test --lib worker::safe_fs::tests && cargo test --lib worker::kvm_probe::tests && cargo test --lib worker::vmm_launcher_proto::tests && cargo test --lib worker::firecracker::tests && cargo test --lib worker::vm_driver::tests && cargo test --lib vmm_launcher::tests && cargo test --lib cli::tests` pass.
- `cargo test --test phase_b3a_guest_agent_e2e && cargo test --test phase_b2_erofs_store_e2e` pass.

### Commit
`test(phase-b4a): add VMM launcher, Firecracker driver, and live-KVM E2E tests`
