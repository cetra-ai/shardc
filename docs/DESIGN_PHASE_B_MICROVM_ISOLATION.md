# Design Doc: Phase B — Per-Tenant KVM microVM Isolation (Firecracker)

## 1. Goals and Non-Goals

### Goals
- **Hardware-enforced tenant isolation:** Place a dedicated Linux KVM guest kernel boundary (Firecracker `>= v1.16.2` microVM + `jailer`) between every pair of tenants sharing a cloud worker host, eliminating cross-tenant kernel-escape blast radius even if an untrusted `proc-macro`, `rustc`, `clang`, or LLVM pass exploits a Linux kernel vulnerability inside the sandbox.
- **Defense in depth:** Keep Phase A's per-job `bwrap --unshare-all --seccomp` + cgroup v2 isolation *inside* each tenant microVM, and keep the microVM completely networkless (zero `virtio-net` device; Firecracker userspace `virtio-vsock` bridged to a host Unix Domain Socket only).
- **Sub-50ms cold tenant startup & ~0ms warm crate dispatch:** Create a host-local Firecracker base snapshot once at worker boot (~400ms, 100% CPUID-portable), restore per-tenant clones in ~5–30ms, and maintain a warm per-tenant pool with idle memory reclamation and Coordinator warm-VM affinity.
- **Zero-regression integration with M11d Pre-Baked Worker AMI & bounded dynamic toolchains:** Pre-pack the 7 baked Rust toolchains into immutable read-only EROFS images at AMI build time (zero packing delay on burst boot), and pack dynamically auto-installed toolchains (M11d 5/day tenant cap + 12-toolchain LRU) on the host in ~1s without mutating live mounted images.
- **Zero secrets in the guest:** Keep Coordinator TLS credentials, worker auth tokens, S3 presigned URLs / AWS credentials, and cross-tenant CAS storage strictly on the unprivileged host supervisor.
- **Cloud-agnostic KVM host support:** Depend only on standard Linux `/dev/kvm`, Firecracker `>= v1.16.2` + `jailer` (mitigating CVE-2026-122192 and CVE-2026-1386), `mkfs.erofs`, and local SSD/NVMe — running identically on bare-metal providers (Hetzner/OVH), GCP nested-KVM VMs, AWS `.metal` EC2, and self-hosted Enterprise bare-metal clusters.

### Non-Goals
- **Strict per-crate ephemeral microVMs (1 crate = 1 fresh VM):** Deferred as a future high-security Enterprise mode; Phase B pools microVMs per tenant (with per-job `bwrap --seccomp` inside the guest) to avoid cold page-cache and restore overhead across 500-crate workspaces.
- **Running on non-metal AWS EC2 (`c8a.xlarge` / `c8a.12xlarge` without `/dev/kvm`):** Those hosts continue using Phase A (`sandbox_mode = "linux-ns"`). Phase B adds a `"kvm-microvm"` worker sandbox mode that fails closed if `/dev/kvm`, Firecracker `>= v1.16.2`, `jailer`, or `mkfs.erofs` is unavailable.
- **Legacy host CGU plugin sharding inside microVMs:** Just like `linux-ns`, `kvm-microvm` disables legacy plugin CGU sharding and uses bitcode CGU sharding instead.
- **Running `build.rs` remotely:** `build.rs` remains client-local by design.
- **Replacing M11a/M11b autoscaling or M11c S3 CAS:** Phase B layers beneath existing Coordinator/Worker scheduling, CAS, and Spot/drain machinery without changing client CLI ergonomics.
- **Windows or macOS KVM hosts:** Phase B targets Linux `x86_64` and little-endian `aarch64` KVM hosts only (cross-compiling macOS `aarch64-apple-darwin` targets on Linux KVM hosts continues working transparently, including `clang`, `lld`, `dsymutil`, and `llvm-ar`).

---

## 2. Architecture

### 2.1 High-Level Topology & Privilege Boundaries

```text
  Client (Laptop / CI)
         │  TLS 1.3 gRPC
         ▼
  Coordinator (Control Plane)
   • Owns tenant auth, action cache, S3 CAS presigning, job queues,
     5/day toolchain auto-install quota, and warm-VM affinity scheduling
   • Always sends authoritative tenant_id (= principal namespace) on
     AssignJob / AssignCJob / BitcodeCguTask
         │  Outbound worker bidi gRPC stream + Heartbeat (warm_tenants)
         ▼
  Host Worker Supervisor (unprivileged `worker` user, `--sandbox-mode kvm-microvm`)
   • Owns Coordinator TLS/token, CAS, S3, rustup auto-install, EROFS store,
     base snapshot orchestration, and per-tenant VM pool lifecycle
   • Advertises GUEST rootfs capabilities (glibc, cc, clang, lld, dsymutil, llvm-ar)
   • Delegates jailer spawn/teardown, chroot hardlinks, cross-UID SCM_RIGHTS UDS
     handoff, and host cgroup updates to a minimal privileged VMM Launcher Helper
     operating on a SINGLE host filesystem shared by:
       - Toolchain EROFS store, Guest base artifacts & local snapshot, Jailer chroot base
   • All per-VM host cgroups live under one parent host VMM cgroup (`memory.max` ~85%
     of host RAM) protecting the host supervisor and OS from multi-VM overcommit
         │  SCM_RIGHTS host AF_UNIX UDS -> Firecracker userspace virtio-vsock
         │    • Control port -> Guest PID 1 (UID 0 housekeeping only)
         │    • Data/Job port -> Guest Worker (unprivileged UID; jobs + blobs)
         │  + RO virtio-blk (guest rootfs + tc0..tc3 EROFS slots hardlinked in chroot)
         │  + RW ephemeral virtio-blk scratch disk (provisioned per clone pre-load)
         ▼
  ┌─────────────────────────────────────────────────────────────────────────────┐
  │ Tenant A Firecracker microVM (Linux >= 6.10 guest kernel, unique UID & GID) │
  │  • NO virtio-net (lo only), NO host secrets, NO other-tenant CAS            │
  │  • VMGenID (ACPI x86_64 / DT aarch64) + host entropy reseed CRNG on restore │
  │  • Guest PID 1 (UID 0, in /sys/fs/cgroup/init): handles ResetCheck, mounts  │
  │    scratch & EROFS at /run/shardc-tc/tc0..tc3, delegates                    │
  │    /sys/fs/cgroup/shardc, spawns Guest Worker post-reset, drops idle cache  │
  │  • Unprivileged Guest Worker (in /sys/fs/cgroup/shardc/worker): owns        │
  │    scratch blob cache and spawns rustc/clang/bitcode jobs in                │
  │    `bwrap --seccomp` + `/sys/fs/cgroup/shardc/jobs/<job>`                   │
  │  • virtio-balloon (`free_page_reporting`) returns freed idle RAM to host    │
  └─────────────────────────────────────────────────────────────────────────────┘
  ┌─────────────────────────────────────────────────────────────────────────────┐
  │ Tenant B Firecracker microVM (isolated guest kernel, UID/GID, scratch disk) │
  └─────────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Component Responsibilities & Contracts

#### A. Coordinator & Worker Wire Contract
- **Authoritative tenant propagation (fail-closed, zero namespace collision):**
  - `AssignJob`, `AssignCJob`, and `BitcodeCguTask` always carry `tenant_id` populated directly from the authenticated principal's namespace (`"legacy"` for legacy LAN clients, `"public"` for prewarmer jobs, and the validated customer `tenant_id` for multi-tenant clients). Because `"public"` and `"legacy"` are reserved namespaces that customer tenants cannot claim, customer microVMs can never collide with legacy or prewarmer workloads.
  - Workers in `kvm-microvm` mode **unconditionally fail closed** (reject the job with an execution error) if `tenant_id` is empty, and NEVER dispatch jobs from two different `tenant_id`s into the same microVM.
- **Sandbox capability & policy alignment:**
  - `WorkerRegister.sandbox_mode` accepts `"kvm-microvm"` alongside `"none"` and `"linux-ns"`; a new `sandbox_mode` field is also added to `WorkerSummary` and `WorkerAdminInfo` so `Admin`/`Legacy` callers and `shardc status` can inspect cluster isolation posture, while anonymized tenant-facing `ClusterStatus` continues hiding internal worker `sandbox_mode` transitions.
  - All Coordinator and Worker sandbox policy checks (`require_sandboxed_workers`, status capability grouping, worker dispatch matching, manifest-dir mount advertisement, live slot-control enablement, and disabling legacy plugin CGU sharding) use a unified sandbox predicate treating both `"linux-ns"` and `"kvm-microvm"` as sandboxed.
  - An optional stricter Coordinator policy (`require_microvm_workers`, default `false`) mirrors `require_sandboxed_workers`: it **excludes** non-microVM workers at dispatch and in `ClusterStatus` rather than rejecting them at `WorkerRegister`, so mixed-pool rolling transitions and `ListWorkers` / autoscaler visibility continue working smoothly.
- **Guest-authoritative capability advertisement:**
  - Because all compilation and linking executes inside the guest rootfs (never on the host OS), `kvm-microvm` workers advertise `glibc_version`, `supports_native_linking`, `clang`, `supports_sysroot_lld_linking` / `supports_darwin_lld_linking`, `supports_darwin_dsymutil`, and `supports_darwin_llvm_ar` **probed from the guest rootfs** during startup base-VM creation (never from the host OS). This guarantees ActionCache and native-linking glibc compatibility across heterogeneous Linux hosts.
  - The minimal guest rootfs is based on **Ubuntu 22.04 LTS (`glibc 2.35`)** with `gcc` + `libc6-dev`, upstream `clang`/`lld`/`dsymutil`/`llvm-ar` (`apt.llvm.org`, LLVM 19+), `bwrap`, and the multicall `shardc` binary (providing the guest agent, `shardc-lld-driver`, and internal bitcode compiler helper). Using `glibc 2.35` maximizes cross-distro public proc-macro ActionCache sharing (`WorkerNativeLibc` works for every Linux client `>= 2.35`: Ubuntu 22.04/24.04, Debian 12+, Fedora, Arch, GitHub Actions), while normal binaries/tests still link against each user's uploaded `glibc` via `ClientVirtualSysroot`.
- **Warm-VM affinity & queue-pressure hints:**
  - `WorkerHeartbeat` carries a bounded `warm_tenants` list (capped at `<= 256` entries; validation accepts customer tenant IDs plus reserved `"legacy"` and `"public"`). Pool isolation continues to be enforced at dispatch time. To eliminate the 0–3s heartbeat blind spot when a tenant's first crate restores a VM, workers emit a debounced immediate heartbeat (`ping_seq = 0`) when their `warm_tenants` set changes.
  - Coordinator applies warm-VM affinity across **all four microVM-eligible dispatch paths** (single-job `AssignJob`, bitcode Shard 0 `AssignJob`, `AssignCJob`, and `BitcodeCguTask`) as a bounded latency bonus (~50ms cold-restore credit) when ranking otherwise eligible workers with available slots — so a fast cold worker still beats a slow saturated warm worker, and large parallel waves fan out across multiple workers instead of bottlenecking on one host.
  - `HeartbeatAck` (returned on periodic heartbeats where `ping_seq > 0`) carries an `other_tenants_queued` boolean hint scoped strictly to queued waiters that match that worker's `tenant_pool`, sandbox policy, and capabilities and whose namespace is *not* currently warm on that worker (preventing unrelated pools from evicting warm VMs).

#### B. Host Privilege Boundary, Storage Layout, EROFS Store & M11d AMI Integration
- **Privilege separation (`jailer` & `SCM_RIGHTS` cross-UID handoff):**
  - Firecracker's `jailer` requires elevated privileges (`CAP_SYS_ADMIN`, `CAP_SYS_CHROOT`, `CAP_MKNOD`, `CAP_SETUID`, `CAP_SETGID`) to build chroots, create `/dev/kvm`, configure host cgroups, and drop privileges to a **unique per-VM unprivileged UID and unique per-VM GID**.
  - To keep the main `shardc worker` supervisor (which parses gRPC/TLS/CAS/S3) unprivileged (`User=worker`), a minimal local privileged **VMM Launcher Helper** performs ONLY:
    1. Preparing `<jail_root>` on the shared persistent filesystem, hardlinking RO base snapshot files (`vm.state`, `vm.mem`) and `.erofs` drives (`0444`), and provisioning a fresh sparse/reflinked RW scratch disk (`0600` owned by the VM UID/GID) **before** `PUT /snapshot/load`.
    2. Spawning `jailer` → `firecracker` inside a per-VM host cgroup v2 under a parent host VMM cgroup (`memory.max` ~85% of host RAM protecting the host supervisor and OS), returning a connected Firecracker API UDS FD to `User=worker` via **`SCM_RIGHTS`** FD passing.
    3. Exposing a separate post-load **`ConnectVsock(vm_id)`** RPC (invoked *after* `PUT /snapshot/load` binds `./v.sock` inside `<jail_root>`) that opens `<jail_root>/v.sock` and hands the connected `AF_UNIX` FD to `User=worker` via **`SCM_RIGHTS`** (callable independently for the PID 1 control port and the guest worker data/job port).
    4. Promoting the one-time boot-created base snapshot out of the boot VM's chroot into the shared base directory (`0444`).
    5. Updating host cgroup `cpu.max` on slot changes, swapping RO `.erofs` hardlinks inside `<jail_root>/drives/` for live `PATCH /drives/tcN`, and symlink-safely tearing down `<jail_root>` on VM destroy.
  - **Strict root-helper input validation:** Because unprivileged `User=worker` writes `.erofs` images into the toolchain store, the privileged launcher MUST enforce fixed root directories, strict `<64-hex>.erofs` basename validation, `O_NOFOLLOW` regular-file verification before hardlinking, and symlink-safe directory removal so a compromised `worker` user cannot escalate to host `root`.
- **Single-filesystem storage layout & disk budget:**
  - The EROFS toolchain store, guest base artifacts/snapshot, per-VM scratch disks, and jailer chroot root MUST reside on the **same persistent filesystem** (never split across `tmpfs` and EBS/ext4) so RO hardlinks into `<jail_root>` never fail with `EXDEV`.
  - KVM worker hosts require a persistent data volume sized for unpacked `/opt/rustup` (~7.8 GiB baked + dynamic) + compressed LZ4HC `.erofs` images (~3.5 GiB baked + dynamic) + guest kernel/rootfs (~1.5 GiB) + per-VM scratch disks: minimum `60 GiB` root/data volume (and typically 200 GiB–3.8 TB local NVMe on bare-metal / `.metal` / GCP KVM hosts; KVM burst templates must not use a 30 GiB root).
- **Pre-baked AMI path (0ms boot-time packing, CPU-portable local snapshot):**
  - An opt-in KVM profile of `shardc-cloud`'s M11d Pre-Baked Worker AMI (which still builds on cheap non-KVM builders without `/dev/kvm`) pre-bakes:
    1. All 7 M11d Rust toolchains into `/opt/rustup` **and** pre-packs all 7 into `/var/lib/shardc-kvm/toolchains/<content-hash>.erofs` (`mkfs.erofs -zlz4hc`) at AMI build time. (Startup Rust toolchain discovery works cleanly with or without any optional discovery cache.)
    2. The minimal Linux **`>= 6.10`** guest kernel (e.g. 6.12 LTS, built with `CONFIG_ACPI=y` + `CONFIG_PCI=y` on `x86_64`, `CONFIG_VMGENID=y` for both `x86_64` ACPI and `aarch64` DeviceTree, `CONFIG_USER_NS=y`, `CONFIG_SECCOMP_FILTER=y`, `CONFIG_CGROUPS=y` + `MEMCG`/`PIDS`/`CFS_BANDWIDTH`, `CONFIG_NET=y`, `CONFIG_INET=y`, `CONFIG_NET_NS=y`, `CONFIG_UNIX=y`, `CONFIG_TMPFS=y`, `CONFIG_DEVTMPFS=y`, `CONFIG_EXT4_FS=y`, `CONFIG_INOTIFY_USER=y`, `CONFIG_EROFS_FS_ZIP=y` + LZ4, `CONFIG_VIRTIO_VSOCKETS=y`, `CONFIG_VIRTIO_BALLOON=y`, `CONFIG_PAGE_REPORTING=y`, `CONFIG_HW_RANDOM_VIRTIO=y`, and no `virtio-net`) and read-only guest rootfs `.erofs`.
  - **Base Firecracker snapshot is NEVER baked into the AMI** (snapshots are CPUID-locked and non-KVM builders lack `/dev/kvm`). Instead, the worker cold-boots the base VM **once at host startup (~400ms)**, probes guest rootfs capabilities (`glibc`, `cc`, `clang`, `lld`, `dsymutil`, `llvm-ar`), pauses the VM with the scratch drive **unmounted** and `tc0..tc3` backed by a 4 KiB stub, and promotes the local base snapshot (`vm.state` + `vm.mem`) to local storage. Every subsequent tenant VM restores from this local snapshot in ~5–30ms with 100% CPUID portability across AMD EPYC, Intel Xeon, GCP, Hetzner, and AWS `.metal`.
- **Dynamic auto-install & superseded `.erofs` garbage collection:**
  - `InstallToolchain` runs strictly on the host under M11d's existing 5/day tenant rate limit and 12-toolchain dynamic LRU cap (supporting both in-place target adds on existing toolchains and pinned installs).
  - After `rustup` succeeds, the host packs the updated sysroot into a *new* immutable `<content-hash>.erofs` (keyed by canonical name + commit hash + sorted targets + cranelift + clippy flags, ~0.5–1.5s on NVMe). Live mounted `.erofs` files are never mutated.
  - Every `.erofs` image carries an active VM mount refcount. Both M11d dynamic toolchain LRU eviction AND in-place target adds (which supersede `<hash1>.erofs` with `<hash2>.erofs`) mark unreferenced `.erofs` images for GC, proactively send `UnmountToolchain` to long-lived VMs holding GC-marked images in idle (0-job) slots, and unlink them once refcount drops to 0.
- **Live toolchain attachment (`tc0..tc3`), non-overlapping mount prefix & eviction:**
  - Base snapshot pre-declares 4 read-only toolchain block slots (`tc0..tc3`, initially backed by a 4 KiB stub).
  - Guest mounts toolchain slots at **`/run/shardc-tc/tc0..tc3`** (writable guest `tmpfs`, already reserved against client manifest-dir mounts and **outside** `bwrap`'s recursive `/usr` base system bind mount!). Because `bwrap` bind-mounts only the single `/run/shardc-tc/tcN` directory that a job actually uses, sibling concurrent jobs never pin unrelated slots' EROFS superblocks.
  - To attach toolchain `T`: launcher hardlinks `<hash>.erofs` into `<jail_root>/drives/tcN.erofs`, supervisor calls Firecracker `PATCH /drives/tcN`, and sends `MountToolchain(slot, hash, expected_size_bytes)` over the PID 1 control port.
  - Before mounting read-only, guest PID 1 flushes the block device buffer cache (`BLKFLSBUF`) and confirms `BLKGETSIZE64 == expected_size_bytes` (with short bounded retry for async virtio-blk config notification), eliminating stale block-cache reads and `EIO` races on slot reuse.
  - When a tenant VM needs a 5th distinct toolchain sequentially, the host unmounts the least-recently-used idle slot (refcount 0) and swaps it via `PATCH /drives/tcN`. If all 4 slots are simultaneously pinned by 4 active concurrent jobs of the same tenant, the pool spills the 5th job into a second microVM for that same tenant (or queues if the host is at VM capacity).

#### C. Host ↔ Guest `virtio-vsock` Transport, In-Guest Isolation & Feature Parity
- **Firecracker userspace `virtio-vsock` (zero `/dev/vhost-vsock` dependency):**
  - Firecracker exposes a vhost-less userspace `virtio-vsock` device bridged to a host Unix Domain Socket using a chroot-relative `uds_path` (`./v.sock`) frozen in the base snapshot. Because each jailed clone runs in its own chroot, multiple concurrent snapshot clones never collide on host socket paths or guest CIDs.
  - After `PUT /snapshot/load` + resume, the host obtains connected UDS FDs from the launcher (`ConnectVsock`) and executes Firecracker's `CONNECT <port>\n` / `OK <host_port>\n` handshake on **two separate vsock ports**:
    1. **Control port (owned by guest PID 1, UID 0):** Handles ONLY privileged guest housekeeping (`ResetCheck`, `MountToolchain`, `UnmountToolchain`, `DropCaches`). Never parses untrusted job payloads or compiler blobs.
    2. **Data/Job port (owned by the unprivileged guest worker UID):** Handles `QueryPresentBlobs`, `StageBlobs`, `RunRustcJob`, `RunClangJob`, and `RunBitcodeCguJob`.
  - On snapshot restore, Firecracker delivers a transport reset event to the guest; PID 1 re-accepts fresh connections on its control port post-resume and spawns the unprivileged guest worker *after* `ResetCheck` completes (avoiding cloned userspace `HashMap` `RandomState` / Tokio PRNG seeds or frozen timer state across tenant clones).
- **Pre-load scratch disk provisioning & post-restore hygiene (`ResetCheck`):**
  - The launcher provisions a fresh sparse/reflinked ext4 scratch image at `<jail_root>/drives/scratch.ext4` **before** `PUT /snapshot/load` (so snapshot load opens the clone's private scratch file cleanly with zero shared-write risk).
  - Immediately after resume, the host sends `ResetCheck(wall_clock_unix_ns, host_entropy_bytes)` on the PID 1 control port:
    1. Guest kernel `CONFIG_VMGENID=y` automatically reseeds the kernel CRNG on snapshot restore (both `x86_64` ACPI and `aarch64` DT on Linux `>= 6.10`); guest PID 1 also mixes `host_entropy_bytes` (32–64 bytes of host CSPRNG output) via `ioctl(RNDADDENTROPY)` / `RNDRESEEDCRNG` as defense in depth, alongside `virtio-rng`.
    2. Guest PID 1 sets `CLOCK_REALTIME` from `wall_clock_unix_ns` (preventing frozen snapshot timestamps in proc-macros and archive mtimes).
    3. Guest PID 1 mounts the scratch disk with `nodev,nosuid` and creates a properly delegated Linux cgroup v2 hierarchy: PID 1 moves itself into root-owned `/sys/fs/cgroup/init`, creates `/sys/fs/cgroup/shardc` owned by the unprivileged guest worker UID (enabling `+cpu +memory +pids` at root and `shardc`), and spawns the unprivileged guest worker inside `/sys/fs/cgroup/shardc/worker` alongside `/sys/fs/cgroup/shardc/jobs`. Because the Lowest Common Ancestor (`/sys/fs/cgroup/shardc`) is owned by the guest worker UID, unprivileged job cgroup migration works cleanly while PID 1 stays completely isolated.
- **In-guest job execution & full feature parity:**
  - The unprivileged guest worker owns the per-VM tenant-private scratch blob cache (allowing zero-copy hardlinks into job sandboxes) and runs every `rustc`, `clang`, and standalone `bitcode` job inside Phase A's `bwrap --unshare-all --seccomp` + per-job guest cgroup v2 (`memory.max`, `pids.max`, `RLIMIT_FSIZE`), reusing the guest rootfs's multicall `shardc` binary for `shardc-lld-driver` and internal bitcode compilation.
  - `QueryPresentBlobs` / `StageBlobs`: host queries digests cached on that tenant VM's scratch disk and streams only missing input blobs/tree bundles over the data port.
  - `RunRustcJob` (multiplexed streaming RPC):
    - Guest creates a per-job private jobserver FIFO inside each job's control dir, runs live idle-slot reclamation inside the guest, and sends `ReleaseSlots` events to the host so the host releases Coordinator slots and shrinks the VM's host cgroup `cpu.max`.
    - Guest hosts the local link-boost Unix socket for `shardc-lld-driver` and bridges boost requests to the host (capped at `vm_vcpus - vm_active_slots`); when Coordinator grants extra slots, the host **raises** the VM's host cgroup `cpu.max` before replying to the guest (and rolls back on failure).
    - Guest runs the `.rmeta` pipelining stderr scanner and `.rcgu.bc` `inotify` watcher (with Phase A's caps), streaming `PipelinedMetadata` and `BitcodeCguEmit` payloads to the host.
    - Guest handles `shardc-lld-driver`'s bitcode object-swap Unix socket **entirely in-guest** (consuming compiled `.o` payloads delivered by the host from remote `BitcodeCguResult`s over vsock, and executing `compile_locally` bitcode fallbacks inside the guest using the mounted toolchain's `libLLVM.so`).
  - `RunClangJob` and `RunBitcodeCguJob`: bounded input/output streaming inside guest `bwrap --seccomp`, with cancellation and timeouts.
- **Host-side strict untrusted-guest boundary:**
  - The host enforces all Phase A boundary caps on data arriving over vsock (frame limits, 16 MiB stdout/stderr, 4096 files / 1024 dirs / 4 GiB outputs, 512 bitcode CGUs, 64 swap shims, per-RPC timeouts) AND performs **BLAKE3 digest verification, ELF/Mach-O header validation, and canonical path-leak scanning** strictly on the host before writing to CAS or reporting `ActionResult` flags (preventing a compromised guest from poisoning ActionCache entries). Any framing or policy violation triggers immediate hard VM teardown.

#### D. Per-Tenant MicroVM Pool, Resource Sizing & Queue-Aware Lifecycle
- **1:1 Tenant Isolation Invariant:** Every microVM belongs to exactly one `tenant_id` for its entire lifetime and is never reassigned across tenants.
- **CPU & Memory Sizing Invariants:**
  - Guest vCPU count is configured via worker-side `vm_max_vcpus` bounded to Firecracker's hard ceiling `1..=32` (`vm_vcpus = min(host_cores, vm_max_vcpus)`, default `32`). Each Firecracker process runs in a per-VM host cgroup v2 whose `cpu.max` dynamically equals `max(1, sum(active_job_cpu_slots))` across all active jobs in that VM (updated on job start, `ReleaseSlots`, `JobSlotsGrant`, and job exit). Idle VMs sit in guest `HLT`, consume ~0% host CPU, and hold **0 Coordinator CPU slots**.
  - On large hosts (`host_cores > vm_vcpus`), if a single tenant's active assigned slots exceed `vm_vcpus`, the pool spills additional jobs into a second microVM for that same tenant.
  - All per-VM host cgroups are enclosed under a **parent host VMM cgroup** with an aggregate `memory.max` (default ~85% of host RAM), protecting the host worker supervisor, VMM launcher, and host OS from multi-VM overcommit.
  - Each VM's guest RAM (`vm_max_mem_mib`, default `min(16 GiB, 75% host RAM)`, frozen in the base snapshot) is strictly smaller than its per-VM host cgroup `memory.max` (`vm_max_mem_mib + vmm_overhead_mib`), while in-guest job cgroups cap aggregate jobs at `jobs_memory_max_fraction` (85% of guest RAM) with per-job `2 GiB + 1.5 GiB * slots` bounds. Each VM's ephemeral sparse scratch disk defaults to `16 GiB`, including a `2 GiB` per-tenant LRU input blob cache (wiped on VM teardown). Under non-overcommitted host memory, runaway single jobs are cleanly OOM-killed inside the guest (exit 137) without harming sibling jobs; under extreme multi-VM aggregate pressure, the parent host VMM cgroup OOM-kills a microVM (triggering State 4 teardown) while keeping the host supervisor alive.
- **Idle Memory Reclamation (`free_page_reporting` + `drop_caches`):**
  - Standardize on Firecracker `>= v1.16.2` with `virtio-balloon` `free_page_reporting` enabled. Because Linux `free_page_reporting` reclaims *free* pages (not clean guest page cache), when a VM stays idle (`active_jobs == 0`) past a short grace window (e.g., 5–10s), the host asks guest PID 1 to drop clean page caches (`drop_caches`), which immediately returns those freed pages to the host allocator via `free_page_reporting` — achieving ~50–150 MiB idle host RAM footprint with zero wake-up balloon-deflation latency.
- **4-State Queue-Aware Lifecycle:**
  1. **Active (`active_jobs > 0`):** Pinned; never evicted while any job is executing.
  2. **Warm / Active-Session (`active_jobs == 0`, recent build activity):** Kept hot for `<1ms` next-crate dispatch and warm `rustc`/`libLLVM.so` page cache.
  3. **Idle TTL + Pressure-Based LRU Eviction (`active_jobs == 0`, tenant queue empty):**
     - Bounded by configurable `max_warm_vms` and a host free-RAM reserve watermark (e.g., 20% host RAM).
     - On a quiet host (`!other_tenants_queued`, below `max_warm_vms`, above free-RAM watermark): stays warm up to `vm_idle_ttl` (default `180s`–`300s`).
     - Under pressure (new tenant needs a VM at `max_warm_vms`, available host RAM below watermark, or `other_tenants_queued == true` past a 5s idle grace): immediately evicts the **least-recently-used idle VM** (`active_jobs == 0`) without waiting for `vm_idle_ttl`.
  4. **Immediate Hard Teardown (Never Reused):** VM-level OOM, guest agent crash/hang, vsock protocol violation, unkillable timed-out job, M11a graceful drain (SIGTERM / Spot interruption), or lifetime/job-count ceiling (e.g., 24h or 5,000 jobs) immediately kills the Firecracker/jailer process, removes its per-VM host cgroup, and deletes `<jail_root>` + scratch disk.

---

## 3. Decisions and Trade-Offs

| ID | Decision | Alternatives Rejected & Why |
|---|---|---|
| **B1** | **Firecracker `>= v1.16.2` + `jailer`** | **Firecracker `1.14.0–1.16.1`:** Vulnerable to CVE-2026-122192 (snapshot-file + `free_page_reporting` host VMM memory R/W) and CVE-2026-1386 (`jailer` symlink override in `1.14.0`). **Cloud Hypervisor (`1B`):** Larger device surface (`virtio-pci` + per-VM `virtiofsd`) and slower restore (~50–150ms vs ~5–30ms). **QEMU / gVisor / Kata:** Higher boot latency, `rustc`/LLVM syscall overhead, or unnecessary containerd/CRI complexity. |
| **B2** | **Warm per-tenant microVM pool + in-guest `bwrap --seccomp`** | **Strict per-job ephemeral microVM (`2B`):** Isolates crates even within one tenant, but adds snapshot restore + cold page-cache overhead to every crate in 500-crate builds and complicates bitcode CGU sharding. Per-tenant microVMs deliver hardware isolation between *all* tenants at ~0ms warm per-crate overhead. |
| **B3** | **Unprivileged host supervisor + minimal privileged VMM launcher (unique per-VM UID & GID + `SCM_RIGHTS`) + two-port Firecracker UDS `virtio-vsock`** | **Full `shardc worker` inside each VM (`3B`):** Needs `virtio-net` + firewalling and puts worker/tenant credentials inside the untrusted guest. **Shared `shardc-vmm` GID across VMs:** Weakens `jailer` UID/GID isolation and introduces socket permission races. **Single PID 1 vsock port:** Puts UID 0 on the untrusted job/blob data plane. **Using `/dev/vhost-vsock`:** Firecracker is vhost-less (host UDS), so requiring `/dev/vhost-vsock` breaks valid KVM hosts. |
| **B4** | **Immutable LZ4HC EROFS toolchain images pre-packed in AMI + `/run/shardc-tc/tc0..tc3` mounts + guest cache flush & size sync** | **Packing toolchains on worker boot:** Would read ~7.8 GiB from EBS on fresh Spot burst boot (+30s delay). **Mounting under `/usr`:** Collides with `bwrap --ro-bind /usr /usr` recursive mounts, pinning all 4 slots' superblocks in sibling job namespaces and breaking live `PATCH /drives/tcN` swaps. **Mutating shared ext4 images:** Risks guest kernel corruption on live `rustup target add`. |
| **B5** | **Host-boot local base snapshot (~400ms) + Linux `>= 6.10` (`CONFIG_VMGENID=y`) + post-`ResetCheck` guest worker spawn** | **Baking Firecracker memory snapshot in AMI:** Impossible on non-KVM builders (`c8a.2xlarge`) and breaks across heterogeneous CPUID feature sets. **Pre-snapshot guest worker + `virtio-rng` only:** Clones identical kernel CRNG and userspace `HashMap`/Tokio PRNG seeds across tenants. |
| **B6** | **Cloud-agnostic Linux KVM runtime** | **AWS `.metal`-only runtime (`5B`):** AWS `.metal` starts at 64–96+ vCPUs (~\$1,500–\$3,000+/mo on-demand). Cloud-agnostic KVM lets Phase B launch on cheap 16–32 core bare-metal (Hetzner/OVH) or elastic GCP nested-KVM while staying 100% compatible with AWS `.metal` and Enterprise self-hosting. |
| **B7** | **Guest-authoritative capability advertisement + fail-closed `tenant_id` from principal namespace + host-side path-leak verification** | **Advertising host glibc/clang/lld:** Poisons `WorkerNativeLibc` and C ActionCache keys on heterogeneous hosts. **Fallback empty `tenant_id` to `"default"`:** Collides with a real tenant named `"default"` (`"legacy"` and `"public"` are the reserved namespaces). **Trusting guest leak flags:** Allows a compromised guest to poison ActionCache. |
| **B8** | **`free_page_reporting` + idle `drop_caches` + parent host VMM cgroup** | **Active `PATCH /balloon` inflation:** Adds wake-up deflation latency or guest OOM thrashing under `deflate_on_oom`. **No parent host VMM cgroup:** Multi-VM memory overcommit could trigger the host global OOM killer against `shardc worker`. |

| **B9** | **Ubuntu 22.04 LTS (`glibc 2.35`) minimal guest rootfs + upstream LLVM (`apt.llvm.org`)** | **Ubuntu 24.04 (`glibc 2.39`) rootfs (`1B`):** Loses cross-distro public proc-macro ActionCache sharing for Ubuntu 22.04 / Debian 12 clients. **Custom `glibc 2.35` ABI stubs (`1C`):** Adds custom stub-sysroot build/maintenance overhead that Ubuntu 22.04 provides natively. |
| **B10** | **Default `vm_max_mem_mib = min(16 GiB, 75% host RAM)`, `16 GiB` sparse scratch (`2 GiB` per-tenant blob cache), and `Admin`/`Legacy`-only `sandbox_mode` visibility** | **8 GiB cap:** Risk of OOM on heavy crates (`hir-ty`, `rust-lld`). **32 GiB default:** Poor fit for 16–32 GiB dev/small bare-metal hosts. **Exposing `sandbox_mode` to tenants:** Leaks rolling fleet migration state. |

---

## 4. Open Questions

All initial design questions are resolved:
1. **Guest rootfs base OS / `glibc` (`1A`):** Ubuntu 22.04 LTS (`glibc 2.35`) + upstream LLVM (`apt.llvm.org`) for universal cross-distro proc-macro ActionCache hits (`>= 2.35`).
2. **Default per-VM RAM & scratch disk (`2A`):** `vm_max_mem_mib = min(16 GiB, 75% host RAM)`, `16 GiB` sparse scratch disk, `2 GiB` per-tenant LRU input blob cache.
3. **Tenant visibility of `sandbox_mode` (`3A`):** Exposed on `Admin`/`Legacy` `ClusterStatus` and `WorkerAdminInfo`; hidden from anonymized tenant-facing `ClusterStatus`.
4. **First live KVM testbed:** Existing local/remote KVM-capable hosts (`big-server-vm` / `ragnarok`, both verified with `/dev/kvm`) for zero-cost Firecracker E2E verification before cloud rollout.

---

## 5. Milestones

Each milestone is sized to one cohesive ~3–6 phase implementation plan and belongs to a single repository. Milestones build in dependency order; **B3b and B4a are independent parallel tracks after B3a** (converging in B4b), and **B5 can run in parallel with B4b** once B4a locks the VMM launcher CLI/systemd contract:

### Milestone B1 (`many-rusts`) — Tenant-Aware Protocol, Sandbox Policy Generalization & Warm-VM Affinity
- **Delivers:** Authoritative `tenant_id` (principal namespace) on all worker job assignments; `"kvm-microvm"` worker sandbox mode in config/CLI/protocol (including new `sandbox_mode` fields on status/admin summaries); unified sandbox policy predicates across Coordinator and Worker (enabling manifest-dir mounts and live slot control, disabling legacy plugin CGU sharding, adding dispatch/status-filtering `require_microvm_workers`); bounded `warm_tenants` heartbeats (with debounced immediate updates on warm-set change), pool/capability-scoped `other_tenants_queued` pressure hints, and latency-credit warm-VM affinity across all four Coordinator dispatch paths (single-job Rust, bitcode Shard 0, remote C, and bitcode CGU tasks) without restricting parallel fan-out.
- **Depends on:** Phase A (`bwrap --seccomp`, merged on `main`).
- **Leaves out:** EROFS toolchain packing, guest rootfs, guest agent, Firecracker VMM, AMI changes.

### Milestone B2 (`many-rusts`) — EROFS Toolchain Store & Reproducible Guest Kernel/Rootfs Builder
- **Delivers:** Content-addressed host EROFS toolchain image store integrated with startup discovery and M11d dynamic auto-install, with mount refcounting and refcount-0 GC for both LRU-evicted dynamic toolchains and superseded in-place target-add images; reproducible builder producing the minimal Linux guest kernel (supporting `x86_64` and `aarch64` virtualization, EROFS, vsock, balloon, userns, seccomp, cgroup v2, and `VMGenID`) and read-only guest rootfs image (accepting the multicall `shardc` binary as input).
- **Depends on:** M11d bounded dynamic toolchain LRU (merged on `main`).
- **Leaves out:** Guest execution agent, vsock protocol, Firecracker pool supervision, cloud AMI integration.

### Milestone B3a (`many-rusts`) — Core Guest Agent, Two-Port Control/Data Protocol & Basic `rustc`/`clang` Execution
- **Delivers:** Minimal zero-network guest agent with strict in-guest UID separation and two vsock ports (root PID 1 on the control port handling post-restore wall-clock sync, CRNG reseed, scratch mount, delegated cgroup v2 hierarchy, safe RO toolchain drive mount/unmount outside `/usr`, post-reset spawning of the unprivileged guest worker, and idle cache drop; unprivileged guest worker on the data/job port owning the per-VM scratch blob cache and running jobs inside `bwrap --seccomp` + guest cgroup v2); host↔guest multiplexed framing over Firecracker UDS `virtio-vsock` (testable over plain local UDS on non-KVM machines); full `rustc` (compile + link) and `clang` execution with host-side untrusted-guest caps, digest/header validation, and host-side canonical path-leak verification.
- **Depends on:** Milestone B2 and Phase A (`bwrap --seccomp`).
- **Leaves out:** Streaming `.rmeta` pipelining, bitcode CGU sharding/swap, live slot reclamation/link boost, Firecracker pool orchestration.

### Milestone B3b (`many-rusts`) — Guest Streaming Pipelining, Bitcode CGU Sharding & Live Slot Control
- **Delivers:** Per-job private jobserver FIFO and live slot reclamation forwarded over vsock; in-guest link-boost bridging (capped by guest vCPUs, raising host VM CPU quota on grant); streaming `.rmeta` pipelining and `.rcgu.bc` watcher notifications over vsock; host→guest compiled CGU delivery, in-guest bitcode `lld` swap and local bitcode fallback, and standalone bitcode CGU execution — all bounded by Phase A caps on both sides of the VM boundary.
- **Depends on:** Milestone B3a.
- **Leaves out:** Firecracker VMM process supervision, `jailer`, snapshot restore, multi-tenant pool eviction, AMI integration.

### Milestone B4a (`many-rusts`) — Privileged VMM Launcher, Base Snapshot & Single-VM Firecracker Driver
- **Delivers:** Minimal privileged VMM launcher helper with strict path/symlink validation, same-filesystem chroot setup (RO hardlinking of base snapshot & `.erofs` images plus pre-load per-VM scratch disk creation), unique per-VM UID/GID `jailer` launch, `SCM_RIGHTS` API and post-load vsock socket handoff, parent + per-VM host cgroup v2 management, and symlink-safe teardown; fail-closed KVM startup probe (enforcing Firecracker `>= v1.16.2`); one-time host-boot local base snapshot creation + guest-authoritative capability probe (`glibc`, `cc`, `clang`, `lld`, `dsymutil`, `llvm-ar`); single-VM Firecracker snapshot-restore and live toolchain-slot execution driver verified on a real KVM host.
- **Depends on:** Milestones B1, B2, and B3a (**independent of B3b**; can run in parallel with B3b).
- **Leaves out:** Multi-tenant pool eviction, `virtio-balloon` idle reclamation, multi-VM spill, cloud AMI profile.

### Milestone B4b (`many-rusts`) — Per-Tenant Pool Supervisor, Queue-Aware Lifecycle & Live KVM E2E
- **Delivers:** Full per-tenant microVM pool supervisor enforcing 1:1 tenant isolation, `vm_max_vcpus` (`1..=32`) + multi-VM spill, parent + per-VM host memory invariants, 4-slot toolchain LRU eviction + proactive GC unmount + overflow spill, Firecracker `free_page_reporting` + idle cache-drop memory reclamation, and 4-state queue-aware lifecycle (pinned active, warm session, idle TTL + pressure LRU eviction, immediate fault/OOM/M11a-drain teardown); worker runner integration; comprehensive live KVM E2E suite covering real Rust/proc-macro/Darwin-clang/bitcode builds, dynamic toolchain auto-install + live attach, concurrent multi-tenant isolation, and fault/OOM recovery.
- **Depends on:** Milestones B3b and B4a.
- **Leaves out:** Cloud AMI baking scripts, systemd launcher packaging, and production host cutover.

### Milestone B5 (`shardc-cloud`) — Pre-Baked KVM Worker AMI Profile & Deployment Packaging
- **Delivers:** Opt-in KVM profile for `shardc-cloud`'s M11d Pre-Baked Worker AMI pre-packing all 7 baked Rust toolchains into `.erofs` images + guest kernel/rootfs + Firecracker `>= v1.16.2` & `jailer` at AMI build time (preserving fast burst boot with zero boot-time packing), single-filesystem persistent storage layout (`>= 60 GiB` minimum), systemd units for the unprivileged worker supervisor + privileged VMM launcher helper, and KVM host provisioning/smoke-test runbooks (bare-metal, GCP nested-KVM, and AWS `.metal`).
- **Depends on:** Milestone B4a (launcher CLI/systemd contract) and M11d Pre-Baked Worker AMI (merged on `main`); can run in parallel with Milestone B4b.
- **Leaves out:** Billing-tier enforcement for dedicated vs shared VM pools and live production fleet cutover.
