# Plan: Distributed & Cloud-Cached ThinLTO — Milestone 5

## Summary

Milestone 5 brings full **Distributed & Cloud-Cached ThinLTO parity** (both Link Leader and Peer Worker, including explicit `-C linker-plugin-lto` and Milestone 4's transparent `-C lto=thin`) into **KVM Firecracker microVMs** (`--sandbox-mode kvm-microvm`):
1. **Phase 1 (Standalone — can run in parallel with M4):** Pre-bake versioned `clang-22` and `clang-23` from `apt.llvm.org/jammy/` into the Ubuntu 22.04 KVM guest rootfs (`kvm/rootfs/Dockerfile`, `kvm/rootfs/build-rootfs.sh`, `kvm/verify-guest-artifacts.sh`) — automatically discovered by M1's `RealGuestInitOps::probe_capabilities` (`discover_dtlto_clang_backends()`) and already bind-mounted read-only inside in-guest `bwrap` via `/usr`.
2. **Phase 2:** Extend `src/guest_proto.rs` (explicit `GuestCapabilities.{supports_dtlto_leader, supports_dtlto_peer}` backward-compat gates, `RunRustcJobRequest.{thinlto_mode, dtlto_enabled, dtlto_llvm_major}`, `RustcJobDone.{dtlto_fallback, dtlto_telemetry}`, zero-slot `RustcSlotPark`/`RustcSlotParkAck`/`RustcSlotResumeRequest`/`RustcSlotResumeGrant` frames, chunked Link Leader DTLTO vsock IPC frames supporting up to 64 MiB `ThinLtoBatchSubmit` manifests without exceeding `MAX_VSOCK_FRAME_BYTES`, and `RunDtltoBackendJob` peer frames) and extend `src/worker/vm_pool.rs` (`VmJobLease::park_cpu_slots` / `resume_cpu_slots` with priority `pending_resumes` protection, cancellation safety, draining/retiring support, and zero-slot `finish_locked` safety).
3. **Phase 3:** Implement guest-side DTLTO execution in `src/guest/init.rs` and `src/guest/worker.rs`:
   - **Peer Worker:** reuses existing `QueryPresentBlobs` + `StageBlobHeader`/`StageBlobChunk` to deduplicate shared imported `.bc` blobs into `/mnt/scratch/cas` (pinned across execution & hardlinked into per-task `stage_dir` inside `/mnt/scratch/work/`), runs in-guest `bwrap` + `clang-<major>` with per-job cgroup `memory.max` (`min_memory_bytes` floor), and reports in-guest cgroup OOM kills and cancellations cleanly in `DtltoBackendJobDone` **without** tainting/destroying the warm microVM!
   - **Link Leader:** `VsockDtltoHostBridge` streams chunked digest-first `ThinLtoBatchSubmit` metadata over vsock, streams ONLY host-requested `missing_digests` over vsock via `spawn_blocking` + `safe_fs::open_confined_regular_file` (never streaming Cloud AC cache hits across vsock!), spills received `.o` results to a per-batch `TempDir` under `/mnt/scratch/work/` keyed by `obj_digest` (O(1) guest RAM + safe for duplicate digests!), runs Tier-1 `compile_locally` inside the tenant's microVM via in-guest `bwrap` `clang-<major>` (NEVER on the host!), and bridges `SlotControlMsg::ParkDtlto` / `ResumeDtlto` over vsock.
4. **Phase 4:** Implement host-side trust-boundary enforcement & wiring in `src/worker/{guest_client,guest_verify,vm_exec,runner}.rs` and `src/coordinator/state.rs`: host validates ALL guest-submitted DTLTO manifests/bindings/flags/bounds/BLAKE3 digests/ELF outputs before touching Coordinator, lifts `kvm-microvm` clamps gated strictly on `GuestCapabilities.{supports_dtlto_leader, supports_dtlto_peer}` (fixing `clamp_toolchains_for_sandbox` and `runner.rs` init order), wires KVM Link Leader and Peer Worker job dispatch, and enables `kvm-microvm` peers in `worker_compatible_for_dtlto` & auto-install.
5. **Phase 5:** Prove KVM DTLTO Link Leader + Peer Worker end-to-end via UDS-bridged integration tests (`tests/m5_kvm_dtlto_e2e.rs`, gated `#![cfg(target_os = "linux")]`, running cleanly without `/dev/kvm` hardware).

## Prerequisites
- Milestones 1–4 merged (M5 Phase 1 `kvm/rootfs/*` is standalone and has zero Rust code dependencies; Phases 2–5 build on M4's `ThinLtoMode`, `dtlto_fallback`, and `DtltoJobTelemetry`).
- Local Cargo commands MUST use `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent`.

## Read First
- `docs/DESIGN_DISTRIBUTED_THINLTO.md` (§3.2.E `kvm-microvm`, §3.2.F, §6 Milestone 5)
- `kvm/rootfs/Dockerfile`, `kvm/rootfs/build-rootfs.sh`, `kvm/verify-guest-artifacts.sh`
- `src/guest_proto.rs` (lines 17–50, 195–235, 243–525, 590–710)
- `src/worker/vm_pool.rs` (lines 320–350, 1050–1225, 1585–1834)
- `src/guest/init.rs` (lines 115–135, 635–675, 1350–1385)
- `src/guest/worker.rs` (lines 30–160, 220–240, 615–680, 1330–1520, 2385–2525, 2785–3015)
- `src/worker/guest_client.rs` (lines 35–145, 970–1420, 1630–1830, 2440–2750)
- `src/worker/guest_verify.rs` (lines 160–355)
- `src/worker/vm_exec.rs` (lines 25–150, 255–315, 450–660)
- `src/worker/runner.rs` (lines 3400–3450, 3775–3970, 5200–5245, 5475–5510, 6935–7275, 8515–8615, 18150–18226, 18395–18490)
- `src/coordinator/state.rs` (lines 680–700, `worker_compatible_for_dtlto`, `worker_matches_spec`, `worker_eligible_for_auto_install*`, lines 22915–23015)

## What It Is, and What It Is Not
- **What works when done:**
  - `kvm/rootfs/Dockerfile` pre-bakes `clang-22` and `clang-23` alongside `clang-19` (without altering `/usr/bin/clang` → `clang-19` C-compile probing), recorded in `guest-manifest-<arch>.json` and verified by `kvm/verify-guest-artifacts.sh`.
  - KVM Firecracker workers running an updated guest rootfs advertise `supports_dtlto_leader = true` (gated on `caps.supports_dtlto_leader` AND bundled `rust-lld --thinlto-distributor`) and `dtlto_clang_backends` (gated on `caps.supports_dtlto_peer`), remaining 100% backward-compatible with older guest rootfs images (which report `false`).
  - KVM Peer Workers deduplicate shared imported `.bc` blobs across concurrent peer tasks inside the tenant microVM's persistent `/mnt/scratch/cas` via `QueryPresentBlobs`/`StageBlob`, execute `clang-<major>` in nested `bwrap` + guest cgroup (`min_memory_bytes` floor), and report in-guest cgroup OOM kills and cancellations cleanly without tainting/destroying warm tenant microVMs.
  - KVM Link Leaders park at 0 CPU slots on both Coordinator and `MicroVmPool` (with priority `pending_resumes` resume over queued tasks and draining/retiring safety, allowing DTLTO peer tasks for the same tenant to reuse all `vm_vcpus` on the warm VM while `active_jobs > 0` prevents eviction and `cpu.max` stays `>= 1`), stream chunked manifests (up to 64 MiB) and ONLY miss `.bc` blobs over vsock (zero vsock upload for Cloud AC hits!), enforce all trust-boundary validation on the host, execute Tier-1 per-module `compile_locally` inside the tenant's microVM (NEVER on the host!), and support both explicit `-C linker-plugin-lto` and transparent `-C lto=thin` + `dtlto_fallback`.
- **What is out of scope:**
  - macOS (`ld64.lld`) and Windows MSVC (`lld-link`) Distributed ThinLTO (post-v1).
  - Live AWS AMI / EROFS guest rootfs rebuild & roll (performed separately on explicit user approval).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D1 | Separate `supports_bundled_rust_lld` and `supports_dtlto_leader`; lift `kvm-microvm` leader clamp gated strictly on `GuestCapabilities.supports_dtlto_leader`. |
| D2 | Pre-bake `clang-22` and `clang-23` into Ubuntu 22.04 guest rootfs (`apt.llvm.org/jammy/`, HTTP 200 verified) under `/usr/bin`, keeping `/usr/bin/clang` on `clang-19`. |
| D4 / D5 | Host-enforced Phase B trust boundary (guest is untrusted), zero-slot parking in `MicroVmPool` + Coordinator with priority resume, guest scratch CAS deduplication for shared `.bc` imports, in-guest Tier-1 fallback (never host `clang`), clean in-guest cgroup OOM & cancel reporting without VM taint. |

## Versions
- No new external Rust crate dependencies in `Cargo.toml`.
- Guest rootfs apt packages: `clang-22`, `clang-23` from `apt.llvm.org/jammy/` (`llvm-toolchain-jammy-22`, `llvm-toolchain-jammy-23`).

## Phase Dependency Graph

```
Phase 1 (Standalone — can run in parallel with M4!): Guest Rootfs clang-22 / clang-23 Baking
         - kvm/rootfs/Dockerfile
         - kvm/rootfs/build-rootfs.sh
         - kvm/verify-guest-artifacts.sh

Phase 2 (After M4 merges): Guest Vsock Protocol Extensions & MicroVmPool Zero-Slot Parking
         - src/guest_proto.rs
         - src/worker/vm_pool.rs
         - 10 mechanical literal / stub-arm files across src/ and tests/
   │
   ▼
Phase 3: Guest Init Capabilities & Guest Worker DTLTO Leader/Peer Execution
         - src/guest/init.rs
         - src/guest/worker.rs
   │
   ▼
Phase 4: Host Vsock Client/Verifier, vm_exec/runner, Coordinator & Client Capability KVM Wiring
         - src/worker/guest_client.rs
         - src/worker/guest_verify.rs
         - src/worker/vm_exec.rs
         - src/worker/runner.rs
         - src/coordinator/state.rs
         - src/client/daemon.rs
   │
   ▼
Phase 5: Milestone 5 KVM DTLTO End-to-End Integration Tests
         - tests/m5_kvm_dtlto_e2e.rs (new)
```

---

## Phase 1: KVM Guest Rootfs `clang-22` & `clang-23` Pre-Bake (Standalone)

**Goal:** Pre-bake versioned `clang-22` and `clang-23` from `apt.llvm.org/jammy/` into the Ubuntu 22.04 Firecracker guest rootfs image without altering `/usr/bin/clang` (`clang-19`), record their versions in `guest-manifest-<arch>.json`, and enforce their presence in `kvm/verify-guest-artifacts.sh`.

**Edit:**
- `kvm/rootfs/Dockerfile`
- `kvm/rootfs/build-rootfs.sh`
- `kvm/verify-guest-artifacts.sh`

**Contracts:**
- `kvm/rootfs/Dockerfile`:
  - Keep `ARG LLVM_VERSION=19` and all `/usr/bin/{clang,clang++,ld.lld,ld64.lld,lld-link,dsymutil,llvm-ar}` symlinks pointing to `*-19` (so `discover_clang` for remote C remains unchanged!).
  - Add `llvm-toolchain-jammy-22` and `llvm-toolchain-jammy-23` apt repo lines (reusing `/etc/apt/keyrings/llvm-snapshot.asc`) and install `clang-22` and `clang-23` with `--no-install-recommends`.
  - Verify `/usr/bin/clang-22 --version` and `/usr/bin/clang-23 --version` during build, and record `clang_22=...` and `clang_23=...` into `/etc/shardc-guest-versions.raw`.
- `kvm/rootfs/build-rootfs.sh`:
  - Parse `clang_22_version` and `clang_23_version` using `extract_ver("clang_22", r"version\s+(\d+\.\d+\.\d+)")` and `extract_ver("clang_23", r"version\s+(\d+\.\d+\.\d+)")` (matching existing `extract_ver("clang", ...)` and handling both release `22.1.x` and snapshot `23.0.0` banners) into `guest-manifest-<arch>.json`.
- `kvm/verify-guest-artifacts.sh`:
  - Assert `str(m.get("clang_22_version", "")).startswith("22.")` and `str(m.get("clang_23_version", "")).startswith("23.")` (so missing keys fail with `AssertionError` instead of `AttributeError`).
  - Also assert `/usr/bin/clang` did not drift to `clang-22`/`clang-23`: `int(str(m.get("clang_version", "")).split(".", 1)[0]) == int(str(m.get("lld_version", "")).split(".", 1)[0])` (and `< 22`).
  - Add `/usr/bin/clang-22`, `/usr/bin/clang-23`, `/usr/lib/llvm-22/bin/clang`, and `/usr/lib/llvm-23/bin/clang` to `REQUIRED_FILES` so `dump.erofs` verifies both the symlinks and their target binaries.

**Steps:**
1. Update `kvm/rootfs/Dockerfile` to install `clang-22` and `clang-23` alongside `clang-19` and record versions in `/etc/shardc-guest-versions.raw`.
2. Update `kvm/rootfs/build-rootfs.sh` to emit `clang_22_version` and `clang_23_version` in `guest-manifest-<arch>.json`.
3. Update `kvm/verify-guest-artifacts.sh` to assert `clang_22_version` / `clang_23_version`, guard `clang_version == lld_version` (`< 22`), and add `/usr/bin/clang-{22,23}` + `/usr/lib/llvm-{22,23}/bin/clang` to `REQUIRED_FILES`.

**Tests:**
- `bash -n kvm/rootfs/build-rootfs.sh && bash -n kvm/verify-guest-artifacts.sh`
- Synthetic Python check verifying `build-rootfs.sh` version regexes and `verify-guest-artifacts.sh` manifest assertions against sample `versions.raw` + `guest-manifest-x86_64.json` (including missing `clang_22_version` and accidentally bumped `clang_version = "22.1.0"` failure cases).

**Done when:**
- Both `bash -n` syntax checks and synthetic manifest validation pass cleanly.

**Commit:** `feat(kvm): pre-bake clang-22 and clang-23 into Firecracker guest rootfs`

---

## Phase 2: Guest Vsock Protocol Extensions & `MicroVmPool` Zero-Slot Parking

**Goal:** Add full DTLTO capability flags, chunked Link Leader vsock DTLTO brokering & zero-slot parking/resume frames, and Peer Worker `RunDtltoBackendJob` frames to `src/guest_proto.rs`, and extend `MicroVmPool` / `VmJobLease` in `src/worker/vm_pool.rs` with priority zero-slot parking/resume so a parked Link Leader lease drops `active_cpu_slots` to `0` while keeping `active_jobs > 0` and guaranteeing non-starving priority resume.

**Edit:**
- `src/guest_proto.rs`
- `src/worker/vm_pool.rs`
- Mechanical struct-literal default field updates (`supports_dtlto_leader: false, supports_dtlto_peer: false`, `thinlto_mode: 0, dtlto_enabled: false, dtlto_llvm_major: 0`, `dtlto_fallback: false, dtlto_telemetry: None`) and temporary Phase-2 stub arms for the 6 new `data_request::Payload` variants in `src/guest/worker.rs:2830`:
  - `src/guest/init.rs`
  - `src/guest/worker.rs`
  - `src/worker/guest_client.rs`
  - `src/worker/guest_verify.rs`
  - `src/worker/runner.rs`
  - `src/worker/vm_driver.rs`
  - `src/worker/vm_exec.rs`
  - `tests/phase_b3a_guest_agent_e2e.rs`
  - `tests/phase_b3b_guest_streaming_and_bitcode_e2e.rs`
  - `tests/phase_b4a_vmm_launcher_and_driver_e2e.rs`

**Contracts:**

In `src/guest_proto.rs`:
1. **`GuestCapabilities` (backward-compat capability gating):**
   ```rust
   #[prost(bool, tag = "16")]
   pub supports_dtlto_leader: bool,
   #[prost(bool, tag = "17")]
   pub supports_dtlto_peer: bool,
   ```
   *(Old guest rootfs images default both to `false` on decode, preventing host workers from advertising KVM DTLTO before guest rootfs upgrades!)*
2. **`RunRustcJobRequest` & `RustcJobDone`:**
   - `RunRustcJobRequest` (after existing `tag = "19"` `real_ws_manifest_root`!):
     ```rust
     #[prost(int32, tag = "20")]
     pub thinlto_mode: i32,
     #[prost(bool, tag = "21")]
     pub dtlto_enabled: bool,
     #[prost(uint32, tag = "22")]
     pub dtlto_llvm_major: u32,
     ```
   - `RustcJobDone` (after existing `tag = "6"` `duration_ms`):
     ```rust
     #[prost(bool, tag = "7")]
     pub dtlto_fallback: bool,
     #[prost(message, optional, tag = "8")]
     pub dtlto_telemetry: Option<crate::proto::DtltoJobTelemetry>,
     ```
3. **Updated `DataRequest` (`tags = "2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20"`) and `DataResponse` (`tags = "2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28"`):**
   - `data_request::Payload` additions:
     - `#[prost(message, tag = "15")] RustcSlotParkAck(super::RustcSlotParkAck)`
     - `#[prost(message, tag = "16")] RustcSlotResumeGrant(super::RustcSlotResumeGrant)`
     - `#[prost(message, tag = "17")] RustcDtltoRequestBlobs(crate::proto::ThinLtoRequestBlobs)`
     - `#[prost(message, tag = "18")] RustcDtltoResultHeader(super::RustcDtltoResultHeader)`
     - `#[prost(message, tag = "19")] RustcDtltoResultChunk(super::RustcDtltoResultChunk)`
     - `#[prost(message, tag = "20")] RunDtltoBackendJob(super::RunDtltoBackendJobRequest)`
   - `data_response::Payload` additions:
     - `#[prost(message, tag = "19")] RustcSlotPark(super::RustcSlotPark)`
     - `#[prost(message, tag = "20")] RustcSlotResumeRequest(super::RustcSlotResumeRequest)`
     - `#[prost(message, tag = "21")] RustcDtltoBatchSubmitHeader(super::RustcDtltoBatchSubmitHeader)`
     - `#[prost(message, tag = "22")] RustcDtltoBatchSubmitChunk(super::RustcDtltoBatchSubmitChunk)`
     - `#[prost(message, tag = "23")] RustcDtltoBlobHeader(super::RustcDtltoBlobHeader)`
     - `#[prost(message, tag = "24")] RustcDtltoBlobChunk(super::RustcDtltoBlobChunk)`
     - `#[prost(message, tag = "25")] RustcDtltoBatchInputsReady(super::RustcDtltoBatchInputsReady)`
     - `#[prost(message, tag = "26")] RustcDtltoBatchCancel(super::RustcDtltoBatchCancel)`
     - `#[prost(message, tag = "27")] DtltoBackendObjectChunk(super::DtltoBackendObjectChunk)`
     - `#[prost(message, tag = "28")] DtltoBackendJobDone(super::DtltoBackendJobDone)`
4. **Full prost message definitions & universal chunking / error-frame invariants:**
   ```rust
   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RustcSlotPark {}

   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RustcSlotParkAck {
       #[prost(bool, tag = "1")]
       pub parked: bool,
   }

   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RustcSlotResumeRequest {
       #[prost(uint32, tag = "1")]
       pub desired_extra_slots: u32,
   }

   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RustcSlotResumeGrant {
       #[prost(uint32, tag = "1")]
       pub granted_slots: u32,
   }

   /// Guest -> Host chunked prost-encoded `crate::proto::ThinLtoBatchSubmit` (supports up to
   /// `MAX_GRPC_MESSAGE_BYTES = 64 MiB` without exceeding `MAX_VSOCK_FRAME_BYTES = 8 MiB`).
   /// Obeys universal chunking rule: `total_size_bytes == 0 => 0 chunks`; `> 0 => >= 1` chunks
   /// of `RustcDtltoBatchSubmitChunk` ending with `is_last == true`.
   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RustcDtltoBatchSubmitHeader {
       #[prost(uint64, tag = "1")]
       pub total_size_bytes: u64,
   }

   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RustcDtltoBatchSubmitChunk {
       #[prost(bytes = "vec", tag = "1")]
       pub data: Vec<u8>,
       #[prost(bool, tag = "2")]
       pub is_last: bool,
   }

   /// Guest -> Host miss `.bc`/`.thinlto.bc` upload. Obeys universal chunking rule on `total_size_bytes`.
   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RustcDtltoBlobHeader {
       #[prost(string, tag = "1")]
       pub batch_id: String,
       #[prost(string, tag = "2")]
       pub digest: String,
       #[prost(uint64, tag = "3")]
       pub total_size_bytes: u64,
   }

   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RustcDtltoBlobChunk {
       #[prost(bytes = "vec", tag = "1")]
       pub data: Vec<u8>,
       #[prost(bool, tag = "2")]
       pub is_last: bool,
   }

   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RustcDtltoBatchInputsReady {
       #[prost(string, tag = "1")]
       pub batch_id: String,
   }

   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RustcDtltoBatchCancel {
       #[prost(string, tag = "1")]
       pub batch_id: String,
       #[prost(string, tag = "2")]
       pub reason: String,
   }

   /// Host -> Guest ThinLTO job result. When `!compile_locally && obj_raw_size > 0`, followed by
   /// `RustcDtltoResultChunk*` obeying the universal chunking rule (0 chunks when `compile_locally`
   /// or `obj_raw_size == 0`).
   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RustcDtltoResultHeader {
       #[prost(string, tag = "1")]
       pub batch_id: String,
       #[prost(uint32, tag = "2")]
       pub job_index: u32,
       #[prost(bool, tag = "3")]
       pub compile_locally: bool,
       #[prost(string, tag = "4")]
       pub obj_digest: String,
       #[prost(uint64, tag = "5")]
       pub obj_raw_size: u64,
       #[prost(string, tag = "6")]
       pub error: String,
       #[prost(bool, tag = "7")]
       pub from_cache: bool,
   }

   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RustcDtltoResultChunk {
       #[prost(bytes = "vec", tag = "1")]
       pub data: Vec<u8>,
       #[prost(bool, tag = "2")]
       pub is_last: bool,
   }

   /// Host -> Guest standalone `ThinLtoBackendTask` request. Inputs are pre-staged into guest
   /// `/mnt/scratch/cas` via `QueryPresentBlobs` + `StageBlobHeader`/`StageBlobChunk`.
   #[derive(Clone, PartialEq, prost::Message)]
   pub struct RunDtltoBackendJobRequest {
       #[prost(string, tag = "1")]
       pub task_id: String,
       #[prost(string, tag = "2")]
       pub batch_id: String,
       #[prost(string, tag = "3")]
       pub parent_job_id: String,
       #[prost(uint32, tag = "4")]
       pub llvm_major: u32,
       #[prost(string, tag = "5")]
       pub target_triple: String,
       #[prost(string, repeated, tag = "6")]
       pub common_backend_args: Vec<String>,
       #[prost(string, tag = "7")]
       pub primary_bc_name: String,
       #[prost(string, tag = "8")]
       pub primary_bc_digest: String,
       #[prost(string, tag = "9")]
       pub index_bc_name: String,
       #[prost(string, tag = "10")]
       pub index_bc_digest: String,
       #[prost(message, repeated, tag = "11")]
       pub imports: Vec<crate::proto::ThinLtoImportInput>,
       #[prost(uint64, tag = "12")]
       pub min_memory_bytes: u64,
       #[prost(uint64, tag = "13")]
       pub timeout_secs: u64,
   }

   /// Obeys universal chunking rule on `obj_raw_size` when `DtltoBackendJobDone.ok == true`.
   #[derive(Clone, PartialEq, prost::Message)]
   pub struct DtltoBackendObjectChunk {
       #[prost(bytes = "vec", tag = "1")]
       pub data: Vec<u8>,
       #[prost(bool, tag = "2")]
       pub is_last: bool,
   }

   /// Guest -> Host terminal response for `RunDtltoBackendJob`.
   /// ALL pre-exec, missing-blob, exec, OOM, timeout, and cancel failures MUST return
   /// `DtltoBackendJobDone { ok: false, .. }` (NEVER `StreamError`), matching `BitcodeCguJobDone`.
   #[derive(Clone, PartialEq, prost::Message)]
   pub struct DtltoBackendJobDone {
       #[prost(bool, tag = "1")]
       pub ok: bool,
       #[prost(string, tag = "2")]
       pub obj_digest: String,
       #[prost(uint64, tag = "3")]
       pub obj_raw_size: u64,
       #[prost(string, tag = "4")]
       pub error: String,
       #[prost(uint64, tag = "5")]
       pub duration_ms: u64,
       #[prost(bool, tag = "6")]
       pub oom_killed: bool,
       #[prost(uint64, tag = "7")]
       pub oom_limit_bytes: u64,
   }
   ```

In `src/worker/vm_pool.rs`:
- Add `pending_resumes: u32` to `VmMutableState` (default `0`).
- **Priority-resume protection against starvation:** While `st.pending_resumes > 0`, `select_existing_vm_locked` (`vm_pool.rs:1068–1076`), `available_boost_headroom`, and `try_add_cpu_slots_and_raise_cpu_max` MUST reject allocating new slots on that VM so waiting `resume_cpu_slots` callers NEVER starve behind a continuous stream of same-tenant peer tasks!
- **`VmJobLease::park_cpu_slots(&self) -> u32`:**
  - Idempotent: under `pool.state` lock, if lease is missing/finished or `*lease_slots == 0`, store `0` to `self.cached_cpu_slots` (`Ordering::Release`) and return `0`.
  - Otherwise move `*lease_slots` from `N -> 0`, subtract `N` from `st.active_cpu_slots` (leaving `st.active_jobs` unchanged so `sweep_once` NEVER evicts the VM!), store `0` to `self.cached_cpu_slots`, call `pool_wake_notify.notify_waiters()` so waiting peer tasks immediately acquire the freed VM vCPU slots, call `sync_vm_cpu_max` (which already clamps `active_cpu_slots.max(1)`), and return `N`.
- **`VmJobLease::resume_cpu_slots(&self, target_slots: u32) -> u32`:**
  - If `target_slots == 0`: return `0`.
  - Use a cancellation-safe RAII `PendingResumeGuard` (mirroring `InFlightRestoreGuard` at `vm_pool.rs:380`) that increments `st.pending_resumes += 1` under `pool.state` lock before waiting, exposes `disarm_locked(&mut state)` (decrementing `st.pending_resumes` cleanly while `pool.state` is already held so `Drop` never re-locks!), and on drop (if not disarmed, e.g., future cancelled) locks `pool.state`, decrements `st.pending_resumes = st.pending_resumes.saturating_sub(1)`, and calls `pool_wake_notify.notify_waiters()`!
  - Loop (preventing Tokio `Notify::notified()` lost wakeups exactly like `acquire_lease` at `vm_pool.rs:654–656`):
    1. **Before acquiring `pool.state` lock:** `let notified = self.pool.pool_wake_notify.notified(); tokio::pin!(notified); notified.as_mut().enable();`
    2. Lock `pool.state`: if `!state.leases.contains_key(&self.lease_id) || st.removed || st.tainted || self.entry.vm.is_tainted()` -> `guard.disarm_locked(&mut state); drop(state); self.pool.pool_wake_notify.notify_waiters(); return 0;` (NEVER hang!).
    3. Note: **MUST succeed when `state.draining == true` or `st.retiring == true`** (unlike `acquire_lease` / `try_add_cpu_slots_and_raise_cpu_max`) so an in-flight parked Link Leader can finish during graceful drain/retirement!
    4. Guard against duplicate resume: if `*lease_slots > 0`, `guard.disarm_locked(&mut state); drop(state); self.pool.pool_wake_notify.notify_waiters(); return *lease_slots;` (without double-adding!).
    5. Compute `let avail = self.entry.vm_vcpus.saturating_sub(st.active_cpu_slots);`. If `avail == 0`, `drop(state); notified.await; continue;` (NEVER `clamp(1, 0)` and NEVER lose wakeups!).
    6. Otherwise `let granted = target_slots.min(avail).max(1);`, set `*lease_slots = granted`, `st.active_cpu_slots += granted`, store `granted` to `self.cached_cpu_slots`, `guard.disarm_locked(&mut state);`, `drop(state);`, `self.pool.pool_wake_notify.notify_waiters();` (waking any other waiters if slots remain!).
    7. Call `self.pool.sync_vm_cpu_max(&self.entry).await`: if it returns `Err` OR `st.removed || st.tainted || self.entry.vm.is_tainted()` after re-locking, roll back `granted` (checking `state.leases.get_mut(&self.lease_id)` first so a concurrent `finish()` never double-decrements, mirroring `vm_pool.rs:1688–1710`), store `0` to `self.cached_cpu_slots`, `pool_wake_notify.notify_waiters()`, and return `0`. Otherwise return `granted`.
- **Interactions with existing `VmJobLease` methods:**
  - `available_boost_headroom` (`vm_pool.rs:1605`) & `try_add_cpu_slots_and_raise_cpu_max` (`vm_pool.rs:1646`): return `0` / `false` when `*lease_slots == 0` (parked) or `st.pending_resumes > 0`.
  - `release_cpu_slots` (`vm_pool.rs:1619`): call `self.pool.pool_wake_notify.notify_waiters()` when `actual > 0` so a waiting `resume_cpu_slots` wakes immediately.
  - `finish_locked` (`vm_pool.rs:1719`) & `Drop`: handle `lease_slots == 0` with zero underflow and store `0` into `self.cached_cpu_slots`.
  - `current_cpu_slots(&self) -> u32`: returns `self.cached_cpu_slots.load(Ordering::Acquire)` (accurately `0` while parked or after `finish()`).

**Steps:**
1. Update `src/guest_proto.rs` with all new fields, messages, `oneof` tag lists, and round-trip prost tests.
2. Update the 10 mechanical files so `cargo check --all-targets` compiles cleanly (adding temporary error/stub arms in `src/guest/worker.rs:2830` until Phase 3 implements them).
3. Update `src/worker/vm_pool.rs` with `pending_resumes`, `park_cpu_slots`, `resume_cpu_slots`, and existing method interactions + unit tests.

**Tests:**
- `guest_proto::tests::dtlto_vsock_messages_and_capabilities_roundtrip`: verifies prost round-trip of all new `GuestCapabilities`, `DataRequest`, `DataResponse`, `RunRustcJobRequest`, and `RustcJobDone` fields (including chunked `RustcDtltoBatchSubmitHeader`/`Chunk`), plus backward-compat decode of legacy `GuestCapabilities` defaulting `supports_dtlto_leader/peer == false`.
- `worker::vm_pool::tests::vm_job_lease_park_and_resume_allows_zero_slots_and_same_tenant_reuse`: verifies parking a lease drops `active_cpu_slots` to `0` while `active_jobs == 1` blocks eviction, a second peer lease for the same tenant acquires all `vm_vcpus` slots on that same warm VM, `resume_cpu_slots` has priority over a queued new `acquire_lease` (`pending_resumes > 0`), succeeds even while `draining == true`, returns `0` immediately on taint, and `Drop` while parked at `0` does not underflow.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- guest_proto::tests::dtlto_vsock worker::vm_pool::tests::vm_job_lease_park` passes.

**Commit:** `feat(kvm): add DTLTO vsock protocol extensions and MicroVmPool zero-slot parking`

---

## Phase 3: Guest Init Capabilities & Guest Worker DTLTO Leader/Peer Execution

**Goal:** Advertise `supports_dtlto_leader` and `supports_dtlto_peer` from `src/guest/init.rs`, and implement both Peer Worker (`RunDtltoBackendJob` using `/mnt/scratch/cas` pinned hardlinks + in-guest `bwrap` `clang-<major>` + non-tainting OOM/cancel reporting) and Link Leader (`VsockDtltoHostBridge` with chunked manifest, `spawn_blocking` miss uploads, disk-backed `.o` stash + `ParkDtlto`/`ResumeDtlto` + `thinlto_mode`/`dtlto_fallback`/`dtlto_telemetry`) in `src/guest/worker.rs`.

**Edit:**
- `src/guest/init.rs`
- `src/guest/worker.rs`

**Contracts:**

In `src/guest/init.rs`:
- In `RealGuestInitOps::probe_capabilities`:
  - `let dtlto_clang_backends: Vec<crate::proto::DtltoClangBackend> = crate::worker::clang::discover_dtlto_clang_backends().into_iter().map(|d| d.info).collect();` (already called!).
  - Set `supports_dtlto_peer: !dtlto_clang_backends.is_empty()` (only `true` when guest rootfs actually has `clang-22+` installed!).
  - Set `supports_dtlto_leader: true` (guest binary has `rlib_unpack` + `__internal-dtlto-distributor` + `VsockDtltoHostBridge`).
- Update `FakeOps::probe_capabilities` (`src/guest/init.rs:1360`) to populate both fields cleanly.

In `src/guest/worker.rs`:
- Add lazy `dtlto_clangs_cell: Arc<tokio::sync::OnceCell<Vec<crate::worker::clang::DiscoveredDtltoClang>>>` to `WorkerSharedState` (matching `clang_bin_cell: Arc<OnceCell<Option<PathBuf>>>` at `src/guest/worker.rs:135` so `#[derive(Clone)]` stays intact!), populated lazily via `crate::worker::clang::discover_dtlto_clang_backends()` inside `spawn_blocking` so cold microVM boot latency before `READY\n` is untouched!
1. **Guest Peer Worker (`handle_run_dtlto_backend_job`):**
   - Dispatched from `handle_data_connection` on `data_request::Payload::RunDtltoBackendJob(req)`:
     - Check `conn.is_duplicate_stream(stream_id)` (send `StreamError` if duplicate).
     - Insert `(stream_id, cancel_tx)` into `conn.in_flight_cancels` protected by `MapRemoveGuard`.
     - Spawn via `tokio::spawn` (NEVER `.await` inline in `handle_data_connection`!).
   - Inside `execute_dtlto_backend_job`:
     - Construct temporary `crate::proto::ThinLtoBackendTask` from `req` (using `req.task_id`, `req.batch_id`, `req.parent_job_id`, etc.) and validate via `crate::dtlto_validate::validate_dtlto_backend_task(&task)` — on error, send `DtltoBackendJobDone { ok: false, error, .. }`.
     - Check `state.cfg.sandbox_mode`: if `WorkerSandboxMode::None`, return `DtltoBackendJobDone { ok: false, error: "DTLTO backend execution requires linux-ns sandbox mode", .. }` (NEVER execute unsandboxed!).
     - Resolve matching `clang-<major>` from `dtlto_clangs_cell` (returning `DtltoBackendJobDone { ok: false, .. }` if missing).
     - Pin ALL unique input digests (`primary_bc_digest`, `index_bc_digest`, `imports[*].digest`) in `state.sandbox_mgr.cas` via `CasStore::pin(&CasBlobKey::new(&d, false), timeout)` holding `Vec<PinGuard>` across the entire compile (returning `DtltoBackendJobDone { ok: false, error: format!("missing staged blob: {d}"), .. }` if any is absent).
     - Create per-task `stage_dir` inside `state.sandbox_mgr.work_dir` (`/mnt/scratch/work/`, same ext4 FS as `/mnt/scratch/cas` -> zero-copy hardlinks!) and hardlink deduplicated `(name, digest)` entries in `spawn_blocking`.
     - Execute `run_bwrap_dtlto_compile_with_cgroup` using guest `bwrap`, guest `CgroupCpuController`, `min_memory_bytes: req.min_memory_bytes`, `timeout: Duration::from_secs(req.timeout_secs.clamp(1, DTLTO_TASK_TIMEOUT_SECS))`, and stream `cancel_rx`.
     - **Non-tainting OOM AND cancel reporting (CRITICAL!):**
       - On `Err(BwrapDtltoError::OomKilled { limit_bytes, stderr })`: send `DtltoBackendJobDone { ok: false, oom_killed: true, oom_limit_bytes: limit_bytes, error: stderr, .. }`!
       - On `Err(BwrapDtltoError::Cancelled)`: **MUST** send `DtltoBackendJobDone { ok: false, error: "cancelled".to_string(), .. }` (matching `execute_bitcode_cgu_job` at `src/guest/worker.rs:2449`, NEVER silent return — otherwise host times out after 5s and taints the warm microVM!).
       - On any other `Err(e)`: send `DtltoBackendJobDone { ok: false, error: e.to_string(), .. }`.
     - On `Ok(out)` (`BwrapDtltoOutput { obj_bytes, duration_ms }`): verify `1 <= out.obj_bytes.len() as u64 <= crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES` (if violated, send `DtltoBackendJobDone { ok: false, .. }`), compute `let obj_raw_size = out.obj_bytes.len() as u64;` and `let obj_digest = blake3::hash(&out.obj_bytes).to_hex().to_string();` inside `spawn_blocking` (mirroring `execute_bitcode_cgu_job` at `src/guest/worker.rs:2488–2493`), and stream `out.obj_bytes` directly via `send_chunked_payload` in `DEFAULT_GUEST_BLOB_CHUNK_BYTES` (512 KiB) `DtltoBackendObjectChunk`s (`is_last = true` on final chunk; dedicated single-producer `stream_id`, no `chunk_tx_lock` needed!) followed by `DtltoBackendJobDone { ok: true, obj_digest, obj_raw_size, duration_ms: out.duration_ms, .. }`.
     - Always offload `drop(stage_dir)` via `tokio::task::spawn_blocking`.
2. **Guest Link Leader (`VsockDtltoHostBridge` + `ParkDtlto`/`ResumeDtlto` in `RunRustcJob`):**
   - In `handle_data_connection` (`src/guest/worker.rs:2920–2960`): forward all 5 new host->guest Link Leader payloads (`RustcSlotParkAck`, `RustcSlotResumeGrant`, `RustcDtltoRequestBlobs`, `RustcDtltoResultHeader`, `RustcDtltoResultChunk`) to the stream's `in_tx` channel.
   - Arm `bc_result_pump` (`src/guest/worker.rs:1337`) whenever `req.enable_slot_control || req.bitcode_shard_spec.is_some() || req.dtlto_enabled` (demuxing slot park/resume acks to `spawn_slot_forwarder` and DTLTO frames to `VsockDtltoHostBridge`; dropping all pending senders when `in_rx` closes so waiters wake with errors instead of hanging!).
   - In `spawn_slot_forwarder` (`src/guest/worker.rs:619`):
     - `SlotControlMsg::ParkDtlto { reply_tx }` -> sends `RustcSlotPark {}`, awaits `RustcSlotParkAck { parked }` (returning `false` if channel closes), replies `parked`.
     - `SlotControlMsg::ResumeDtlto { desired_extra, reply_tx }` -> sends `RustcSlotResumeRequest { desired_extra_slots: desired_extra }`, awaits `RustcSlotResumeGrant { granted_slots }` (returning `0` if channel closes), replies `granted_slots`.
   - Implement `VsockDtltoHostBridge` (`impl DtltoHostBridge`):
     - `submit_and_upload_missing`:
       1. Encode `submit: ThinLtoBatchSubmit` with prost, verify `encoded.len() <= crate::proto::MAX_GRPC_MESSAGE_BYTES`, acquire `chunk_tx_lock`, send `RustcDtltoBatchSubmitHeader { total_size_bytes }` + 512 KiB `RustcDtltoBatchSubmitChunk`s (`is_last = true` on last).
       2. Await `RustcDtltoRequestBlobs(req)` from inbound pump. If `!req.rejected_reason.is_empty()` -> return `Err(req.rejected_reason)`.
       3. For each `digest` in `req.missing_digests` ONLY (never streaming Cloud AC hits over vsock!): look up `ConfinedHostFile`, open via `safe_fs::open_confined_regular_file` inside `tokio::task::spawn_blocking`, verify `meta_len == host_file.size_bytes`, and stream in 512 KiB chunks under `chunk_tx_lock` (`RustcDtltoBlobHeader` + `RustcDtltoBlobChunk`s, verifying exact byte count; never loading full 512 MiB `.bc` files into guest RAM!).
     - `run_batch_and_collect_results`:
       1. Create a per-batch `TempDir` under `state.sandbox_mgr.work_dir` (`/mnt/scratch/work/`) to spill received `.o` bytes to disk keyed by `obj_digest` (O(1) guest RAM AND safe when two ThinLTO jobs in the same batch produce identical `obj_digest`!).
       2. Send `RustcDtltoBatchInputsReady { batch_id }`.
       3. Collect `job_count` `RustcDtltoResultHeader` frames (and handle late `RustcDtltoRequestBlobs { rejected_reason }` rejections!): for each non-`compile_locally` result with `obj_raw_size > 0`, stream `RustcDtltoResultChunk`s directly to a temp file in the batch `TempDir` via `spawn_blocking` (recomputing BLAKE3 & checking exact `obj_raw_size`), atomically linking/renaming to `<batch_dir>/<obj_digest>.o` (ignoring `AlreadyExists` for duplicate digests!), and return `ThinLtoJobResult` with empty `obj_zstd_inline` so `executor.rs` calls `download_output_object(digest, expected_raw_size)`.
     - `download_output_object(digest, expected_raw_size)`: reads `<batch_dir>/<digest>.o` via `spawn_blocking` (safe for concurrent duplicate-digest calls!).
     - `cancel_batch`: sends `RustcDtltoBatchCancel { batch_id, reason }` and cleans up the batch `TempDir` via `spawn_blocking` (also cleaned up in `Drop` via `spawn_blocking`).
   - In `RunRustcJob`: validate `crate::proto::ThinLtoMode::try_from(req.thinlto_mode)`, arm `ExecutionContext.dtlto_config` when `req.dtlto_enabled` is true (using guest's lazily discovered `local_clang_bin` matching `(req.dtlto_llvm_major, req.target_triple)` so Tier-1 `compile_locally` runs inside the tenant's microVM's in-guest `bwrap` — NEVER on the host!; `transparent_dtlto = req.thinlto_mode == ThinLtoMode::TransparentDtlto as i32`), and forward `dtlto_fallback` + `dtlto_telemetry` onto ALL 3 `RustcJobDone` sites (`src/guest/worker.rs:229, 1490, 1508`)!

**Steps:**
1. Update `src/guest/init.rs` to report `supports_dtlto_leader` and `supports_dtlto_peer` (+ `FakeOps` + `#[cfg(target_os = "linux")]` unit test).
2. Implement lazy `dtlto_clangs_cell`, `handle_run_dtlto_backend_job`, `VsockDtltoHostBridge`, `spawn_slot_forwarder` park/resume, inbound pump wiring, and `RunRustcJob` DTLTO arming + `RustcJobDone` forwarding in `src/guest/worker.rs`.
3. Add unit tests in `src/guest/init.rs` and `src/guest/worker.rs`.

**Tests:**
- `guest::init::tests::probe_capabilities_reports_dtlto_leader_and_peer_flags` (`#[cfg(target_os = "linux")]`): verifies `supports_dtlto_leader == true` and `supports_dtlto_peer == !dtlto_clang_backends.is_empty()`.
- `guest::worker::tests::guest_worker_handles_dtlto_backend_job_and_leader_vsock_bridge`: runs `run_guest_worker_server` over an in-process UDS transport pair verifying `QueryPresentBlobs`/`StageBlob` + `RunDtltoBackendJob` (missing-blob error returns `DtltoBackendJobDone { ok: false }`, cancel returns `DtltoBackendJobDone { ok: false }` cleanly, and real compile succeeds when host has `bwrap` + `clang-22+`) and `ParkDtlto`/`ResumeDtlto` round-trip.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- guest::init::tests::probe_capabilities guest::worker::tests::guest_worker_handles_dtlto` passes.

**Commit:** `feat(kvm): add guest worker DTLTO peer execution, vsock Link Leader bridge, and zero-slot parking`

---

## Phase 4: Host Vsock Client/Verifier, `vm_exec`/`runner` & Coordinator KVM Wiring

**Goal:** Implement the trusted host-side vsock DTLTO handler (`guest_client.rs`, `guest_verify.rs`, `vm_exec.rs`) enforcing all manifest/binding/flag/BLAKE3/ELF trust boundaries on the host, lift `kvm-microvm` DTLTO clamps gated strictly on `GuestCapabilities` in `runner.rs` and `coordinator/state.rs`, and wire both KVM Link Leader and KVM Peer Worker execution.

**Edit:**
- `src/worker/guest_client.rs`
- `src/worker/guest_verify.rs`
- `src/worker/vm_exec.rs`
- `src/worker/runner.rs`
- `src/coordinator/state.rs`
- `src/client/daemon.rs`

**Contracts:**

In `src/worker/guest_client.rs` & `src/worker/guest_verify.rs`:
1. **`HostGuestSlotBridge` (backward-compatible default methods so `tests/phase_b3b_guest_streaming_and_bitcode_e2e.rs` continues compiling cleanly!):**
   ```rust
   #[async_trait::async_trait]
   pub trait HostGuestSlotBridge: Send + Sync {
       async fn on_slots_released(&self, job_id: &str, released_slots: u32);
       async fn request_link_boost(&self, job_id: &str, desired_extra_slots: u32) -> u32;
       async fn on_park_dtlto(&self, _job_id: &str) -> bool { false }
       async fn on_resume_dtlto(&self, _job_id: &str, _desired_extra_slots: u32) -> u32 { 0 }
   }
   ```
2. **`HostGuestDtltoBridge` trait (split Phase-1/Phase-2 Coordinator RPCs preserving Phase-1 Cloud AC `hit_results` across `batch_mailboxes`):**
   ```rust
   #[async_trait::async_trait]
   pub trait HostGuestDtltoBridge: Send + Sync {
       /// Phase 1: register mailbox, send `ThinLtoBatchSubmit` to Coordinator, wait for
       /// `ThinLtoRequestBlobs` (retaining any Phase-1 Cloud AC hit `ThinLtoJobResult`s inside the
       /// active batch mailbox for `stream_batch_results`!). On rejected batch, cleans up mailbox.
       async fn submit_batch(
           &self,
           submit: crate::proto::ThinLtoBatchSubmit,
       ) -> Result<crate::proto::ThinLtoRequestBlobs, String>;

       /// Phase 2a: stream verified host-spilled missing blobs via `DtltoService/UploadTransientBlobs`.
       /// On error, cancels the batch and removes mailbox.
       async fn upload_missing_blobs(
           &self,
           batch_id: &str,
           parent_job_id: &str,
           missing_files: HashMap<String, crate::worker::executor::ConfinedHostFile>,
       ) -> Result<(), String>;

       /// Phase 2b: send `ThinLtoBatchInputsReady`, drain all `job_count` `ThinLtoJobResult`s
       /// (including preserved Phase-1 Cloud AC hits!), decompress inline `.o` or fetch CAS `.o`,
       /// and emit each resolved result on `result_tx` (or `Err(reason)` on late rejection/error).
       async fn run_batch_and_stream_results(
           &self,
           batch_id: &str,
           parent_job_id: &str,
           job_count: usize,
           result_tx: mpsc::Sender<HostResolvedDtltoResult>,
       ) -> Result<(), String>;

       /// Best-effort cancel of an active batch and mailbox cleanup on cancel/error/taint/drop.
       async fn cancel_batch(&self, batch_id: &str, parent_job_id: &str, reason: &str);
   }

   pub struct HostResolvedDtltoResult {
       pub batch_id: String,
       pub job_index: u32,
       pub compile_locally: bool,
       pub obj_digest: String,
       pub obj_bytes: Vec<u8>,
       pub error: String,
       pub from_cache: bool,
   }
   ```
   Add `pub dtlto_bridge: Option<Arc<dyn HostGuestDtltoBridge>>` to `RunRustcGuestHooks`.
3. **Host-enforced Phase B trust boundary in `guest_client.rs` + `guest_verify.rs`:**
   - **Gating:** Reject `req.dtlto_enabled` in `GuestDataClient::run_rustc_job` (`guest_client.rs:1304`, non-hooked variant); in `run_rustc_job_inner`, reject ANY `RustcDtlto*` frame when `!req.dtlto_enabled` (and `RustcSlotPark`/`RustcSlotResumeRequest` when `!req.enable_slot_control || !req.dtlto_enabled`) as `GuestProtocolViolation::Policy` (taint).
   - **Chunked `RustcDtltoBatchSubmitHeader`/`Chunk` assembly & trust validation:**
     - Cap `total_size_bytes <= crate::proto::MAX_GRPC_MESSAGE_BYTES` (taint on overflow/mismatch/interleaving with `has_active_transfer()`!).
     - Decode `ThinLtoBatchSubmit` (taint on prost decode error).
     - **Identity/target binding (taint on mismatch!):** Verify `submit.parent_job_id == req.job_id`, `submit.llvm_major == req.dtlto_llvm_major`, and `submit.target_triple == verify_spec.target_triple` — otherwise return `GuestProtocolViolation::Policy` (prevents a compromised guest from impersonating another tenant's `parent_job_id`!).
     - Enforce at most **1 active batch** at a time (and cap total batch submits per job, e.g. `<= 8`) — taint on violation.
     - Run `crate::dtlto_validate::validate_dtlto_batch_submit(&submit)`: on benign validation rejection (unsupported flag/bounds), reply `RustcDtltoRequestBlobs { batch_id, parent_job_id, rejected_reason }` **WITHOUT tainting the VM**!
   - **Async non-blocking Coordinator RPCs + drop cleanup:**
     - NEVER `.await` Coordinator RPCs (`submit_batch`, `upload_missing_blobs`, `run_batch_and_stream_results`) inline in `run_rustc_job_inner`'s `rx.recv()` loop! Spawn them as tracked background tasks (like `bitcode_result_guard` in `guest_client.rs:1386`) and poll their completions/channels inside the main `tokio::select!` so `RustcSlotPark`, `RustcSlotResumeRequest`, `RustcDtltoBatchCancel`, and `cancel_fut` NEVER deadlock!
     - Guarantee an active batch always calls `dtlto_bridge.cancel_batch(&batch_id, &req.job_id, ...)` + cleans up host `vm-staging` temp files on protocol violation, cancel, timeout, or `RustcJobDone` with an unfinished batch!
   - **Miss blob upload validation (`RustcDtltoBlobHeader`/`Chunk` + `RustcDtltoBatchInputsReady`):**
     - Require `batch_id` match active batch, `digest` present in Coordinator's `missing_digests` set (no unrequested or duplicate digests!), `total_size_bytes <= MAX_DTLTO_SINGLE_INPUT_BYTES`, and cumulative batch upload bytes `<= max_batch_upload_bytes` (e.g. `4 GiB`) — taint on violation.
     - Include active DTLTO manifest & blob transfers in `has_active_transfer()` (`guest_verify.rs:236`) so transfers cannot interleave with `RustcOutputHeader` or be left incomplete at `RustcJobDone`.
     - Recompute BLAKE3 while spilling to a confined host temp file under `vm-staging`, verifying exact byte count and `blake3 == header.digest` (taint on mismatch!).
     - On `RustcDtltoBatchInputsReady`: verify `batch_id` matches AND ALL `missing_digests` have been received (taint if missing!), then launch background `upload_missing_blobs` -> `run_batch_and_stream_results` forwarding each `HostResolvedDtltoResult` to the guest via `RustcDtltoResultHeader` + 512 KiB `RustcDtltoResultChunk`s!
   - **Slot Park/Resume state machine & rollback guards (`guest_client.rs`):**
     - Track `is_parked: bool` and `park_resume_cycles: u32` (capped e.g. `<= 16`) alongside `held_slots`.
     - Reject `RustcSlotRelease`, `RustcSlotBoostRequest`, or duplicate `RustcSlotPark` while `is_parked == true`; reject `RustcSlotResumeRequest` while `!is_parked` or `desired_extra_slots > MAX_ALLOWED_CPU_SLOTS_PER_JOB` (`GuestProtocolViolation::Policy`).
     - Await `slot_bridge.on_park_dtlto` / `slot_bridge.on_resume_dtlto` via `tokio::select!` with drop/rollback guards (like `BoostGrantRollbackGuard`) so `rx.recv()` and `cancel_fut` never stall; set `held_slots = 0, is_parked = true` on `parked == true` and `held_slots = granted, is_parked = false` on `granted > 0`.
   - **Telemetry & fallback verification (`HostOutputBlobReceiver::finish_and_verify_rustc` in `guest_verify.rs`):**
     - Add `pub fn set_transparent_dtlto(&mut self, enabled: bool)` on `HostOutputBlobReceiver` (mirroring `set_bitcode_shard` at `guest_verify.rs:224`, leaving `HostRustcVerifySpec` untouched!), called from `guest_client.rs` right beside `receiver.set_bitcode_shard(is_bitcode_shard)` (`guest_client.rs:1437`) with `req.thinlto_mode == ThinLtoMode::TransparentDtlto as i32`.
     - Inside `finish_and_verify_rustc`, clamp `dtlto_fallback` to `false` unless `self.transparent_dtlto == true`.
     - If `done.dtlto_telemetry` is `Some(mut t)`: reject `t.fallback_reason.len() > MAX_GUEST_ERROR_REASON_BYTES` as `GuestProtocolViolation::Policy`, scrub `t.fallback_reason = crate::telemetry::scrub_secrets_and_paths(&t.fallback_reason, &[], crate::telemetry::MAX_REASON_STR_BYTES)`, and zero untrusted `t.jobs = 0; t.hits = 0; t.misses = 0;` (Coordinator-authoritative!).
     - Pass verified `dtlto_fallback` and `dtlto_telemetry` into `ExecutionOutcome::Completed`.
4. **Host Peer Worker vsock client & verifier (`GuestDataClient::run_dtlto_backend_job` + `verify_guest_dtlto_backend_outcome`):**
   ```rust
   // In src/worker/guest_verify.rs:
   pub fn verify_guest_dtlto_backend_outcome(
       done: &crate::guest_proto::DtltoBackendJobDone,
       obj_bytes: Vec<u8>,
       target_triple: &str,
   ) -> Result<Result<crate::worker::bwrap::BwrapDtltoOutput, crate::worker::bwrap::BwrapDtltoError>, GuestProtocolViolation>

   // In src/worker/guest_client.rs:
   pub async fn run_dtlto_backend_job(
       &self,
       req: crate::guest_proto::RunDtltoBackendJobRequest,
       timeout: Duration,
       cancel: oneshot::Receiver<()>,
   ) -> Result<Result<crate::worker::bwrap::BwrapDtltoOutput, crate::worker::bwrap::BwrapDtltoError>, GuestProtocolViolation>
   ```
   - `verify_guest_dtlto_backend_outcome`:
     - Reject `!done.ok && (done.obj_raw_size > 0 || !done.obj_digest.is_empty() || !obj_bytes.is_empty())` and `done.ok && done.oom_killed` as `GuestProtocolViolation::Policy` (matching `verify_guest_bitcode_outcome` at `guest_verify.rs:1589`).
     - If `!done.ok`: reject `done.error.len() > MAX_GUEST_ERROR_REASON_BYTES` as `Policy`; if `done.oom_killed`, return `Ok(Err(BwrapDtltoError::OomKilled { limit_bytes: done.oom_limit_bytes, stderr: done.error.clone() }))` **WITHOUT tainting the VM**; if `done.error == "cancelled"`, return `Ok(Err(BwrapDtltoError::Cancelled))`; else return `Ok(Err(BwrapDtltoError::Failed(anyhow::anyhow!("{}", done.error))))`.
     - If `done.ok`: verify `1 <= obj_bytes.len() as u64 <= MAX_BITCODE_OBJECT_BYTES`, `obj_bytes.len() as u64 == done.obj_raw_size`, recomputed `blake3 == done.obj_digest`, and `crate::worker::clang::is_valid_object_for_target(&obj_bytes, target_triple)` (taint on any mismatch!), returning `Ok(Ok(BwrapDtltoOutput { obj_bytes, duration_ms: done.duration_ms }))`.

In `src/worker/vm_exec.rs`:
- Update `KvmRustcJobParams` (`vm_exec.rs:261`): add `pub thinlto_mode: i32`, `pub dtlto_enabled: bool`, `pub dtlto_llvm_major: u32`, `pub dtlto_bridge: Option<Arc<dyn HostGuestDtltoBridge>>`; forward into `RunRustcJobRequest` and `RunRustcGuestHooks` in `execute_rustc_job_in_vm` (`vm_exec.rs:453–491`).
- Update `KvmSlotBridge`:
  - `on_park_dtlto`: check `st.active`; send `SlotControlMsg::ParkDtlto`; if `true`, check `st.active` again, call `lease.park_cpu_slots().await`, and set `st.held_slots = 0` under `self.state` lock.
  - `on_resume_dtlto`: check `st.active`; cap `desired_extra` at `vm_vcpus.saturating_sub(1)` (matching `request_link_boost` at `vm_exec.rs:89–92`); send `SlotControlMsg::ResumeDtlto`; if `granted == 0`, return `0`; check `st.active` (if closed while awaiting, release all `granted` via `SlotControlMsg::Release(granted)` and return `0`); call `let vm_granted = lease.resume_cpu_slots(granted).await;`; if `vm_granted < granted`, IMMEDIATELY release surplus `granted - vm_granted` via `SlotControlMsg::Release(granted - vm_granted)` so permits NEVER leak; update `st.held_slots = vm_granted` and return `vm_granted`!
- Add `KvmDtltoBackendJobParams` and `execute_dtlto_backend_in_vm`:
  ```rust
  pub struct KvmDtltoBackendJobParams {
      pub task: crate::proto::ThinLtoBackendTask,
      pub tenant_id: String,
      pub host_cas: Arc<CasStore>,
      pub input_pins: Vec<PinGuard>,
      pub timeout: Duration,
  }

  pub async fn execute_dtlto_backend_in_vm(
      pool: &Arc<MicroVmPool>,
      params: KvmDtltoBackendJobParams,
      cancel: oneshot::Receiver<()>,
  ) -> Result<crate::worker::bwrap::BwrapDtltoOutput, crate::worker::bwrap::BwrapDtltoError>
  ```
  - Acquires a warm tenant VM lease via `pool.acquire_lease(&params.tenant_id, None, 1)` (no Rust toolchain EROFS needed for `clang-<major>`!).
  - Stages missing unique input digests (`primary_bc_digest`, `index_bc_digest`, `imports[*].digest`) into the tenant microVM's `/mnt/scratch/cas` via existing `data_client.stage_missing_inputs(...)` (reusing `QueryPresentBlobs` + `StageBlobHeader/Chunk` so shared hot imported `.bc` blobs stream over vsock at most ONCE per microVM!); on staging error or cancel, call `lease.mark_tainted_and_probe_oom().await` (for protocol violations) and `lease.finish().await` before returning.
  - Calls `data_client.run_dtlto_backend_job(...)`:
    - On `Ok(res)` -> call `lease.finish().await;` and return `res` cleanly (including non-tainting `OomKilled` and `Cancelled`!).
    - On `Err(violation)` -> call `let cgroup = lease.mark_tainted_and_probe_oom().await; lease.finish().await; let oom_killed = cgroup.as_ref().is_some_and(|st| st.oom_killed); let msg = format_guest_violation("DTLTO backend execution", &violation, cgroup);`; if `oom_killed` return `Err(BwrapDtltoError::OomKilled { limit_bytes: 0, stderr: msg })`, else return `Err(BwrapDtltoError::Failed(anyhow::anyhow!("{msg}")))`.

In `src/worker/runner.rs`:
- **Fix initialization order (`runner.rs:3783–3961, 5212`):**
  - At `runner.rs:3783`, compute `let allow_dtlto_leader_sandbox = allow_sysroot_lld && (matches!(resolved_sandbox_mode, WorkerSandboxMode::LinuxNs { .. }) || is_microvm);` (used at line `3864` so KVM toolchains are NOT prematurely wiped before `kvm_ctx` is initialized!).
  - After `kvm_ctx` is initialized (`runner.rs:3961`), compute `let allow_dtlto_leader = allow_dtlto_leader_sandbox && kvm_ctx.as_ref().is_none_or(|k| k.guest_caps.supports_dtlto_leader);` (used for `aggregate_toolchain_infos` and auto-install at `runner.rs:5212`).
- Update `apply_guest_capabilities_to_toolchain` (`runner.rs:3406`) to set `tc.info.supports_dtlto_leader = has_bundled_gnu_lld && tc.info.supports_dtlto_leader && caps.supports_dtlto_leader;` (updating the unit test at `runner.rs:18150–18226` to verify `false` for legacy guest caps AND `true` when `caps.supports_dtlto_leader == true`!).
- Update `find_matching_toolchain_inner` (`runner.rs:8901`): allow `is_microvm` when `require_dtlto_leader` is true (gated on `tc.info.supports_dtlto_leader && tc.info.supports_bundled_rust_lld`).
- Gate `WorkerRegister.dtlto_clang_backends` in `kvm-microvm` mode on `kvm.guest_caps.supports_dtlto_peer` (empty if legacy guest rootfs!).
- **Wire KVM Link Leader in `execute_job` (`runner.rs:8522–8605`):**
  - Implement `HostGuestDtltoBridge` on `GrpcDtltoHostBridge` (splitting Phase 1 `submit_batch` + Phase 2 `upload_missing_blobs` + `run_batch_and_stream_results` while preserving Phase-1 Cloud AC `hit_results` inside `active_rxs`!).
  - When `kvm_ctx.is_some()`: arm KVM DTLTO (`kvm_dtlto_enabled = true`, `kvm_dtlto_bridge = Some(bridge)`) iff `kvm.guest_caps.supports_dtlto_leader && link_mode == LinkMode::ClientVirtualSysroot && (requires_bundled_rust_lld || is_transparent_dtlto) && matched_supports_dtlto_leader && SUPPORTED_DTLTO_TARGETS.contains(&req.target_triple.as_str()) && rustdoc_test.is_none() && !is_sharded && parsed_llvm_major >= 22 && dtlto_client.is_some()`.
  - Pass `thinlto_mode: req.thinlto_mode`, `dtlto_enabled: kvm_dtlto_enabled`, `dtlto_llvm_major: parsed_llvm_major`, `dtlto_bridge: kvm_dtlto_bridge` into `KvmRustcJobParams`, and enforce M4's fail-closed `dtlto_fallback: dtlto_fallback || (is_transparent_dtlto && !kvm_dtlto_enabled)` on `JobCompleted`!
- **Wire KVM Peer Worker in `run_dtlto_backend_task` (`runner.rs:5486, 6938–7275`):**
  - Pass `kvm_ctx: Option<Arc<KvmRuntimeContext>>` into `run_dtlto_backend_task` (updating caller at `runner.rs:5486` and 3 unit-test call sites at `runner.rs:18403, 18440, 18476`).
  - Place the `if let Some(ref kvm) = kvm_ctx` branch **BEFORE** `match &sandbox_mode` (`runner.rs:6992`) and `discovered_dtlto_clangs.iter().find(...)` (`runner.rs:7014`): validate `kvm.guest_caps.supports_dtlto_peer` and `kvm.guest_caps.dtlto_clang_backends`, validate `task.tenant_id` non-empty, pull unique input digests into host CAS via `pull_digests_into_cas_singleflight` holding `pins`, call `vm_exec::execute_dtlto_backend_in_vm(&kvm.pool, KvmDtltoBackendJobParams { .. }, cancel_rx)`, and then flow into the shared compression + CAS upload + `ThinLtoBackendDone` tail (`runner.rs:7210–7275`)!

In `src/coordinator/state.rs` & `src/client/daemon.rs`:
- Update `clamp_toolchains_for_sandbox` (`state.rs:685–693`) to set `let allow_dtlto_leader = sandbox_mode == crate::config::SANDBOX_MODE_LINUX_NS || sandbox_mode == crate::config::SANDBOX_MODE_KVM_MICROVM;` (updating unit test `clamp_toolchains_for_sandbox_clamps_dtlto_leader_and_bundled_lld` at `state.rs:22964–23010` to assert `kvm-microvm` preserves `true` when advertised and `false` when not advertised, while `"none"` remains clamped to `false`!).
- Update `worker_compatible_for_dtlto`, `worker_matches_spec` (and `worker_supports_parallel_frontend`), `worker_eligible_for_auto_install*`, and `cluster_status_for_principal` (`dtlto_clang_backends` anonymized multi-tenant filter) to allow `w.sandbox_mode == SANDBOX_MODE_LINUX_NS || w.sandbox_mode == SANDBOX_MODE_KVM_MICROVM` (with `require_microvm` isolation still enforced by `worker_matches_access`).
- In `src/client/daemon.rs`: update `ClusterCapabilities::from_status` (`dtlto_peer_targets` filter) and `ClusterHostSnapshot::best_eligible_worker_speed` (`require_dtlto_leader` filter) to allow `w.sandbox_mode.is_empty() || w.sandbox_mode == crate::config::SANDBOX_MODE_LINUX_NS || w.sandbox_mode == crate::config::SANDBOX_MODE_KVM_MICROVM` so clients recognize `kvm-microvm` DTLTO leaders and peers alongside `linux-ns` (while continuing to reject `"none"`-sandbox workers!).

**Steps:**
1. Update `src/worker/guest_verify.rs` and `src/worker/guest_client.rs` with `HostGuestSlotBridge` defaults, `HostGuestDtltoBridge`, chunked manifest/blob/result trust-boundary enforcement, non-blocking background Coordinator RPCs, slot park/resume rollback guards, and `run_dtlto_backend_job` / `verify_guest_dtlto_backend_outcome`.
2. Update `src/worker/vm_exec.rs` (`KvmSlotBridge` park/resume + surplus-permit release, `KvmRustcJobParams`, `KvmDtltoBackendJobParams`, `execute_dtlto_backend_in_vm`).
3. Update `src/worker/runner.rs` (init-order fix, `apply_guest_capabilities_to_toolchain`, `find_matching_toolchain_inner`, KVM Link Leader `execute_job`, KVM Peer `run_dtlto_backend_task`).
4. Update `src/coordinator/state.rs` (`clamp_toolchains_for_sandbox`, `worker_compatible_for_dtlto`, `worker_matches_spec`, `worker_eligible_for_auto_install*`, and unit tests) and `src/client/daemon.rs` (`ClusterCapabilities::from_status` `dtlto_peer_targets` and `ClusterHostSnapshot::best_eligible_worker_speed` `kvm-microvm` support).

**Tests:**
- `worker::guest_verify::tests::verify_guest_dtlto_backend_outcome_handles_ok_oom_cancel_and_rejects_bad_elf`: verifies valid ELF passes, `oom_killed: true` returns `Ok(Err(OomKilled))` (non-tainting), `cancelled` returns `Ok(Err(Cancelled))`, and digest mismatch / non-ELF returns `Err(GuestProtocolViolation)`.
- `worker::runner::tests::apply_guest_capabilities_gates_dtlto_leader_on_guest_caps`: verifies legacy `supports_dtlto_leader = false` clamps off while `true` preserves `supports_dtlto_leader = true`.
- `coordinator::state::tests::clamp_toolchains_for_sandbox_clamps_dtlto_leader_and_bundled_lld`: verifies `linux-ns` and `kvm-microvm` preserve advertised `supports_dtlto_leader`, while `"none"` clamps it to `false`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- worker::guest_verify::tests::verify_guest_dtlto worker::runner::tests::apply_guest_capabilities coordinator::state::tests::clamp_toolchains_for_sandbox` passes.

**Commit:** `feat(kvm): wire host KVM DTLTO vsock bridge, trust-boundary verifier, runner, and Coordinator routing`

---

## Phase 5: Milestone 5 KVM DTLTO End-to-End Integration Tests

**Goal:** Prove KVM DTLTO Link Leader + Peer Worker end-to-end over UDS-bridged host<->guest vsock transport (zero `/dev/kvm` hardware requirement so tests run cleanly on every Linux host and CI).

**Edit:**
- `tests/m5_kvm_dtlto_e2e.rs` (new file)

**Steps:**
1. Gate with `#![cfg(target_os = "linux")]` (matching `tests/phase_b4b_vm_pool_and_kvm_e2e.rs:1`).
2. Exercise real `GuestDataClient` ↔ real `run_guest_worker_server` over UDS (plus a UDS mock peer for deterministic non-tainting `oom_killed: true` verification where CI hosts lack delegated cgroup v2 OOM triggers) and real Coordinator routing / `MicroVmPool` zero-slot parking.

**Tests:**
- `m5_kvm_peer_deduplicates_imports_via_guest_scratch_cas_and_reports_oom_without_tainting`:
  1. Runs real `GuestDataClient` ↔ real `run_guest_worker_server` over UDS, stages 2 tasks sharing imported `.bc` blobs, asserts `QueryPresentBlobs` deduplicates shared `.bc` blobs so the second task sends 0 duplicate `StageBlob` frames, and verifies valid ELF `.o` return when host has `bwrap` + `clang-22+`.
  2. Runs `GuestDataClient::run_dtlto_backend_job` against a UDS mock peer returning `DtltoBackendJobDone { ok: false, oom_killed: true, oom_limit_bytes: ..., .. }`, asserting `Err(BwrapDtltoError::OomKilled { .. })`, `!client.is_tainted()`, and a subsequent RPC succeeding on the exact same connection!
- `m5_kvm_link_leader_vsock_bridge_enforces_trust_boundary_parks_zero_slots_and_skips_hit_uploads`: runs real `GuestDataClient` ↔ guest worker + real Coordinator with `max_concurrent_jobs = 1`, verifies host rejects tampered `parent_job_id` as `GuestProtocolViolation` and rejects invalid flags cleanly without tainting, verifies Phase-1 Cloud AC hits stream 0 `.bc` bytes over vsock, verifies zero-slot parking frees `MicroVmPool` slots for same-tenant reuse, and verifies `dtlto_fallback` & scrubbed `dtlto_telemetry` propagate cleanly.
- `m5_legacy_guest_capabilities_clamps_dtlto_leader_and_peer_off`: verifies a guest reporting `supports_dtlto_leader = false, supports_dtlto_peer = false` clamps both `supports_dtlto_leader` and `dtlto_clang_backends` off cleanly on host worker registration while updated capabilities advertise both.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --test m5_kvm_dtlto_e2e -- --nocapture` passes.
- Full unit test suite `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib` passes.

**Commit:** `test(kvm): add Milestone 5 KVM Distributed ThinLTO end-to-end tests`
