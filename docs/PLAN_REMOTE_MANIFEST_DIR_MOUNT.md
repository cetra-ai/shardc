# Plan: Remote Compilation with Read-Only Bind-Mounted `CARGO_MANIFEST_DIR`

## Summary

Compile workspace crates (`.rlib`, `bin`, and `--test`) that read compile-time `env!("CARGO_MANIFEST_DIR")` or `env!("CARGO_MANIFEST_PATH")` **remotely** on `linux-ns` (`bwrap`) workers by preserving the client's real `CARGO_MANIFEST_DIR` / `CARGO_MANIFEST_PATH` in `ExecuteRequest.normalized_env` and adding a validated read-only `--ro-bind <job_dir>/src <CARGO_MANIFEST_DIR>` inside the worker's `bwrap` sandbox. Crates.io/git dependencies and workspace crates that do not read `CARGO_MANIFEST_DIR` / `CARGO_MANIFEST_PATH` continue using canonical `/__shardc__/src` for full cross-user and cross-worktree Action Cache sharing. Clusters without a mount-capable `linux-ns` worker (or checkouts whose path collides with reserved/toolchain mounts) fall back cleanly to existing local compilation behavior.

## Prerequisites

- Base branch: `main` (`b7ddc8b` or later) in `/home/sebastien/travaux/many-rusts`.
- All Rust compilation and tests run on `big-server-vm` (which has Linux `bwrap` installed and `CARGO_TARGET_DIR=/home/sebastien/mr-m8a/target` under `flock /tmp/mr-big-build.lock`), never locally on `ragnarok`.

## Read First

- `proto/shardc.proto` (`WorkerSummary` lines 178-191, `ExecuteRequest` lines 246-278, `WorkerRegister` lines 397-413)
- `src/action_key.rs` (`compute_action_key` lines 138-205, request capability helpers)
- `src/coordinator/validate.rs` (`validate_execute_request_args_and_env` lines 70-83, `validate_normalized_env` lines 775-799)
- `src/coordinator/state.rs` (`WorkerSessionEntry` lines 501-525, `QueuedWaiter` lines 642-663, `insert_queue_waiter_locked` lines 1161-1215, `register_worker_for_principal` lines 1268-1405, `try_assign_job_for_waiter_with_access` lines 1755-1881, `try_assign_sharded_job_with_access` lines 2152-2200, `try_assign_client_shards_with_access` lines 2282-2336, `try_assign_bitcode_shard0_with_access` lines 2405-2480, `cluster_status_filtered` lines 2890-2916, `cluster_status_for_principal` lines 3015-3085, `worker_matches_spec` lines 4194-4263, `matches_requirements` lines 4336-4363, `waiter_matches_worker` lines 4373-4396)
- `src/client/daemon.rs` (`DaemonResponse::TreeBundleWorker` lines 642-652, `ClusterCapabilities` lines 959-992, `ClusterHostSnapshot::best_eligible_worker_speed` lines 1058-1138, `HasTreeBundleWorker` handler lines 4429-4446, `UnavailableReason` handler lines 6451-6461, `DaemonClient::cluster_capabilities` lines 9609-9645)
- `src/worker/bwrap.rs` (`BwrapMountSpec` lines 16-30, `seed_base_mounted_ro` / `maybe_mount_ro_dir` lines 153-183, `build_bwrap_rustc_command` lines 586-727, tests lines 833-950)
- `src/worker/executor.rs` (`bwrap` command construction lines 1836-1935)
- `src/worker/runner.rs` (`is_linux_ns` line 1804, `WorkerRegister` lines 2064-2082, `run_assigned_job` lines 3603-3665)
- `src/client/env.rs` (`EnvDiscoveryOptions` lines 975-982, `collect_normalized_env_with_options` lines 1032-1148, `detect_direct_manifest_env_macro_key` lines 795-807)
- `src/client/wrap.rs` (`MaterializeError` lines 122-127, classification handling lines 1263-1426, remote link & daemon caps lines 1793-1895, daemon path lines 1930-2110 & 2310-2824, `try_finalize_remote` lines 4045-4165, `run_shardable_local_link` line 5329, direct path lines 2826-2965 & 6340-6775, `materialize_remote_outputs` lines 7145-7215)
- `src/client/hydrate.rs` (`format_hydration_reason` lines 81-108)
- `tests/test_manifest_env_e2e.rs` and `tests/hydration_why_e2e.rs`

## What It Is, and What It Is Not

**What works when done:**
- Workspace crates of any kind (`.rlib` dev-dep helpers like `test-utils`, `bin` crates like `xtask`, and `--test` targets like `load-cargo` / `project-model`) that read `env!("CARGO_MANIFEST_DIR")` or `env!("CARGO_MANIFEST_PATH")` — either directly or via an external macro — compile and remote-link on `linux-ns` (`bwrap`) workers with the user's real checkout path, **without** hydrating BwoB `.rlib` stubs onto disk.
- Both `env!("CARGO_MANIFEST_DIR")` runtime paths (e.g., `test_utils::project_root()`) and compile-time file reads (e.g., `include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data.txt"))`) work inside the `bwrap` sandbox.
- `file!()` and diagnostics continue using workspace-relative `--remap-path-prefix /__shardc__/src=<rel>` (`expect-test` parity preserved).
- Action Keys for real-manifest-mounted crates are automatically scoped per checkout path (via `normalized_env`), while crates.io/git deps and ~95%+ of workspace crates remain canonical at `/__shardc__/src` for full cross-user cache sharing.
- Macro-hidden workspace crates pay at most one reactive remote retry on the first build and are remembered in the daemon's `learned_keys` for subsequent builds.
- Compile-time parent-directory escapes (`include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../outside.txt"))`), workers without `linux-ns` / `supports_manifest_dir_mount`, and colliding checkout paths all fall back cleanly to local `rustc`.

**Out of scope:**
- Staging parent/sibling workspace files outside `manifest_dir` into the sandbox for compile-time `../../` `include_str!` (those rare cases transparently fall back locally via `compile_error_local_fallback`).
- Supporting real manifest-dir mounts on non-`linux-ns` workers (macOS / `sandbox_mode = "none"`) or CGU plugin sharding (which is already disabled under `linux-ns`).
- Rewriting user-supplied `--remap-path-prefix` for `include!(concat!(env!("CARGO_MANIFEST_DIR"), ...))`.

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D1 | **User decision:** Implement Option 1 — remote compilation with real `CARGO_MANIFEST_DIR` mounted read-only inside `bwrap` for workspace crates that read `CARGO_MANIFEST_DIR` / `CARGO_MANIFEST_PATH`. |
| D2 | **Zero new `ExecuteRequest` fields:** `CARGO_MANIFEST_DIR` in `normalized_env` (when non-empty and `!= "/__shardc__/src"`) is the single source of truth for requesting a real manifest-dir bind mount. This avoids mismatched env vs. mount paths, avoids touching 77 `ExecuteRequest` literals, and automatically hashes the real path into `ActionKey`. |
| D3 | **Explicit worker capability flag (`supports_manifest_dir_mount`)** in `WorkerRegister` (field 15) and `WorkerSummary` (field 13), rather than inferring from `sandbox_mode == "linux-ns"` alone, for rolling-upgrade safety against older `linux-ns` workers. Coordinator clamps it to `reg.supports_manifest_dir_mount && sandbox_mode == SANDBOX_MODE_LINUX_NS`. |
| D4 | **Preserve existing non-ns behavior:** When no worker advertises `supports_manifest_dir_mount` (e.g., `sandbox_mode = "none"` clusters, `tests/test_manifest_env_e2e.rs`, `tests/hydration_why_e2e.rs`), `--test` crates reading `CARGO_MANIFEST_DIR` / `CARGO_MANIFEST_PATH` fall back locally (`test_manifest_env_dep:*`), while non-test `.rlib` crates continue compiling remotely at `/__shardc__/src`. |
| D5 | **`/tmp/<subpath>` allowed as mount target, `/tmp` itself rejected:** `bwrap` already mounts a fresh `--tmpfs /tmp` before job mounts, so bind-mounting `<job_dir>/src` onto `/tmp/<subpath>` works safely for `TempDir`-based E2E tests and CI runners, provided it does not overlap any RO-mounted worker toolchain directory in `mounted_ro`. |

## Versions

No new crate dependencies.

## Dependency Graph

```text
Phase 1 (Proto, Validation, Coordinator Scheduling, Daemon Capabilities)
   │
   ▼
Phase 2 (Worker bwrap Bind Mount & Capability Advertisement)
   │
   ▼
Phase 3 (Client Remote Real-CARGO_MANIFEST_DIR & Reactive Remote Retry)
   │
   ▼
Phase 4 (End-to-End linux-ns + BwoB Verification Suite)
```

Phases are sequential (each phase builds directly on the prior phase's compiled contracts).

---

## Phase 1: Proto Capability, Shared Validation, Coordinator Scheduling & Daemon Capabilities

**Goal:** Add the `supports_manifest_dir_mount` worker capability to proto, validate non-canonical `CARGO_MANIFEST_DIR` paths in Coordinator/Worker request validation, enforce mount capability in all Coordinator scheduler paths, and plumb `has_manifest_dir_mount_worker` into `ClusterCapabilities` and daemon IPC.

**Edit:**
- `proto/shardc.proto`
- `src/action_key.rs`
- `src/coordinator/validate.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/client/daemon.rs`
- `src/client/cargo_cmd.rs`
- `src/client/wrap.rs`
- `src/worker/runner.rs`
- `tests/m11_prewarm_and_cross_glibc_e2e.rs`
- `tests/m9b1_worker_sandbox_and_validation_e2e.rs`

**Contracts:**

1. `proto/shardc.proto`:
   - Add `bool supports_manifest_dir_mount = 13;` to `message WorkerSummary`.
   - Add `bool supports_manifest_dir_mount = 15;` to `message WorkerRegister`.

2. `src/action_key.rs`:
   ```rust
   pub const CANONICAL_SRC_DIR: &str = "/__shardc__/src";

   /// Returns the requested real `CARGO_MANIFEST_DIR` bind-mount path when
   /// `normalized_env` specifies a non-empty `CARGO_MANIFEST_DIR` other than
   /// `/__shardc__/src`.
   pub fn requested_manifest_dir_mount_from_env(env: &[crate::proto::EnvVar]) -> Option<&str> {
       env.iter()
           .find(|e| e.key == "CARGO_MANIFEST_DIR")
           .map(|e| e.value.as_str())
           .filter(|v| !v.is_empty() && *v != CANONICAL_SRC_DIR)
   }

   /// Convenience wrapper over `ExecuteRequest.normalized_env`.
   pub fn requested_manifest_dir_mount(req: &ExecuteRequest) -> Option<&str> {
       requested_manifest_dir_mount_from_env(&req.normalized_env)
   }
   ```

3. `src/coordinator/validate.rs`:
   ```rust
   const MAX_MANIFEST_DIR_MOUNT_LEN: usize = 4096;

   /// System, kernel, and canonical sandbox prefixes that a client-requested
   /// real `CARGO_MANIFEST_DIR` bind mount must never equal, reside under, or
   /// be an ancestor of.
   /// Note: `/tmp` itself is forbidden, while descendants like `/tmp/ws/crate`
   /// are permitted (the worker's `bwrap` mounts a fresh `--tmpfs /tmp` first
   /// and additionally rejects overlaps with any RO-mounted toolchain dir).
   const RESERVED_MANIFEST_MOUNT_PREFIXES: &[&str] = &[
       "/__shardc__",
       "/usr",
       "/lib",
       "/lib64",
       "/lib32",
       "/bin",
       "/sbin",
       "/etc",
       "/proc",
       "/dev",
       "/sys",
       "/run",
   ];

   /// Validates a client-requested real `CARGO_MANIFEST_DIR` bind-mount path
   /// for safety and normalization. Reused by client, coordinator, and worker.
   pub fn validate_real_manifest_dir_mount_path(path: &str) -> Result<(), String> {
       if path.is_empty() || path.len() > MAX_MANIFEST_DIR_MOUNT_LEN {
           return Err(format!(
               "invalid CARGO_MANIFEST_DIR mount length: {}",
               path.len()
           ));
       }
       if has_forbidden_control_chars(path) || path.contains('\\') {
           return Err("CARGO_MANIFEST_DIR mount path contains forbidden characters".to_string());
       }
       if !path.starts_with('/') || path.ends_with('/') {
           return Err(format!(
               "CARGO_MANIFEST_DIR mount path must be absolute without trailing slash: {path:?}"
           ));
       }
       for comp in path[1..].split('/') {
           if comp.is_empty() || comp == "." || comp == ".." {
               return Err(format!(
                   "CARGO_MANIFEST_DIR mount path must be lexically normalized: {path:?}"
               ));
           }
       }
       if path == "/tmp" {
           return Err("CARGO_MANIFEST_DIR mount path must not be /tmp".to_string());
       }
       for reserved in RESERVED_MANIFEST_MOUNT_PREFIXES {
           let under_reserved = path == *reserved
               || path
                   .strip_prefix(reserved)
                   .is_some_and(|rest| rest.starts_with('/'));
           let ancestor_of_reserved = reserved
               .strip_prefix(path)
               .is_some_and(|rest| rest.starts_with('/'));
           if under_reserved || ancestor_of_reserved {
               return Err(format!(
                   "CARGO_MANIFEST_DIR mount path overlaps reserved prefix {reserved}: {path:?}"
               ));
           }
       }
       Ok(())
   }
   ```

4. `src/client/daemon.rs`:
   - Add `pub has_manifest_dir_mount_worker: bool` to `ClusterCapabilities`.
   - Add `#[serde(default)] has_manifest_dir_mount_worker: bool` to `DaemonResponse::TreeBundleWorker`.

**Steps:**
1. Update `proto/shardc.proto` (`WorkerSummary` field 13, `WorkerRegister` field 15).
2. Add `CANONICAL_SRC_DIR`, `requested_manifest_dir_mount_from_env`, and `requested_manifest_dir_mount` to `src/action_key.rs`.
3. Add `validate_real_manifest_dir_mount_path` to `src/coordinator/validate.rs`. In `validate_normalized_env`, track `seen_manifest_dir: bool`:
   - If `key == "CARGO_MANIFEST_DIR"`: reject duplicates (`"duplicate CARGO_MANIFEST_DIR env var"`), and if `!value.is_empty() && value != crate::action_key::CANONICAL_SRC_DIR`, call `validate_real_manifest_dir_mount_path(value)?`.
4. Update `src/coordinator/state.rs`:
   - Import `requested_manifest_dir_mount` from `crate::action_key`.
   - Add `supports_manifest_dir_mount: bool` to `WorkerSessionEntry`. In `register_worker_for_principal`, compute `let supports_manifest_dir_mount = reg.supports_manifest_dir_mount && sandbox_mode == SANDBOX_MODE_LINUX_NS;` **before** moving `sandbox_mode` into `WorkerSessionEntry` (`state.rs:1373`), then store `supports_manifest_dir_mount`. Also update the exhaustive `WorkerSessionEntry` test literal at `src/coordinator/state.rs:6265`.
   - Add `requires_manifest_dir_mount: bool` field to `QueuedWaiter` and parameter to `worker_matches_spec`; in `waiter_matches_worker` (signature unchanged), forward `waiter.requires_manifest_dir_mount` into `worker_matches_spec`.
   - In `worker_matches_spec`: `if requires_manifest_dir_mount && !worker.supports_manifest_dir_mount { return false; }`.
   - In `matches_requirements`: compute `let requires_manifest_dir_mount = requested_manifest_dir_mount(req).is_some();` and pass it to `worker_matches_spec`.
   - In `insert_queue_waiter_locked`: compute `requires_manifest_dir_mount = requested_manifest_dir_mount(req).is_some()` and store on `QueuedWaiter`.
   - In `try_assign_job_for_waiter_with_access`: compute `requires_manifest_dir_mount = requested_manifest_dir_mount(req).is_some()`; in the `auto_install_targets` loop, `if requires_manifest_dir_mount && !w.supports_manifest_dir_mount { continue; }`.
   - In `try_assign_bitcode_shard0_with_access`: compute `requires_manifest_dir_mount = requested_manifest_dir_mount(req).is_some()` and pass it to `worker_matches_spec` (bitcode CGU workers in `worker_matches_bitcode_cgu` do NOT need `supports_manifest_dir_mount`).
   - Note: `try_assign_sharded_job_with_access` and `try_assign_client_shards_with_access` both go through `matches_requirements`, so they inherit the check automatically.
   - In `cluster_status_filtered`: set `supports_manifest_dir_mount: w.supports_manifest_dir_mount` on `WorkerSummary`.
   - In `cluster_status_for_principal`: extend `GroupKey` to `(Vec<CanonicalToolchainKey>, Option<(u32, u32)>, bool, bool, bool)` including `w.supports_manifest_dir_mount`, and populate `supports_manifest_dir_mount` on grouped `WorkerSummary`.
5. Update `src/client/daemon.rs`:
   - Add `pub has_manifest_dir_mount_worker: bool` to `ClusterCapabilities` and populate it in `ClusterCapabilities::from_status` via `status.workers.iter().any(|w| w.supports_manifest_dir_mount)`.
   - Add `#[serde(default)] has_manifest_dir_mount_worker: bool` to `DaemonResponse::TreeBundleWorker`, populate in `HasTreeBundleWorker` handler and unpack in `DaemonClient::cluster_capabilities`.
   - In `ClusterHostSnapshot::best_eligible_worker_speed`: compute `let requires_manifest_dir_mount = crate::action_key::requested_manifest_dir_mount(req).is_some();` and reject workers with `if requires_manifest_dir_mount && !w.supports_manifest_dir_mount { return false; }`.
   - In the `ExecuteEvent::UnavailableReason` handler (`src/client/daemon.rs:6451-6455`), guard `retry_without_tree_bundles` with `&& crate::action_key::requested_manifest_dir_mount(&req).is_none()` so a manifest-mount unavailability does not trigger a wasted tree-bundle-less retry.
6. Update `src/worker/runner.rs` `WorkerRegister` literal to set `supports_manifest_dir_mount: false` for now (Phase 2 flips it to `is_linux_ns` once `bwrap` implements the mount).
7. Update all exhaustive `WorkerRegister`, `WorkerSummary`, and `ClusterCapabilities` struct literals in `src/coordinator/state.rs`, `src/coordinator/service.rs`, `src/client/daemon.rs`, `src/client/cargo_cmd.rs`, `src/client/wrap.rs`, `tests/m11_prewarm_and_cross_glibc_e2e.rs`, and `tests/m9b1_worker_sandbox_and_validation_e2e.rs` (`supports_manifest_dir_mount: false` / `has_manifest_dir_mount_worker: false` in existing tests unless testing the new capability).

**Tests:**
- `src/coordinator/validate.rs`:
  - `validate_real_manifest_dir_mount_path_accepts_valid_home_and_tmp_subpaths` (`/home/user/repo/crates/foo`, `/Users/alice/ws`, `/tmp/shardc-test/crate`)
  - `validate_real_manifest_dir_mount_path_rejects_reserved_malformed_and_root_tmp` (`""`, `"/"`, `"/tmp"`, `"relative/path"`, `"/home/a/"`, `"/home/a//b"`, `"/home/a/./b"`, `"/home/a/../b"`, `"/usr/local/src"`, `"/__shardc__/src"`, `"/etc/foo"`, `"/proc/self"`, `"/dev/shm"`, `"/home/a\\b"`, `"/home/a\nb"`)
  - `validate_normalized_env_allows_canonical_and_valid_real_manifest_dir_and_rejects_duplicates_and_reserved`
- `src/coordinator/state.rs`:
  - `register_worker_clamps_supports_manifest_dir_mount_to_linux_ns` (registering `supports_manifest_dir_mount: true` with `sandbox_mode: "none"` stores `false` and exposes `false` in `ClusterStatus`)
  - `scheduler_routes_real_manifest_dir_request_only_to_mount_capable_worker` (covers `try_assign_job_for_waiter_with_access`, `auto_install_targets`, `QueuedWaiter` wake, and `cluster_status_for_principal` grouping)
- `src/client/daemon.rs`:
  - `cluster_capabilities_and_best_speed_respect_supports_manifest_dir_mount`

**Done when (run on `big-server-vm`):**
- `cargo test --lib coordinator::validate coordinator::state client::daemon action_key`
- `cargo test --no-run --tests` (confirms all integration test binaries compile with updated proto structs)
- `cargo clippy --lib --bins --tests -- -D warnings`

**Commit:** `feat(proto,coordinator): add supports_manifest_dir_mount capability, validation, and scheduling`

---

## Phase 2: Worker `bwrap` Read-Only Manifest-Dir Bind Mount & Advertisement

**Goal:** Teach `bwrap` and `LocalProcessExecutor` to bind-mount `<job_dir>/src` read-only at a validated real `CARGO_MANIFEST_DIR` path inside the sandbox, fail closed on non-`linux-ns` workers or toolchain-path collisions, and advertise `supports_manifest_dir_mount: is_linux_ns` in `WorkerRegister`.

**Edit:**
- `src/worker/bwrap.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`

**Contracts:**

1. `src/worker/bwrap.rs`:
   - Add `pub real_manifest_dir_mount: Option<&'a str>` to `BwrapMountSpec<'a>` (under `pub struct BwrapMountSpec<'a>` at top of file, which is compiled on all platforms).
   - Add helper in `mod imp` (`#[cfg(target_os = "linux")]`):
     ```rust
     fn path_overlaps_any(candidate: &Path, existing: &[PathBuf]) -> Option<&Path> {
         existing
             .iter()
             .find(|root| candidate.starts_with(root) || root.starts_with(candidate))
             .map(PathBuf::as_path)
     }
     ```
   - In `build_bwrap_rustc_command(spec)` — **after** `mounted_ro` is populated with base system mounts + `rustc_sysroot` + `rustc_bin` parents + `lld_bin` parents AND after `/__shardc__/{src,out,deps,native,sysroot,emit,tmp,ctl}` mounts (right before `--chdir`):
     ```rust
     if let Some(mount_path_str) = spec.real_manifest_dir_mount {
         crate::coordinator::validate::validate_real_manifest_dir_mount_path(mount_path_str)
             .map_err(|e| anyhow::anyhow!("invalid real_manifest_dir_mount: {e}"))?;
         let mount_path = Path::new(mount_path_str);
         if let Some(conflict) = path_overlaps_any(mount_path, &mounted_ro) {
             anyhow::bail!(
                 "real manifest dir mount {} overlaps worker read-only mount {}",
                 mount_path.display(),
                 conflict.display()
             );
         }
         args.push(OsString::from("--ro-bind"));
         args.push(spec.job_dir.join("src").into_os_string());
         args.push(OsString::from(mount_path_str));
     }
     ```
   - Also check `mounted_ro` includes `spec.lld_driver_host_exe`? No, `lld_driver_host_exe` is mounted at `/__shardc__/bin/shardc-lld-driver` (already protected by `/__shardc__` reserved prefix). And `bc_objs` / `bc_lld.sock` are mounted under `/__shardc__/...` (also already protected).
   - Keep `in_sandbox_cwd = "/__shardc__/src"` and `in_sandbox_args` unchanged so `file!()` stays workspace-relative via `--remap-path-prefix /__shardc__/src=<rel>`.

2. `src/worker/executor.rs`:
   - Compute `let real_manifest_dir_mount = crate::action_key::requested_manifest_dir_mount_from_env(&ctx.normalized_env);` right before `let mut cmd = if let Some((bwrap_bin, max_job_fsize_bytes)) = bwrap_cfg { ... }`.
   - In the `Some((bwrap_bin, max_job_fsize_bytes))` branch: pass `real_manifest_dir_mount` on `BwrapMountSpec`.
   - In the `else` (`WorkerSandboxMode::None`) branch:
     ```rust
     if real_manifest_dir_mount.is_some() {
         return ExecutionOutcome::ExecutionError(
             "real manifest dir mount requires linux-ns sandbox mode".to_string(),
         );
     }
     ```

3. `src/worker/runner.rs`:
   - In `WorkerRegister` (`line ~2080`): set `supports_manifest_dir_mount: is_linux_ns` (`is_linux_ns` is already computed at `line 1804` and in scope).
   - In `run_assigned_job` (`line 3603`, right after `validate_execute_request_args_and_env(&req)` at `line 3633`):
     ```rust
     if !is_linux_ns && crate::action_key::requested_manifest_dir_mount(&req).is_some() {
         remove_cancel(&active_cancels, &job_id);
         send_job_error(
             &out_tx,
             job_id,
             "real manifest dir mount requires linux-ns sandbox mode".to_string(),
         )
         .await;
         return;
     }
     ```

**Steps:**
1. Update `BwrapMountSpec` and `build_bwrap_rustc_command` in `src/worker/bwrap.rs` (including any test `BwrapMountSpec` constructors in `bwrap.rs`).
2. Update `src/worker/executor.rs` to extract `real_manifest_dir_mount`, pass it into `BwrapMountSpec`, and fail closed in `WorkerSandboxMode::None`.
3. Update `src/worker/runner.rs` to advertise `supports_manifest_dir_mount: is_linux_ns` and fail closed in `run_assigned_job` when `!is_linux_ns`.

**Tests:**
- `src/worker/bwrap.rs`:
  - `bwrap_real_manifest_dir_mount_compiles_env_and_include_str_under_home_and_tmp` (real `bwrap` + real `rustc`: compiles two `.rlib`s — one with `CARGO_MANIFEST_DIR=/home/shardc-fake-user/ws/crates/demo` and one with `CARGO_MANIFEST_DIR=/tmp/shardc-fake-ws/crates/demo` — whose `lib.rs` exports `pub const DIR: &str = env!("CARGO_MANIFEST_DIR");` and `pub const DATA: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data.txt"));`, verifies exit 0, `.d` contains `# env-dep:CARGO_MANIFEST_DIR=<real_path>` and `<real_path>/data.txt`, and verifies the mount is read-only / cannot write into `<real_path>`).
  - `bwrap_real_manifest_dir_mount_rejects_toolchain_overlap_and_reserved_paths` (construct a synthetic `TempDir`-based `rustc_sysroot` such as `dir.path().join("fake-tc/sysroot")` and `rustc_bin` under it so `rustc_sysroot.parent()` is never `"/"` on `/usr`-installed toolchains; verify `build_bwrap_rustc_command` returns `Err` when `real_manifest_dir_mount` equals `rustc_sysroot`, equals `rustc_sysroot.parent()`, is a descendant of `rustc_sysroot`, or is `/etc/foo`).
- `src/worker/executor.rs`:
  - `non_ns_executor_rejects_real_manifest_dir_mount` (verifies `WorkerSandboxMode::None` returns `ExecutionOutcome::ExecutionError` when `CARGO_MANIFEST_DIR` != `/__shardc__/src`).

**Done when (run on `big-server-vm`):**
- `cargo test --lib worker::bwrap worker::executor worker::runner`
- `cargo clippy --lib --bins -- -D warnings`

**Commit:** `feat(worker): bind-mount real CARGO_MANIFEST_DIR inside bwrap sandbox`

---

## Phase 3: Client Remote Real-`CARGO_MANIFEST_DIR` Execution & Reactive Remote Retry

**Goal:** Enable workspace crates (`.rlib`, `bin`, `--test`) that read `CARGO_MANIFEST_DIR` / `CARGO_MANIFEST_PATH` (proactively or reactively via `.d`) to compile and link remotely using real manifest-dir mounts when a mount-capable worker is available, while preserving exact local-fallback behavior on non-ns clusters or ineligible paths.

**Edit:**
- `src/client/env.rs`
- `src/client/wrap.rs`
- `src/client/hydrate.rs`

**Contracts:**

1. `src/client/env.rs`:
   - Add `pub preserve_manifest_env_paths: bool` (defaults to `false` via `#[derive(Default)]`) to `EnvDiscoveryOptions<'a>`.
   - In `collect_normalized_env_with_options`:
     ```rust
     let skip_manifest_path_norm = options.preserve_manifest_env_paths
         && matches!(key.as_str(), "CARGO_MANIFEST_DIR" | "CARGO_MANIFEST_PATH");
     let normalize_path = !skip_manifest_path_norm
         && (is_path_cargo_env(key)
             || from_build_script
             || (discovered && config_relative_keys.contains(key)));
     ```
     (All other path keys — including `OUT_DIR` -> `/__shardc__/out` — continue normalizing normally.)
   - Add helper `pub fn can_use_real_manifest_dir_mount(manifest_dir: Option<&Path>, client_env: &HashMap<String, String>) -> bool`:
     - Returns `false` unless `crate::client::collect::detect_is_workspace_crate(manifest_dir, client_env)` is `true`.
     - Requires `manifest_dir` is `Some(mdir)` with UTF-8 string `mdir_str` (use `mdir.to_str()`).
     - Requires `client_env.get("CARGO_MANIFEST_DIR").map(String::as_str) == Some(mdir_str)`.
     - Requires `crate::coordinator::validate::validate_real_manifest_dir_mount_path(mdir_str).is_ok()`.
     - If `client_env.get("CARGO_MANIFEST_PATH")` is `Some(mpath)`: requires `!mpath.contains(['\0', '\n', '\r'])` and `mpath.strip_prefix(mdir_str).is_some_and(|rest| rest.starts_with('/'))`.
     - Returns `true`.

2. `src/client/wrap.rs`:
   - Import `can_use_real_manifest_dir_mount` in `use crate::client::env::{ ... };` (`src/client/wrap.rs:36-40`).
   - Rename internal `MaterializeError::TestManifestEnvDep(&'static str)` → `MaterializeError::ManifestEnvDep(&'static str)` (update all matches in `wrap.rs`).
   - Update `try_finalize_remote`:
     - Add `is_test_crate: bool` parameter (update all 5 callers in `src/client/wrap.rs`: lines 2313, 2587, 10803, 10856, 10967).
     - Add `manifest_env_key: Option<&'static str>` field to `FinalizeRemoteOutcome::Fallback` and daemon `AttemptOutcome::Fallback` (set to `Some(key)` when `MaterializeError::ManifestEnvDep(key)` occurs, `None` everywhere else).
     - In the `Err(MaterializeError::ManifestEnvDep(key))` arm of `try_finalize_remote`:
       ```rust
       let reason = if is_test_crate {
           format!("test_manifest_env_dep:{key}")
       } else {
           format!("manifest_env_dep:{key}")
       };
       ```
       Log with `is_test_crate`, call `t.set_fallback(reason.clone())`, and return `FinalizeRemoteOutcome::Fallback { missing_native_libs: Vec::new(), missing_env_keys: Vec::new(), manifest_env_key: Some(key), disable_shardable_fallback: true, reason: Some(reason) }`.
   - **Proactive handling in `wrap_rustc` (no premature local fallback, no leaked `shardable_fallback`):**
     - In `Classification::RemoteLinkable`:
       - Remove the early `remote.crate_time_kind == CrateTimeKind::Test && detect_direct_manifest_env_macro_key(...)` return BEFORE `want_remote_link`.
       - Inside `if !want_remote_link` (BwoB disabled, going straight to local fallback anyway): if `remote.crate_time_kind == CrateTimeKind::Test` and `let Some(key) = detect_direct_manifest_env_macro_key(manifest_dir, &remote.input_rs_abs)`, use `shardable_fallback = None` and reason `format!("test_manifest_env_dep:{key}")`; otherwise keep existing `shardable_fallback` and `"remote_link_disabled"`.
     - In `Classification::ShardableLocalLink`: keep existing `--test` local fallback unchanged (client-assembler CGU sharding cannot run under `linux-ns`).
     - **Immediately after `let (classified, mut shardable_fallback, fallback_dag_ctx, is_remote_link) = match classification { ... };` (BEFORE probing toolchain, resolving deps, or sysroot setup!):**
       ```rust
       let is_workspace_crate = detect_is_workspace_crate(manifest_dir, client_env);
       let real_manifest_mount_eligible =
           can_use_real_manifest_dir_mount(manifest_dir, client_env);
       let is_test_crate = classified.crate_time_kind == CrateTimeKind::Test;
       let proactive_manifest_env_key = if is_workspace_crate || is_test_crate {
           detect_direct_manifest_env_macro_key(manifest_dir, &classified.input_rs_abs)
       } else {
           None
       };
       if is_test_crate && let Some(key) = proactive_manifest_env_key {
           // A --test reading CARGO_MANIFEST_DIR/PATH must never fall back to
           // client-assembler CGU sharding (which compiles shards at /__shardc__/src).
           shardable_fallback = None;
           if !real_manifest_mount_eligible {
               let reason = format!("test_manifest_env_dep:{key}");
               if let Some(t) = trace.as_mut() {
                   t.set_outcome("local_only", Some(reason.clone()));
               }
               return run_shardable_or_local_fallback(
                   None,
                   fallback_dag_ctx,
                   daemon,
                   config,
                   rustc_path,
                   args,
                   cwd,
                   client_env,
                   inherit_os_env,
                   stream_stdio,
                   &dag_store,
                   manifest_dir,
                   out_dir_env,
                   None,
                   None,
                   Some(&reason),
                   trace.as_mut(),
               )
               .await;
           }
       }
       ```
     - **Hoist single `daemon_caps` fetch BEFORE `if is_remote_link && let Some(dc) = daemon` (line ~1793):**
       ```rust
       let daemon_caps: Option<ClusterCapabilities> = if let Some(dc) = daemon {
           Some(
               dc.cluster_capabilities(&config.client.coordinator_url)
                   .await
                   .unwrap_or_default(),
           )
       } else {
           None
       };
       let daemon_can_mount_real_manifest = daemon_caps
           .is_some_and(|c| real_manifest_mount_eligible && c.has_manifest_dir_mount_worker);
       if daemon.is_some()
           && let Some(key) = proactive_manifest_env_key
           && is_test_crate
           && !daemon_can_mount_real_manifest
       {
           // No mount-capable worker online: preserve existing --test local_only
           // fallback BEFORE sysroot setup / remote-link capability selection.
           let reason = format!("test_manifest_env_dep:{key}");
           if let Some(t) = trace.as_mut() {
               t.set_outcome("local_only", Some(reason.clone()));
           }
           return run_shardable_or_local_fallback(
               None,
               fallback_dag_ctx,
               daemon,
               config,
               rustc_path,
               args,
               cwd,
               client_env,
               inherit_os_env,
               stream_stdio,
               &dag_store,
               manifest_dir,
               out_dir_env,
               None,
               None,
               Some(&reason),
               trace.as_mut(),
           )
           .await;
       }
       ```
       Reuse `daemon_caps.expect("daemon is Some")` inside `if is_remote_link && let Some(dc) = daemon` (`wrap.rs:1793`) and inside `if let Some(dc) = daemon` (`wrap.rs:2060`), so `cluster_capabilities` is fetched at most once and the direct path (`daemon.is_none()`) proceeds cleanly into `try_remote_execute`.
     - **Building `learned_keys` and `normalized_env` (line ~1935):**
       - Load `learned_keys` whenever `let Some(dc) = daemon` (not gated on `config.client.auto_env_discovery`, since `EnvDiscoveryOptions.auto_discovery` already gates non-allowlisted auto-forwarding in `env.rs`).
       - Check `let learned_manifest_env = learned_keys.iter().any(|k| k == "CARGO_MANIFEST_DIR" || k == "CARGO_MANIFEST_PATH");`.
       - Compute initial `let mut preserve_manifest_env_paths = daemon.is_some() && daemon_can_mount_real_manifest && (proactive_manifest_env_key.is_some() || learned_manifest_env);` (on the direct path `daemon.is_none()`, `try_remote_execute` decides after querying `GetClusterStatus` and rebuilds `req.normalized_env` if enabled).
       - Pass `preserve_manifest_env_paths` into `EnvDiscoveryOptions` (and also update the exhaustive `EnvDiscoveryOptions` literal in `run_shardable_local_link` at `wrap.rs:5329` with `preserve_manifest_env_paths: false`).
     - **Daemon `'reactive: loop` (both `allow_speculative_hedge` at lines 2310-2489 AND non-hedge at lines 2585-2765):**
       - Declare `let mut manifest_retry_done = false;` alongside `let mut env_retry_count: u8 = 0;` (`wrap.rs:2195`).
       - On each iteration of `'reactive: loop`, compute:
         ```rust
         let reject_manifest_path_env_dep =
             !preserve_manifest_env_paths && (is_test_crate || daemon_can_mount_real_manifest);
         ```
         Pass `is_test_crate` and `reject_manifest_path_env_dep` to **both** `try_finalize_remote` calls (line 2313 in hedge branch and line 2587 in non-hedge branch).
       - In the `allow_speculative_hedge` branch (`lines 2356-2488`):
         - Carry `manifest_env_key` in the 5-tuple destructured from `FinalizeRemoteOutcome::Fallback` (`None` for `RetryWithoutTreeBundles`).
         - When the speculative local hedge completes and is promoted (`lines 2426-2437`), if `daemon_can_mount_real_manifest`, and `let Some(key) = manifest_env_key`, also record it in daemon learned env (`let _ = dc.record_learned_env(&learned_env_key, &[key.to_string()]).await;`) so the next build compiles remotely on the first shot.
         - Forward `manifest_env_key` into `AttemptOutcome::Fallback` at lines 2466 and 2481 (`None` at line 2452 and line 2528).
       - In the non-hedge branch (`lines 2619-2640`):
         - Forward `manifest_env_key` from `FinalizeRemoteOutcome::Fallback` into `AttemptOutcome::Fallback` (`None` at line 2619).
       - **Critical `match inner_outcome` arm ordering (`lines 2647-2765`):**
         Match `AttemptOutcome::Fallback { manifest_env_key: Some(key), .. }` **FIRST** (BEFORE the `disable_shardable_fallback: true` arm at line 2654!):
         ```rust
         AttemptOutcome::Fallback {
             missing_native_libs,
             missing_env_keys,
             manifest_env_key: Some(key),
             reason,
             ..
         } => {
             if daemon_can_mount_real_manifest {
                 let _ = dc
                     .record_learned_env(&learned_env_key, &[key.to_string()])
                     .await;
             }
             if daemon_can_mount_real_manifest
                 && !preserve_manifest_env_paths
                 && !manifest_retry_done
                 && pipelined_emitted.is_none()
             {
                 preserve_manifest_env_paths = true;
                 manifest_retry_done = true;
                 let updated = collect_normalized_env_with_options(
                     client_env,
                     manifest_dir,
                     out_dir_env,
                     &config.client.forward_env,
                     &EnvDiscoveryOptions {
                         input_rs: Some(&classified.input_rs_abs),
                         direct_extern_crates: &direct_extern_crates,
                         learned_keys: &learned_keys,
                         auto_discovery: config.client.auto_env_discovery,
                         preserve_manifest_env_paths: true,
                     },
                 );
                 normalized_env = updated.env_vars;
                 req.normalized_env = normalized_env.clone();
                 continue 'reactive;
             }
             break 'reactive AttemptOutcome::Fallback {
                 missing_native_libs,
                 missing_env_keys,
                 manifest_env_key: Some(key),
                 disable_shardable_fallback: true,
                 reason,
             };
         }
         ```
         In the two existing `AttemptOutcome::Fallback` arms (`wrap.rs:2654` and `2667`), match `manifest_env_key: None` (or `..`) and populate `manifest_env_key: None` in their `break 'reactive AttemptOutcome::Fallback { ... }` literals (`wrap.rs:2660` and `2757`).
         In the existing `missing_env_keys` reactive rebuild (line 2692), also pass `preserve_manifest_env_paths` so an env retry does not accidentally strip real manifest paths.
       - After `'reactive: loop` (`lines 2775-2785`), in `AttemptOutcome::Fallback { disable_shardable_fallback: no_shard, reason, .. }`:
         - Set `disable_shardable_fallback = no_shard || preserve_manifest_env_paths;` (a crate that requested real manifest mount must never fall back to client-assembler CGU sharding).
         - If `preserve_manifest_env_paths` and `reason.as_deref().is_some_and(|r| r.to_ascii_lowercase().contains("no eligible"))`, call `let _ = dc.invalidate_cluster_status(&config.client.coordinator_url).await;`.
     - **Direct (non-daemon) path (`try_remote_execute`, lines 6340-6775):**
       - Define a focused context struct (zero unused fields):
         ```rust
         struct DirectManifestEnvCtx<'a> {
             real_manifest_mount_eligible: bool,
             proactive_manifest_env_key: Option<&'static str>,
             out_dir_env: Option<&'a Path>,
             input_rs_abs: &'a Path,
             direct_extern_crates: &'a [&'a str],
         }
         ```
       - Rename param 8 (`reject_manifest_path_env_dep: bool`) of `try_remote_execute` to `is_test_crate: bool`, and pass `manifest_env_ctx: &DirectManifestEnvCtx<'_>`.
       - At the top of `try_remote_execute`, query `GetClusterStatus` once whenever `is_remote_link || manifest_env_ctx.real_manifest_mount_eligible || manifest_env_ctx.proactive_manifest_env_key.is_some()`:
         - If `is_remote_link == true`, errors/timeouts keep returning `RemoteExecuteOutcome::Fallback { disable_shardable_fallback: false, reason: Some("direct_cluster_status_failed" | "direct_cluster_status_timeout") }`.
         - If `is_remote_link == false`, errors/timeouts degrade to `ClusterCapabilities::default()` (do not abort remote compilation).
       - Before `build_client_base_sysroot_with_data` / `select_remote_link_mode`:
         ```rust
         let can_mount_real_manifest =
             manifest_env_ctx.real_manifest_mount_eligible && caps.has_manifest_dir_mount_worker;
         let mut preserve_manifest_env_paths = false;
         let mut manifest_retry_done = false;
         if let Some(key) = manifest_env_ctx.proactive_manifest_env_key {
             if can_mount_real_manifest {
                 preserve_manifest_env_paths = true;
                 req.normalized_env = collect_normalized_env_with_options(
                     client_env,
                     manifest_dir,
                     manifest_env_ctx.out_dir_env,
                     &config.client.forward_env,
                     &EnvDiscoveryOptions {
                         input_rs: Some(manifest_env_ctx.input_rs_abs),
                         direct_extern_crates: manifest_env_ctx.direct_extern_crates,
                         learned_keys: &[],
                         auto_discovery: config.client.auto_env_discovery,
                         preserve_manifest_env_paths: true,
                     },
                 )
                 .env_vars;
             } else if is_test_crate {
                 return Ok(RemoteExecuteOutcome::Fallback {
                     disable_shardable_fallback: true,
                     reason: Some(format!("test_manifest_env_dep:{key}")),
                 });
             }
         }
         ```
       - Inside `'reactive: loop`, compute `let reject_manifest_path_env_dep = !preserve_manifest_env_paths && (is_test_crate || can_mount_real_manifest);` and pass it to **both** `finalize_remote_success` calls (`GetActionResult` AC hit at line 6564 and `Execute` completion at line 6671).
       - In **both** `Err(MaterializeError::ManifestEnvDep(key))` arms (lines 6596 and 6707):
         - If `can_mount_real_manifest && !preserve_manifest_env_paths && !manifest_retry_done`: set `preserve_manifest_env_paths = true; manifest_retry_done = true;`, rebuild `req.normalized_env` with `preserve_manifest_env_paths: true`, and `continue 'reactive;`.
         - Otherwise return `RemoteExecuteOutcome::Fallback { disable_shardable_fallback: true, reason: Some(if is_test_crate { format!("test_manifest_env_dep:{key}") } else { format!("manifest_env_dep:{key}") }) }`.
       - On **all** other `RemoteExecuteOutcome::Fallback` returns after `preserve_manifest_env_paths` is computed (lines `6487`, `6529`, `6591`, `6666`, `6692`, `6702`, `6731`, `6745`, `6752`, `LinkFallback` exhaustion, `6840`, and `6846`), set `disable_shardable_fallback: preserve_manifest_env_paths`.

3. `src/client/hydrate.rs`:
   - In `format_hydration_reason`: add:
     ```rust
     "manifest_env_dep:CARGO_MANIFEST_DIR" => {
         "crate uses env!(\"CARGO_MANIFEST_DIR\")".to_string()
     }
     "manifest_env_dep:CARGO_MANIFEST_PATH" => {
         "crate uses env!(\"CARGO_MANIFEST_PATH\")".to_string()
     }
     ```

**Steps:**
1. Update `src/client/env.rs` (`EnvDiscoveryOptions.preserve_manifest_env_paths`, `collect_normalized_env_with_options`, `can_use_real_manifest_dir_mount`, plus exhaustive `EnvDiscoveryOptions` test literals at lines 1692 and 1727).
2. Update `src/client/hydrate.rs` (`format_hydration_reason` for `manifest_env_dep:*`).
3. Update `src/client/wrap.rs` (daemon path + direct path + `MaterializeError::ManifestEnvDep` + `try_finalize_remote` `is_test_crate` + reactive remote retry in both hedge and non-hedge branches + daemon `learned_keys` persistence + `EnvDiscoveryOptions` literal at line 5329).
4. Ensure all existing unit tests in `env.rs`, `wrap.rs`, `hydrate.rs` pass and add new unit tests for the new behavior.

**Tests:**
- `src/client/env.rs`:
  - `collect_normalized_env_preserves_manifest_paths_when_enabled_but_still_normalizes_out_dir`
  - `can_use_real_manifest_dir_mount_accepts_workspace_and_rejects_registry_mismatch_and_reserved`
- `src/client/wrap.rs`:
  - Update existing `MaterializeError::TestManifestEnvDep` unit tests to `MaterializeError::ManifestEnvDep`, and update the 3 exhaustive `FinalizeRemoteOutcome::Fallback` match patterns in `try_finalize_remote_populates_missing_env_keys_on_env_dep_mismatch_and_compile_error` (`wrap.rs:10841`, `10890`, `10992`) to assert `manifest_env_key` (`None`, `None`, `Some("CARGO_MANIFEST_DIR")`).
  - Add unit test verifying `materialize_remote_outputs` accepts `# env-dep:CARGO_MANIFEST_DIR=<real_path>` when `reject_manifest_path_env_dep == false` and rejects `# env-dep:CARGO_MANIFEST_DIR=/__shardc__/src` when `reject_manifest_path_env_dep == true`.
- `src/client/hydrate.rs`:
  - Extend `format_hydration_reason` unit test to cover `manifest_env_dep:CARGO_MANIFEST_DIR` and `manifest_env_dep:CARGO_MANIFEST_PATH`.

**Done when (run on `big-server-vm`):**
- `cargo test --lib client::env client::wrap client::hydrate client::rewrite`
- `cargo test --test test_manifest_env_e2e --test hydration_why_e2e --test file_macro_parity_e2e`
- `cargo clippy --lib --bins --tests -- -D warnings`

**Commit:** `feat(client): compile workspace CARGO_MANIFEST_DIR crates remotely via bwrap mount`

---

## Phase 4: End-to-End `linux-ns` + BwoB Verification Suite

**Goal:** Add a dedicated end-to-end integration test suite with a real `linux-ns` (`bwrap`) worker, coordinator, daemon, and BwoB verifying zero-hydration remote compilation and linking of workspace `.rlib` + `--test` crates reading `CARGO_MANIFEST_DIR` (directly, via `include_str!`, via external macros, and with parent-dir `../../` fallback).

**Edit:**
- `tests/remote_manifest_dir_mount_e2e.rs` (new file)

**Steps:**
1. Create `tests/remote_manifest_dir_mount_e2e.rs` gated with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` (matching `tests/test_manifest_env_e2e.rs` and `tests/hydration_why_e2e.rs`), reusing the real-cluster harness pattern except spawning the worker with `sandbox_mode = "linux-ns"` (asserting `WorkerSummary.supports_manifest_dir_mount == true`) and setting `speculative_hedge_delay_ms = 0` in the generated `shardc.toml` (matching `tests/test_manifest_env_e2e.rs:444` and `tests/hydration_why_e2e.rs:423`) so speculative local hedging cannot race `remote_miss` on a loaded host.
2. Test 1 (`linux_ns_workspace_rlib_and_test_manifest_dir_compile_remotely_with_zero_hydration`):
   - Multi-crate workspace with:
     - `test-helper` (workspace `.rlib` with `pub fn project_root() -> PathBuf` using `env!("CARGO_MANIFEST_DIR")` + `pub fn embedded() -> &'static str` using `include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/fixture.txt"))`),
     - `app-crate` (`--test` depending on `test-helper` that asserts `test_helper::project_root() == workspace_root`, `test_helper::embedded() == "hello-from-mount"`, AND directly checks `env!("CARGO_MANIFEST_DIR")` and `env!("CARGO_MANIFEST_PATH")`),
     - `expect-crate` (`--test` verifying `file!()` stays workspace-relative alongside `env!("CARGO_MANIFEST_DIR")`).
   - Run `shardc --bwob cargo test --lib --tests` (excluding doctests so `rustdoc --test` does not hydrate `.rlib` stubs) with trace JSONL enabled.
   - Assert exit 0 and all tests pass.
   - Assert `test_helper` (`.rlib`) and `app_crate` (`--test`) both have trace `outcome` in `["remote_miss", "remote_hit"]` (NOT `local_only` / `local_fallback`).
   - Assert `.shardc-hydration.jsonl` does NOT exist (0 stub hydrations!).
   - Re-run `shardc --bwob cargo test --lib --tests` cleanly (fresh target dir against warm AC) and verify `remote_hit`!
3. Test 2 (`linux_ns_macro_hidden_manifest_dir_retries_remotely_and_learns_for_next_build`):
   - Workspace with `path-macro` (workspace `.rlib` exporting `macro_rules! my_dir { () => { env!("CARGO_MANIFEST_DIR") }; }`) and `macro-consumer` (`--test` calling `path_macro::my_dir!()`, containing NO literal `CARGO_MANIFEST_DIR` string in its source).
   - Run `shardc --bwob cargo test --lib --tests` with trace JSONL (Build 1).
   - Assert exit 0, `macro-consumer` completes remotely (`remote_miss`, NOT `local_fallback`), and `.shardc-hydration.jsonl` does NOT exist (0 stubs hydrated).
   - Snapshot `entries_after_build1 = coord.status().await.action_cache_entries` (note Build 1 inserted 2 Action Cache entries for `macro-consumer`: initial `/__shardc__/src` attempt + reactive real-path retry, in addition to `path-macro`).
   - Append a comment to `macro-consumer/src/lib.rs` (so Cargo recompiles only `macro-consumer` and AC misses) and run `shardc --bwob cargo test -p macro-consumer --lib` again against the same running daemon (Build 2); assert exit 0, `macro-consumer` completes remotely (`remote_miss`), 0 stubs hydrate, and `coord.status().await.action_cache_entries - entries_after_build1 == 1` (proving the daemon's persisted `learned_keys` bypassed the `/__shardc__/src` attempt on Build 2, since an unlearned reactive retry would insert 2 entries).
4. Test 3 (`linux_ns_parent_dir_escape_include_str_falls_back_locally_and_passes`):
   - Workspace with `<ws>/shared.txt` and crate `<ws>/crates/escape-crate` doing `include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../shared.txt"))`.
   - Run `shardc --bwob cargo test --lib --tests`; assert exit 0, test passes, and trace shows `compile_error_local_fallback` for `escape-crate`.

**Tests:**
- All 3 tests in `tests/remote_manifest_dir_mount_e2e.rs`.
- Full regression pass of `tests/test_manifest_env_e2e.rs`, `tests/hydration_why_e2e.rs`, `tests/file_macro_parity_e2e.rs`, `tests/m9b1_worker_sandbox_and_validation_e2e.rs`, `tests/m6b1_bwob_e2e.rs`, and `cargo test --lib`.

**Done when (run on `big-server-vm`):**
- `cargo test --test remote_manifest_dir_mount_e2e`
- `cargo test --test test_manifest_env_e2e --test hydration_why_e2e --test file_macro_parity_e2e --test m9b1_worker_sandbox_and_validation_e2e --test m6b1_bwob_e2e`
- `cargo test --lib`
- `cargo clippy --lib --bins --tests -- -D warnings`

**Commit:** `test(e2e): verify remote bwrap CARGO_MANIFEST_DIR mount and zero hydration`
