# Milestone 4b Plan — Native macOS Client & Pure-Rust Cross-Compilation

## Summary

Milestone 4b enables `many-rusts` to compile and run natively on macOS (`aarch64-apple-darwin` / `x86_64-apple-darwin`) and distribute pure-Rust library/metadata builds across heterogeneous hosts (e.g., Apple Silicon MacBook clients dispatching to Linux x86_64 workers that have `rust-std` for `aarch64-apple-darwin` installed, with zero Apple SDK required). It fixes macOS runtime portability (`prctl`, `statfs`/`MNT_NOEXEC`, split RO/WO FIFO jobserver for `kqueue`, `$XDG_*` config/cache precedence), relaxes host-triple matching when no host-ABI `.so`/`.dylib` inputs are present, canonicalizes `--target` stripping/injection and `ActionKey` v2 for cross-host Action Cache sharing, enables cross-target `--auto-install-toolchains`, handles macOS Cargo flags (`-C split-debuginfo=unpacked|packed`, `-L framework=`), tracks `.dylib` proc-macros in the DAG, and updates `many-rusts cargo` / `many-rusts status` for cross-target clusters.

## Prerequisites

- Base commit on `milestone/stage2a`: `206fe0e` (post-M4a-2, 163/163 tests passing).
- No new crate dependencies required.
- For full real `aarch64-apple-darwin` cross-compile E2E execution on Linux hosts, `rustup target add aarch64-apple-darwin` should be installed on the active test toolchain (the E2E test detects whether `aarch64-apple-darwin` is installed and falls back gracefully if absent on minimal CI hosts).

## Read First

- [docs/DESIGN.md](../../docs/DESIGN.md) — classifier rules, DAG tracker, Action Cache key, cross-compilation design.
- [proto/many_rusts.proto](../../proto/many_rusts.proto) — `ExecuteRequest`, `InstallToolchain`, `ToolchainInfo`.
- [src/action_key.rs](../../src/action_key.rs) — `compute_action_key`.
- [src/config.rs](../../src/config.rs) — `Config::load_with_env`, `resolved_data_dir`, `resolved_daemon_socket`.
- [src/jobserver.rs](../../src/jobserver.rs) — `Epoch`, `create_epoch`, `EpochJobserver`.
- [src/worker/sandbox.rs](../../src/worker/sandbox.rs) — `SandboxManager::new` (`statvfs` / `ST_NOEXEC`).
- [src/worker/toolchain.rs](../../src/worker/toolchain.rs) — `detect_glibc_version`, `candidate_toolchain_specs`, `install_toolchain_blocking`.
- [src/worker/runner.rs](../../src/worker/runner.rs) — `find_matching_toolchain`, `run_assigned_job`, `InstallToolchain` handler.
- [src/coordinator/state.rs](../../src/coordinator/state.rs) — `QueuedWaiter`, `worker_matches_spec`, `try_assign_job_for_waiter`.
- [src/coordinator/service.rs](../../src/coordinator/service.rs) — `InstallToolchain` dispatch in `ExecutionServiceImpl::execute`.
- [src/client/classify.rs](../../src/client/classify.rs) — `ClassifiedRemote`, `check_codegen_value`, `--target`, `-L framework=`.
- [src/client/dag.rs](../../src/client/dag.rs) — `ArtifactKind`, `resolve_transitive_closure`, `resolve_transitive_closure_with_daemon`.
- [src/client/wrap.rs](../../src/client/wrap.rs) — `run_wrap_inner`, `maybe_record_local_json_artifact`, `run_speculative_local`, `format_cluster_status`.
- [src/client/cargo_cmd.rs](../../src/client/cargo_cmd.rs) — `matching_cluster_cores`, `run_cargo`.

## What It Is, and What It Is Not

**What works when Milestone 4b is done:**
- `many-rusts` compiles and runs cleanly on both Linux and macOS (client, daemon, coordinator, worker).
- Pure-Rust crates (`--crate-type lib` / `rlib` and metadata-only `cargo check`) targeting `aarch64-apple-darwin` (or any installed rustup target such as `wasm32-unknown-unknown`, `x86_64-unknown-linux-musl`) execute on Linux workers with mismatched `host_triple` (`x86_64-unknown-linux-gnu`) whenever `rust-std` for `target_triple` is installed on the worker.
- macOS dev `cargo build` (on registry deps / `CARGO_INCREMENTAL=0`) and `cargo check` work out of the box despite Cargo passing `-C split-debuginfo=unpacked` and `-L framework=...`.
- Pure-Rust cross-host Action Cache entries are shared across `aarch64-apple-darwin` and `x86_64-unknown-linux-gnu` clients compiling for the same `target_triple` (`ActionKey` v2).
- Crates depending on `.dylib` proc-macros are strictly host-ABI-isolated: routed only to matching-host macOS workers if available, never routed to Linux workers, never triggering `InstallToolchain` on Linux workers, and seamlessly falling back locally on macOS.
- Linux workers with `--auto-install-toolchains` automatically run `rustup target add <target_triple>` for pure-Rust cross-host requests (without falsely attempting to download foreign-host toolchains when `RUSTUP_TOOLCHAIN` carries a `-<host_triple>` suffix).
- `many-rusts cargo` amplifies `CARGO_BUILD_JOBS` based on workers supporting the effective build `target_triple` (`--target` CLI flag, `CARGO_BUILD_TARGET`, or client `host_triple`), and `many-rusts status` displays extra cross-targets per worker toolchain.

**What it is NOT (out of scope):**
- Distributing crates that consume macOS `.dylib` proc-macros onto Linux workers (empirically impossible: `rustc` embeds the proc-macro `SVH` into consumer `.rlib`s, causing `E0463` on macOS local linking against `lib*.dylib`).
- Remote Mach-O final binary/dylib/cdylib linking (stays local on macOS, using Apple's native toolchain).
- Tier-1 local client disk caching (deferred).
- Intra-crate CGU sharding (Milestone 5 / Stage 2b-2).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D-M4b-1 | **Pure-Rust cross-compilation only (Option 2a-1):** Linux workers compile pure-Rust `rlib`/`rmeta` crates for `aarch64-apple-darwin` (no Apple SDK). Crates with `.so`/`.dylib` inputs set `requires_host_abi = true` and only match workers with `tc.host_triple == req.host_triple`. |
| D-M4b-2 | **Authoritative `requires_host_abi` & `.so`-only `needs_glibc`:** Both Coordinator and Worker derive `requires_host_abi` directly from `input_manifest` (`.so` or `.dylib`), while `needs_glibc` stays strictly `.so`-only so macOS `.dylib` requests never require Linux glibc. |
| D-M4b-3 | **Canonical `--target` & `ActionKey` v2:** Client always strips `--target` from `normalized_args`; Worker injects `--target <req.target_triple>` before `--` whenever `tc.host_triple != req.target_triple` (and `--target` is not already present). `ActionKey` v2 (`"many-rusts-action-key-v2"`) hashes `requires_host_abi` and omits `req.host_triple` when `!requires_host_abi`. |
| D-M4b-4 | **macOS `-C split-debuginfo` & `-L framework=`:** Strip `-L framework=<dir>` (system frameworks are resolved at final local link time on macOS, never during `lib`/`rlib`/metadata compilation). Allow `-C split-debuginfo=unpacked|packed` on `*-apple-*` targets (empirically verified: Mach-O emits `.rcgu.o` in `emit/` with zero worker paths embedded) and any valid mode on metadata-only (`cargo check`) builds; keep non-`off` local-only on non-Apple compiled builds. |
| D-M4b-5 | **macOS daemon socket & XDG paths:** Keep `/tmp/many-rusts-<uid>/daemon.sock` fallback (avoids `$TMPDIR` fragmentation across GUI/SSH sessions and macOS's 104-byte `sun_path` limit). Check `$XDG_CONFIG_HOME` / `$XDG_CACHE_HOME` explicitly before falling back to `dirs::config_dir()` / `dirs::cache_dir()`. |
| D-M4b-6 | **Split RO/WO FIFO fds in `EpochJobserver`:** Open separate `O_RDONLY \| O_NONBLOCK \| O_CLOEXEC` (for `AsyncFd` readability) and `O_WRONLY \| O_NONBLOCK \| O_CLOEXEC` (for writes / keeping a writer open) instead of a single `O_RDWR` fd to avoid macOS XNU `kqueue` `EVFILT_READ` quirks on `O_RDWR` FIFOs. |

## Versions

No new crate dependencies are added in Milestone 4b. All existing `Cargo.toml` / `Cargo.lock` dependency versions remain unchanged.

## Phase Dependency Graph

```text
Phase 4b.1 (macOS portability & runtime primitives)
   │
   ▼
Phase 4b.2 (cross-host scheduling, ActionKey v2, worker --target injection, cross-target InstallToolchain)
   │
   ▼
Phase 4b.3 (macOS client classifier, .dylib DAG tracking, target-aware cargo/status)
   │
   ▼
Phase 4b.4 (cross-compilation & cross-host E2E integration tests)
```

| Phase | Files Touched |
|---|---|
| 4b.1 | `src/client/wrap.rs`, `src/worker/sandbox.rs`, `src/worker/toolchain.rs`, `src/jobserver.rs`, `src/config.rs` |
| 4b.2 | `proto/many_rusts.proto`, `src/action_key.rs`, `src/coordinator/state.rs`, `src/coordinator/service.rs`, `src/worker/runner.rs`, `src/worker/toolchain.rs` |
| 4b.3 | `src/client/classify.rs`, `src/client/dag.rs`, `src/client/wrap.rs`, `src/client/cargo_cmd.rs`, `docs/DESIGN.md` |
| 4b.4 | `tests/m4b_cross_compile_e2e.rs` |

*(Phases run sequentially on `milestone/stage2a` because `wrap.rs` and `toolchain.rs` overlap across phases 4b.1–4b.3 and 4b.4 exercises all of them end-to-end.)*

---

## Phase 4b.1 — macOS Portability & Runtime Primitives

- **Goal:** Eliminate all Linux-only `libc` assumptions, switch `EpochJobserver` to kqueue-safe split RO/WO FIFO descriptors, and honor `$XDG_CONFIG_HOME`/`$XDG_CACHE_HOME` across Linux and macOS.
- **Edit:**
  - `src/client/wrap.rs`
  - `src/worker/sandbox.rs`
  - `src/worker/toolchain.rs`
  - `src/jobserver.rs`
  - `src/config.rs`

### Contracts & Exact Bodies

1. **`src/client/wrap.rs` (`run_speculative_local` `pre_exec`):**
   Wrap ONLY `libc::prctl(libc::PR_SET_PDEATHSIG, ...)` in `#[cfg(target_os = "linux")]`, keeping `libc::getppid() != parent_pid` active on all Unix targets:
   ```rust
   let parent_pid = unsafe { libc::getpid() };
   unsafe {
       cmd.pre_exec(move || {
           #[cfg(target_os = "linux")]
           {
               if libc::prctl(
                   libc::PR_SET_PDEATHSIG,
                   libc::SIGKILL as libc::c_ulong,
                   0 as libc::c_ulong,
                   0 as libc::c_ulong,
                   0 as libc::c_ulong,
               ) != 0
               {
                   return Err(std::io::Error::last_os_error());
               }
           }
           if libc::getppid() != parent_pid {
               libc::_exit(1);
           }
           Ok(())
       });
   }
   ```

2. **`src/worker/sandbox.rs` (`verify_work_dir_not_noexec`):**
   Extract the `noexec` check in `SandboxManager::new` into a helper:
   ```rust
   #[cfg(target_os = "linux")]
   fn verify_work_dir_not_noexec(work_dir: &Path) -> anyhow::Result<()> {
       let c_work_dir = CString::new(work_dir.as_os_str().as_encoded_bytes())
           .context("worker work_dir path contains NUL byte")?;
       let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
       let rc = unsafe { libc::statvfs(c_work_dir.as_ptr(), &mut stat) };
       if rc != 0 {
           return Err(std::io::Error::last_os_error())
               .with_context(|| format!("statvfs failed for work_dir {}", work_dir.display()));
       }
       if (stat.f_flag & libc::ST_NOEXEC) != 0 {
           anyhow::bail!(
               "worker work_dir {} is mounted noexec; cannot execute proc-macros or binaries",
               work_dir.display()
           );
       }
       Ok(())
   }

   #[cfg(target_os = "macos")]
   fn verify_work_dir_not_noexec(work_dir: &Path) -> anyhow::Result<()> {
       let c_work_dir = CString::new(work_dir.as_os_str().as_encoded_bytes())
           .context("worker work_dir path contains NUL byte")?;
       let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
       let rc = unsafe { libc::statfs(c_work_dir.as_ptr(), &mut stat) };
       if rc != 0 {
           return Err(std::io::Error::last_os_error())
               .with_context(|| format!("statfs failed for work_dir {}", work_dir.display()));
       }
       if (stat.f_flags & (libc::MNT_NOEXEC as u32)) != 0 {
           anyhow::bail!(
               "worker work_dir {} is mounted noexec; cannot execute proc-macros or binaries",
               work_dir.display()
           );
       }
       Ok(())
   }

   #[cfg(not(any(target_os = "linux", target_os = "macos")))]
   fn verify_work_dir_not_noexec(_work_dir: &Path) -> anyhow::Result<()> {
       Ok(())
   }
   ```
   Call `verify_work_dir_not_noexec(&work_dir)?;` in `SandboxManager::new`. Gate `use std::ffi::CString;` with `#[cfg(any(target_os = "linux", target_os = "macos"))]` only if `CString` is unused elsewhere in `sandbox.rs` (verify before gating).

3. **`src/worker/toolchain.rs` (`detect_glibc_version`):**
   Split `detect_glibc_version` into two `#[cfg]`-gated function items (avoiding `clippy::needless_return` on macOS under `-D warnings`):
   ```rust
   /// Probes host runtime glibc version via `getconf GNU_LIBC_VERSION` with `ldd --version`
   /// fallback (only when line 1 explicitly identifies GNU libc / glibc; returns `None` on musl
   /// and on non-Linux operating systems).
   #[cfg(not(target_os = "linux"))]
   pub fn detect_glibc_version() -> Option<GlibcVersion> {
       None
   }

   /// Probes host runtime glibc version via `getconf GNU_LIBC_VERSION` with `ldd --version`
   /// fallback (only when line 1 explicitly identifies GNU libc / glibc; returns `None` on musl
   /// and on non-Linux operating systems).
   #[cfg(target_os = "linux")]
   pub fn detect_glibc_version() -> Option<GlibcVersion> {
       // existing getconf + ldd implementation unchanged
   }
   ```
   - Annotate the three private glibc parsing helpers `parse_major_minor`, `parse_getconf_glibc`, and `parse_ldd_glibc` with `#[cfg(any(target_os = "linux", test))]` so non-test macOS builds compile with zero dead-code warnings under `-D warnings` while keeping the parser unit tests active on macOS.
   - In `#[cfg(test)] fn toolchain_discover_finds_local_rustc`, replace lines 585–589 so `glibc` is never an unused variable on macOS or Linux musl:
     ```rust
     #[cfg(all(target_os = "linux", target_env = "gnu"))]
     {
         let glibc = detect_glibc_version();
         assert!(
             glibc.is_some(),
             "expected glibc detection on Linux glibc host"
         );
     }
     #[cfg(not(target_os = "linux"))]
     assert!(detect_glibc_version().is_none());
     ```

4. **`src/jobserver.rs` (split RO/WO FIFO fds):**
   Update `Epoch`:
   ```rust
   struct Epoch {
       id: u64,
       fifo_path: PathBuf,
       read_fd: Arc<AsyncFd<OwnedFd>>,
       write_fd: OwnedFd,
       active_children: usize,
   }
   ```
   In `create_epoch`:
   1. `libc::mkfifo(c_path.as_ptr(), 0o600)`.
   2. Open read end first: `libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC)`. On error, remove FIFO and return error. Wrap in `OwnedFd` (`read_owned`).
   3. Open write end second (succeeds immediately because read end is open): `libc::open(c_path.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC)`. On error, drop `read_owned`, remove FIFO, and return error. Wrap in `OwnedFd` (`write_fd`).
   4. Register `read_owned` with `AsyncFd::register_with_interest(read_owned, Interest::READABLE)` → `read_fd: Arc<AsyncFd<OwnedFd>>`. On error, drop `write_fd`, remove FIFO, and return error.
   5. Seed `initial_tokens` via `write_tokens(write_fd.as_raw_fd(), initial_tokens)`. On error, drop `read_fd` and `write_fd`, remove FIFO, and return error.
   6. Update all reads in `acquire` / `try_acquire` to use `state.current_epoch.read_fd`, all token writes in `release_internal` (normal release, fallback rotation error, draining child exit) to use `state.current_epoch.write_fd.as_raw_fd()`, and the existing test `jobserver_try_acquire_nonblocking_and_respects_draining` (`src/jobserver.rs:665, 670`) to use `read_fd` for `read_one_token_nonblocking` and `write_fd` for `write_tokens`.

5. **`src/config.rs` (`$XDG_CONFIG_HOME` & `$XDG_CACHE_HOME`):**
   - In `Config::load_with_env`: resolve default config file path using:
     ```rust
     let default_config_path = env("XDG_CONFIG_HOME")
         .filter(|s| !s.is_empty())
         .map(PathBuf::from)
         .or_else(dirs::config_dir)
         .map(|d| d.join("many-rusts").join("config.toml"));
     ```
   - Add `resolved_data_dir_with_env(&self, env: &dyn Fn(&str) -> Option<String>) -> PathBuf`:
     ```rust
     pub fn resolved_data_dir(&self) -> PathBuf {
         self.resolved_data_dir_with_env(&|k| std::env::var(k).ok())
     }

     pub fn resolved_data_dir_with_env(&self, env: &dyn Fn(&str) -> Option<String>) -> PathBuf {
         self.data_dir.clone().unwrap_or_else(|| {
             env("XDG_CACHE_HOME")
                 .filter(|s| !s.is_empty())
                 .map(PathBuf::from)
                 .or_else(dirs::cache_dir)
                 .unwrap_or_else(|| PathBuf::from("/tmp"))
                 .join("many-rusts")
         })
     }
     ```
   - Keep `resolved_daemon_socket` / `resolved_daemon_socket_with_env` unchanged (`/tmp/many-rusts-<uid>/daemon.sock` fallback when `XDG_RUNTIME_DIR` is unset).

### Steps

1. Update `src/client/wrap.rs` `run_speculative_local` `pre_exec` closure to gate only `libc::prctl`.
2. Update `src/worker/sandbox.rs` with `verify_work_dir_not_noexec` (Linux `statvfs` + macOS `statfs` + fallback no-op).
3. Update `src/worker/toolchain.rs` `detect_glibc_version` and `toolchain_discover_finds_local_rustc`.
4. Update `src/jobserver.rs` `Epoch`, `create_epoch`, `acquire`, `try_acquire`, and `release_internal` to use separate `read_fd` (`O_RDONLY`) and `write_fd` (`O_WRONLY`).
5. Update `src/config.rs` `load_with_env` and `resolved_data_dir` / `resolved_data_dir_with_env` to honor explicit `XDG_CONFIG_HOME` and `XDG_CACHE_HOME`.
6. Add unit tests in `src/config.rs` and `src/jobserver.rs`.

### Tests

- `config_honors_xdg_config_and_cache_home_overrides` (`src/config.rs`): verifies `Config::load_with_env` reads `<XDG_CONFIG_HOME>/many-rusts/config.toml` when neither CLI path nor `MANY_RUSTS_CONFIG` is set, and `resolved_data_dir_with_env` returns `<XDG_CACHE_HOME>/many-rusts` when `data_dir` is `None` while respecting explicit `data_dir` precedence over `XDG_CACHE_HOME`.
- `jobserver_split_fifo_supports_external_writer_return_and_epoch_rotation` (`src/jobserver.rs`): acquires all tokens, opens the FIFO path from an external `std::fs::OpenOptions` writer (simulating a child `rustc` returning a token), verifies an awaiting `acquire()` wakes up and succeeds, and verifies abnormal release rotates epochs cleanly without leaking fds or stale FIFOs.
- Existing tests in `jobserver`, `config`, `sandbox`, `toolchain`, `wrap` all remain green.

### Done When

```bash
RUSTFLAGS="-D warnings" cargo test --lib jobserver config sandbox toolchain
cargo clippy --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo check --all-targets
```

- **Commit:** `feat(macos): add macOS portability fixes, split RO/WO FIFO jobserver, and XDG path precedence`

---

## Phase 4b.2 — Cross-Host Scheduling, Canonical `--target`, `ActionKey` v2 & Cross-Target Auto-Install

- **Goal:** Allow pure-Rust requests (`requires_host_abi == false`) to schedule on and share Action Cache entries across mismatched-host workers, inject `--target` on cross-host workers, and support cross-target `InstallToolchain` while strictly isolating `.so`/`.dylib` host-ABI jobs.
- **Edit:**
  - `proto/many_rusts.proto`
  - `src/action_key.rs`
  - `src/coordinator/state.rs`
  - `src/coordinator/service.rs`
  - `src/worker/runner.rs`
  - `src/worker/toolchain.rs`

### Contracts & Exact Bodies

1. **`proto/many_rusts.proto` (`InstallToolchain`):**
   Add field `7` (additive proto3):
   ```protobuf
   message InstallToolchain {
     string rustc_release = 1;
     string commit_hash = 2;
     string commit_date = 3;
     string host_triple = 4;
     string target_triple = 5;
     optional string rustup_toolchain_hint = 6;
     bool requires_host_abi = 7;
   }
   ```

2. **`src/action_key.rs`:**
   Add authoritative request classification helpers and bump `compute_action_key` to `v2`:
   ```rust
   /// Returns `true` when any manifest input is a host-loaded dynamic library
   /// (`.so` or `.dylib`, e.g. a proc-macro), requiring `worker.host_triple == req.host_triple`.
   pub fn request_requires_host_abi(req: &ExecuteRequest) -> bool {
       req.input_manifest.iter().any(|f| {
           f.canonical_path.ends_with(".so") || f.canonical_path.ends_with(".dylib")
       })
   }

   /// Returns `true` when any manifest input is a Linux `.so` requiring glibc version matching.
   pub fn request_needs_glibc(req: &ExecuteRequest) -> bool {
       req.input_manifest
           .iter()
           .any(|f| f.canonical_path.ends_with(".so"))
   }
   ```
   In `compute_action_key(req: &ExecuteRequest) -> String`:
   ```rust
   let requires_host_abi = request_requires_host_abi(req);

   write_str(&mut h, "many-rusts-action-key-v2");
   write_u32(&mut h, req.protocol_version);
   write_str(&mut h, &req.rustc_release);
   write_str(&mut h, &req.rustc_commit_hash);
   write_bool(&mut h, requires_host_abi);
   if requires_host_abi {
       write_str(&mut h, &req.host_triple);
   }
   write_str(&mut h, &req.target_triple);
   write_str(&mut h, &req.llvm_version);
   // normalized_args, sorted normalized_env, sorted input_manifest unchanged
   ```

3. **`src/coordinator/state.rs`:**
   - Import `request_needs_glibc`, `request_requires_host_abi` from `crate::action_key`.
   - Add `requires_host_abi: bool` to `QueuedWaiter`.
   - In `register_queue_waiter`: set `needs_glibc: request_needs_glibc(req)` and `requires_host_abi: request_requires_host_abi(req)`.
   - In `try_assign_job_for_waiter`:
     - Compute `needs_glibc = request_needs_glibc(req)` and `requires_host_abi = request_requires_host_abi(req)`.
     - Pass both to `matches_requirements(w, req, needs_glibc, requires_host_abi)`.
     - In the `auto_install_targets` loop (lines 640–660):
       ```rust
       if !w.auto_install_toolchains {
           continue;
       }
       if needs_glibc && !glibc_at_least(w.glibc_version.as_ref(), req.client_glibc.as_ref()) {
           continue;
       }
       if requires_host_abi
           && !w.toolchains.is_empty()
           && !w.toolchains.iter().any(|tc| tc.host_triple == req.host_triple)
       {
           continue;
       }
       ```
   - In `worker_matches_spec`: add `requires_host_abi: bool` parameter and relax `tc.host_triple == host_triple` when `!requires_host_abi`:
     ```rust
     worker.toolchains.iter().any(|tc| {
         tc.commit_hash != "unknown"
             && tc.rustc_release == rustc_release
             && tc.commit_hash == rustc_commit_hash
             && (!requires_host_abi || tc.host_triple == host_triple)
             && tc.llvm_version == llvm_version
             && tc.target_triples.iter().any(|t| t == target_triple)
     })
     ```
   - Update `matches_requirements` and `waiter_matches_worker` to pass `requires_host_abi`.

4. **`src/coordinator/service.rs`:**
   - In `run_execute_task` (around line 756), when constructing `InstallToolchain`, set:
     `requires_host_abi: crate::action_key::request_requires_host_abi(&req),`

5. **`src/worker/runner.rs`:**
   - Import `request_requires_host_abi` from `crate::action_key`.
   - Update `find_matching_toolchain`:
     ```rust
     fn find_matching_toolchain(
         toolchains: &[DiscoveredToolchain],
         req: &ExecuteRequest,
     ) -> Option<(PathBuf, String)> {
         if req.rustc_commit_hash == "unknown" {
             return None;
         }
         let requires_host_abi = request_requires_host_abi(req);
         let matches = |tc: &&DiscoveredToolchain, require_host: bool| -> bool {
             tc.info.rustc_release == req.rustc_release
                 && tc.info.commit_hash == req.rustc_commit_hash
                 && (!require_host || tc.info.host_triple == req.host_triple)
                 && tc.info.llvm_version == req.llvm_version
                 && tc
                     .info
                     .target_triples
                     .iter()
                     .any(|t| t == &req.target_triple)
         };
         // Prefer exact host match when present; fall back to cross-host match when !requires_host_abi.
         toolchains
             .iter()
             .find(|tc| matches(tc, true))
             .or_else(|| {
                 if requires_host_abi {
                     None
                 } else {
                     toolchains.iter().find(|tc| matches(tc, false))
                 }
             })
             .map(|tc| (tc.rustc_bin.clone(), tc.info.host_triple.clone()))
     }
     ```
   - Add helper `ensure_worker_target_arg(normalized_args: Vec<String>, worker_host_triple: &str, target_triple: &str) -> Vec<String>`:
     - If `worker_host_triple == target_triple` or `target_triple.is_empty()`: return `normalized_args` unchanged.
     - Scan `normalized_args` up to `--` (if any): if any arg is `"--target"` or starts with `"--target="`, return `normalized_args` unchanged (preserves compatibility with hand-crafted requests that already pass `--target`).
     - Otherwise, prepend `["--target".to_string(), target_triple.to_string()]` at index `0` (guaranteed before `--` and before positional `.rs` input) and return the new `Vec<String>`.
   - In `run_assigned_job`:
     - Destructure `let Some((rustc_bin, tc_host_triple)) = matched else { ... };`.
     - Compute `let normalized_args = ensure_worker_target_arg(req.normalized_args, &tc_host_triple, &req.target_triple);` and pass it into `ExecutionContext`.
   - Update the existing unit test `worker_find_matching_toolchain_selects_sysroot_with_target_and_snapshot_aggregates` (`src/worker/runner.rs:1373, 1382`) to expect `Some((PathBuf::from(...), "x86_64-unknown-linux-gnu".to_string()))`.
   - In the `InstallToolchain` handler (lines 604–620):
     ```rust
     let already_installed = guard.iter().any(|tc| {
         tc.info.commit_hash == req.commit_hash
             && (!req.requires_host_abi || tc.info.host_triple == req.host_triple)
             && tc
                 .info
                 .target_triples
                 .iter()
                 .any(|t| t == &req.target_triple)
     });
     ```

6. **`src/worker/toolchain.rs`:**
   - Add helper `strip_host_triple_suffix<'a>(hint: &'a str, host_triple: &str) -> &'a str`:
     If `!host_triple.is_empty()`, strip a trailing `format!("-{host_triple}")` if the remaining prefix is non-empty (e.g., `"1.99.1-aarch64-apple-darwin"` → `"1.99.1"`, `"stable-aarch64-apple-darwin"` → `"stable"`). Otherwise return `hint`.
   - In `install_toolchain_blocking`:
     - When `!req.requires_host_abi`, pass `req.rustup_toolchain_hint.as_deref().map(|h| strip_host_triple_suffix(h, &req.host_triple))` to `candidate_toolchain_specs` so a Linux worker never tries to `rustup toolchain install` a macOS host toolchain.
     - Relax the post-install host verification check:
       ```rust
       if tc.info.commit_hash != req.commit_hash
           || (req.requires_host_abi && tc.info.host_triple != req.host_triple)
       {
           continue;
       }
       ```
   - Update the doc comment on `install_toolchain_blocking` (`src/worker/toolchain.rs:331`) to reflect that `tc.info.host_triple == req.host_triple` is enforced only when `req.requires_host_abi` is true.
   - Update the two `InstallToolchain` struct literals in `toolchain_install_blocking_rejects_untrusted_inputs` to set `requires_host_abi: false`.

### Steps

1. Update `proto/many_rusts.proto` to add `bool requires_host_abi = 7;` to `InstallToolchain`.
2. Update `src/action_key.rs` with `request_requires_host_abi`, `request_needs_glibc`, and `compute_action_key` v2.
3. Update `src/coordinator/state.rs` and `src/coordinator/service.rs` for cross-host matching, `.so`/`.dylib` host-ABI isolation, and cross-target `InstallToolchain`.
4. Update `src/worker/runner.rs` for cross-host `find_matching_toolchain`, `ensure_worker_target_arg`, and `InstallToolchain` already-installed check.
5. Update `src/worker/toolchain.rs` for `strip_host_triple_suffix` and cross-host `install_toolchain_blocking`.
6. Update existing tests as needed and add comprehensive unit tests.

### Tests

- `action_key_v2_cross_host_pure_rust_matches_and_host_abi_differs` (`src/action_key.rs`): verifies two pure-Rust requests with `host_triple = "aarch64-apple-darwin"` vs `"x86_64-unknown-linux-gnu"` and identical `target_triple = "aarch64-apple-darwin"` produce the exact same `ActionKey`; adding a `.so` or `.dylib` input makes `request_requires_host_abi == true` and causes different `host_triple`s to produce different `ActionKey`s; verifies `request_needs_glibc` is `true` for `.so` and `false` for `.dylib`.
- `coordinator_routes_cross_host_pure_rust_and_isolates_dylib_and_so` (`src/coordinator/service.rs` or `state.rs`):
  - Linux worker with `target_triples = ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]` accepts pure-Rust request with `host_triple = "aarch64-apple-darwin"`, `target_triple = "aarch64-apple-darwin"`.
  - Same request with `deps/0/libpm.dylib` is rejected on Linux worker (`NoEligibleWorker`, empty `auto_install_targets`) and accepted on a macOS `aarch64-apple-darwin` worker (with `client_glibc = None`).
  - Pure-Rust request targeting `aarch64-apple-darwin` when Linux worker (`auto_install_toolchains = true`) lacks that target emits `InstallToolchain { requires_host_abi: false, target_triple: "aarch64-apple-darwin", ... }`.
- `worker_find_matching_toolchain_cross_host_and_target_arg_injection` (`src/worker/runner.rs`):
  - Verifies cross-host match succeeds when `!requires_host_abi`, fails when `.so` or `.dylib` is in `input_manifest`, and prefers exact host match when both exist.
  - Verifies `ensure_worker_target_arg` prepends `--target <triple>` when `worker_host != target` (even when `--` is present at index 0), is a no-op when `worker_host == target`, and does not duplicate an existing `--target` / `--target=` flag before `--`.
- `toolchain_strip_host_triple_suffix_rewrites_foreign_hints` (`src/worker/toolchain.rs`): verifies `"1.99.1-aarch64-apple-darwin"` → `"1.99.1"`, `"stable-aarch64-apple-darwin"` → `"stable"`, `"nightly-2026-11-03-aarch64-apple-darwin"` → `"nightly-2026-11-03"`, `"1.99.1"` → `"1.99.1"`, and exact `"-aarch64-apple-darwin"` is not stripped to empty.

### Done When

```bash
RUSTFLAGS="-D warnings" cargo test --lib action_key coordinator worker
cargo clippy --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo check --all-targets
```

- **Commit:** `feat(cross): add cross-host scheduling, ActionKey v2, worker --target injection, and cross-target auto-install`

---

## Phase 4b.3 — macOS Client Classification, `.dylib` DAG Tracking & Target-Aware `cargo` / `status`

- **Goal:** Make the client classifier, DAG store, wrapper, `many-rusts cargo`, and `many-rusts status` handle macOS Cargo builds and cross-target clusters seamlessly.
- **Edit:**
  - `src/client/classify.rs`
  - `src/client/dag.rs`
  - `src/client/wrap.rs`
  - `src/client/cargo_cmd.rs`
  - `docs/DESIGN.md`

### Contracts & Exact Bodies

1. **`src/client/classify.rs`:**
   - Add `pub split_debuginfo: Option<String>` to `ClassifiedRemote` (stores the last parsed `-C split-debuginfo=<val>` / `-C split_debuginfo=<val>` value, normalized as lowercase/exact value, e.g. `"off"`, `"packed"`, `"unpacked"`).
   - Update `check_codegen_value(val: &str) -> bool`:
     ```rust
     fn check_codegen_value(val: &str) -> bool {
         let (key, opt_rhs) = val
             .split_once('=')
             .map(|(k, v)| (k, Some(v)))
             .unwrap_or((val, None));
         let norm_key = key.replace('_', "-");
         match norm_key.as_str() {
             "help" | "incremental" | "save-temps" | "profile-use" | "profile-sample-use" => false,
             "target-cpu" if opt_rhs == Some("native") => false,
             "split-debuginfo" => matches!(opt_rhs, Some("off" | "packed" | "unpacked")),
             _ => true,
         }
     }
     ```
     Add helper `maybe_update_split_debuginfo(val: &str, split_debuginfo: &mut Option<String>)` called right next to `maybe_update_opt_level(val, &mut opt_level)` for all three `-C`/`--codegen` branches (`-C <v>`, `--codegen=<v>`, `-C<v>`):
     ```rust
     fn maybe_update_split_debuginfo(val: &str, split_debuginfo: &mut Option<String>) {
         if let Some(mode) = val
             .strip_prefix("split-debuginfo=")
             .or_else(|| val.strip_prefix("split_debuginfo="))
             && !mode.is_empty()
         {
             *split_debuginfo = Some(mode.to_string());
         }
     }
     ```
   - In Pass 2 `--target` handling (lines 546–561): parse and validate `val` (`!val.is_empty() && !val.ends_with(".json")`), set `target_triple = Some(val.to_string())`, and **do NOT push `--target` or `val` into `normalized_args`** (canonical stripping; Worker injects `--target` when `worker_host != req.target_triple`).
   - In Pass 2 `-L` handling (lines 684–701):
     Change `LibSearchKind::Framework(&'a str)` so empty `-L framework=` is rejected as `LocalOnly` (`"empty -L framework dir"`), and non-empty `-L framework=<dir>` is **stripped from `normalized_args`** (just like external `-L native=<dir>`) instead of returning `LocalOnly`! (On `lib`/`rlib`/metadata builds, `rustc` does not link macOS frameworks; final linking is local-only on macOS where original args are passed verbatim.)

2. **`src/client/dag.rs`:**
   - Extend `ArtifactKind`:
     ```rust
     #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
     #[serde(rename_all = "snake_case")]
     pub enum ArtifactKind {
         Rmeta,
         Rlib,
         So,
         Dylib,
         Other,
     }

     impl ArtifactKind {
         pub fn from_path(path: &Path) -> Self {
             match path.extension().and_then(|e| e.to_str()) {
                 Some("rmeta") => Self::Rmeta,
                 Some("rlib") => Self::Rlib,
                 Some("so") => Self::So,
                 Some("dylib") => Self::Dylib,
                 _ => Self::Other,
             }
         }

         pub fn is_host_dylib(self) -> bool {
             matches!(self, Self::So | Self::Dylib)
         }
     }
     ```
   - In BOTH `resolve_transitive_closure` (lines 167–174, 228–234) and `resolve_transitive_closure_with_daemon` (lines 348–355, 431–437):
     - Keep `let is_so = matches!(kind, ArtifactKind::So);` (strictly `.so` so `has_so_inputs` stays strictly Linux `.so` for glibc detection!).
     - Change `is_executable` to:
       `let is_executable = kind.is_host_dylib() || ((fs::metadata(...).ok()?.permissions().mode() & 0o111) != 0);`
       (Using `entry.artifact_kind.is_host_dylib()` in the transitive BFS loop.)

3. **`src/client/wrap.rs`:**
   - Add helper:
     ```rust
     fn is_split_debuginfo_remote_supported(
         mode: Option<&str>,
         target_triple: &str,
         is_metadata_only: bool,
     ) -> bool {
         match mode {
             None | Some("off") => true,
             Some("packed" | "unpacked") => is_metadata_only || target_triple.contains("-apple-"),
             Some(_) => false,
         }
     }
     ```
   - In `run_wrap_inner`: move `let target_triple = classified.target_triple.clone().unwrap_or_else(|| toolchain.host_triple.clone());` up from line 605 to right after probing `toolchain` (line 462), then check `if !is_split_debuginfo_remote_supported(classified.split_debuginfo.as_deref(), &target_triple, classified.is_metadata_only)` → `tracing::debug!(...)` and fall back to `run_local_with_dag(...)` before `resolve_transitive_closure` (reusing `target_triple` below for `crate_time_key` and `ExecuteRequest`).
   - In `maybe_record_local_json_artifact` (lines 1178–1184): accept `ArtifactKind::Dylib` alongside `Rmeta | Rlib | So`:
     ```rust
     if !matches!(
         kind,
         ArtifactKind::Rmeta | ArtifactKind::Rlib | ArtifactKind::So | ArtifactKind::Dylib
     ) {
         return;
     }
     ```
   - In `format_cluster_status` (lines 1059–1064): display extra cross-targets when a toolchain supports targets beyond `tc.host_triple`, preserving exact output when only `tc.host_triple` is installed:
     ```rust
     w.toolchains
         .iter()
         .map(|tc| {
             let extras: Vec<&str> = tc
                 .target_triples
                 .iter()
                 .filter(|t| t.as_str() != tc.host_triple)
                 .map(String::as_str)
                 .collect();
             if extras.is_empty() {
                 format!("{} ({})", tc.rustc_release, tc.host_triple)
             } else {
                 format!(
                     "{} ({} [+{}])",
                     tc.rustc_release,
                     tc.host_triple,
                     extras.join(",")
                 )
             }
         })
         .collect::<Vec<_>>()
         .join(", ")
     ```

4. **`src/client/cargo_cmd.rs`:**
   - Add `pub fn extract_cargo_target(args: &[String]) -> Option<String>`:
     Scans `args` before `--`, returning the last non-empty value passed via `--target <triple>` or `--target=<triple>`. If `--target` is immediately followed by `"--"` (or is at the end of `args`), stop scanning (`break`) without capturing `"--"` as a target triple.
   - Update `matching_cluster_cores(status: &ClusterStatus, target_triple: &str) -> u32`:
     ```rust
     /// Sums `max_concurrent_jobs` across workers whose reported toolchains support `target_triple`.
     pub fn matching_cluster_cores(status: &ClusterStatus, target_triple: &str) -> u32 {
         status
             .workers
             .iter()
             .filter(|w| {
                 w.toolchains
                     .iter()
                     .any(|tc| tc.target_triples.iter().any(|t| t == target_triple))
             })
             .fold(0u32, |acc, w| acc.saturating_add(w.max_concurrent_jobs))
     }
     ```
   - In `run_cargo`: resolve effective target as:
     ```rust
     let effective_target = extract_cargo_target(cargo_args)
         .or_else(|| {
             client_env
                 .get("CARGO_BUILD_TARGET")
                 .filter(|s| !s.is_empty())
                 .cloned()
         })
         .unwrap_or_else(|| tc.host_triple.clone());
     let cluster_cores = matching_cluster_cores(&status, &effective_target);
     ```

5. **`docs/DESIGN.md`:**
   - Update bullets for `-C split-debuginfo` and `-L framework=` (lines 112 and 116) to document M4b support (`-C split-debuginfo=unpacked|packed` allowed on `*-apple-*` targets and metadata-only builds; `-L framework=<dir>` stripped on `lib`/`rlib`/metadata builds).

### Steps

1. Update `src/client/classify.rs` for `split_debuginfo` tracking, canonical `--target` stripping, and `-L framework=<dir>` stripping.
2. Update `src/client/dag.rs` with `ArtifactKind::Dylib` and `is_host_dylib()`.
3. Update `src/client/wrap.rs` with `is_split_debuginfo_remote_supported`, `.dylib` DAG recording, and `format_cluster_status` cross-target formatting.
4. Update `src/client/cargo_cmd.rs` with `extract_cargo_target` and target-triple `matching_cluster_cores`.
5. Update `docs/DESIGN.md` classifier bullets.
6. Add unit tests across `classify.rs`, `dag.rs`, `wrap.rs`, and `cargo_cmd.rs`.

### Tests

- `classify_strips_target_and_framework_and_records_split_debuginfo` (`src/client/classify.rs`):
  - `--target aarch64-apple-darwin` and `--target=aarch64-apple-darwin` set `target_triple = Some("aarch64-apple-darwin")` and are absent from `normalized_args`; `--target custom.json` remains `LocalOnly`.
  - `-L framework=/System/Library/Frameworks` and `-Lframework=/Library/Frameworks` are stripped from `normalized_args` while returning `RemoteEligible`; empty `-L framework=` returns `LocalOnly`.
  - `-C split-debuginfo=unpacked` and `-C split_debuginfo=packed` return `RemoteEligible` with `split_debuginfo == Some(...)`; invalid `-C split-debuginfo=bogus` returns `LocalOnly`.
- `dag_records_and_resolves_dylib_executable_without_has_so_inputs` (`src/client/dag.rs`):
  - `ArtifactKind::from_path(Path::new("libpm.dylib")) == ArtifactKind::Dylib` and `is_host_dylib() == true`.
  - Resolving a `.rlib` that depends on a `.dylib` (both sync and daemon-batched paths) marks the `.dylib` `is_executable == true`, `is_so == false`, and `has_so_inputs == false`.
- `wrap_split_debuginfo_policy_and_dylib_json_recording_and_status_cross_targets` (`src/client/wrap.rs`):
  - `is_split_debuginfo_remote_supported`: allows `unpacked`/`packed` on `aarch64-apple-darwin` and on `is_metadata_only == true` for Linux; rejects `unpacked`/`packed` on non-Apple compiled builds; always allows `None`/`"off"`.
  - `maybe_record_local_json_artifact` records `.dylib` with empty edges `[]` for proc-macro crates.
  - `format_cluster_status` prints `[+aarch64-apple-darwin]` when extra targets exist and omits it when only `host_triple` is present.
- `cargo_cmd_extracts_target_and_counts_cross_target_workers` (`src/client/cargo_cmd.rs`):
  - `extract_cargo_target` handles `--target <t>`, `--target=<t>`, last-flag-wins, and stops at `--`.
  - `matching_cluster_cores` counts Linux workers advertising `aarch64-apple-darwin` in `target_triples` and excludes workers that only advertise `x86_64-unknown-linux-gnu`.

### Done When

```bash
RUSTFLAGS="-D warnings" cargo test --lib client
cargo clippy --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo check --all-targets
```

- **Commit:** `feat(client): add macOS classifier support, .dylib DAG tracking, and target-aware cargo/status`

---

## Phase 4b.4 — Cross-Compilation & Cross-Host E2E Integration Tests

- **Goal:** Prove end-to-end pure-Rust `aarch64-apple-darwin` cross-compilation, cross-host client → Linux worker execution and Action Cache sharing, `.dylib` host-ABI isolation, and cross-target `InstallToolchain` dispatch.
- **Edit:**
  - `tests/m4b_cross_compile_e2e.rs`

### Steps

1. Create `tests/m4b_cross_compile_e2e.rs` reusing the real Coordinator + real Worker harness patterns from `tests/m3_cluster_e2e.rs` and `tests/m4a2_sched_opt_e2e.rs`, and `tests/m3_cluster_e2e.rs`'s `MockWorkerHandle` pattern (exposing `install_rx`, configurable `auto_install_toolchains`, and configurable `glibc_version`) for Tests 3–4. Sanitize spawned `cargo` env by removing `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `CARGO_INCREMENTAL`, `CARGO_BUILD_INCREMENTAL`, `CARGO_TARGET_DIR`, `CARGO_BUILD_TARGET_DIR`, `CARGO_BUILD_TARGET`, `CARGO_BUILD_JOBS`, `MAKEFLAGS`, `CARGO_MAKEFLAGS`, `MFLAGS`, `RUSTUP_TOOLCHAIN`, `RUSTC`, `MANY_RUSTS_*`, `RUSTC_WORKSPACE_WRAPPER`. Use `edition = "2021"` in fixture `Cargo.toml` files.
2. Implement helper `find_toolchain_with_target(target: &str) -> Option<DiscoveredToolchain>` using `many_rusts::worker::toolchain::discover_toolchains()`, returning the first discovered toolchain whose `info.target_triples` contains `target`. Test 1 pins `RUSTC=<tc.rustc_bin>` (with `RUSTUP_TOOLCHAIN` removed) so Cargo and the real Worker are guaranteed to use the exact same toolchain with `aarch64-apple-darwin` installed, and sets `MANY_RUSTS_COLOCATED_WORKER=1` and `MANY_RUSTS_HEDGE_DELAY_MS=0` so tiny test crates always execute remotely instead of falling back via `PreferLocal` or winning a speculative local hedge.
3. Implement a `recv_terminal_execute_event` helper that returns the full `ExecuteEvent` (preserving `remote_duration_ms`) for Test 2.
4. Write the 4 integration tests listed below.

### Tests

1. `e2e_cross_compile_cargo_darwin_dev_unpacked_and_release_with_cache`:
   - Calls `find_toolchain_with_target("aarch64-apple-darwin")`; if `None`, returns early with an informative `eprintln!` (on hosts with `rust-std-aarch64-apple-darwin`, runs completely).
   - Creates a 2-crate pure-Rust Cargo workspace (`core_lib` → `mid_lib`, `--crate-type lib`).
   - Starts real Coordinator + real Linux Worker.
   - Runs `CARGO_INCREMENTAL=0 cargo build --target aarch64-apple-darwin` through `many-rusts` with `RUSTC=<tc.rustc_bin>`, `MANY_RUSTS_COLOCATED_WORKER=1`, `MANY_RUSTS_HEDGE_DELAY_MS=0` (exercises `-C split-debuginfo=unpacked`, canonical `--target` stripping + worker `--target` injection, `.rmeta` pipelining, and `.rcgu.o` materialization); asserts success, `action_cache_entries >= 2`, and `libmid_lib-*.rlib` exists in `target/aarch64-apple-darwin/debug/deps`.
   - Runs `cargo clean` + second `CARGO_INCREMENTAL=0 cargo build --target aarch64-apple-darwin`; asserts `action_cache_hits >= 2`.
   - Runs `cargo build --release --target aarch64-apple-darwin` and `CARGO_INCREMENTAL=0 cargo check --target aarch64-apple-darwin` (same env); asserts both succeed with remote cache population.
2. `e2e_cross_host_simulated_darwin_client_executes_on_linux_worker_and_shares_action_cache`:
   - Starts real Coordinator + real Worker; selects `worker_tc = find_toolchain_with_target("aarch64-apple-darwin").unwrap_or_else(|| discover_toolchains().into_iter().next().expect("at least one local toolchain"))`.
   - Picks `target = "aarch64-apple-darwin"` if present in `worker_tc.info.target_triples`, else `worker_tc.info.host_triple` (so this test ALWAYS runs even on CI machines without `aarch64-apple-darwin`, while exercising real `--target aarch64-apple-darwin` injection whenever any installed toolchain supports it).
   - Picks `client1_host = if worker_tc.info.host_triple == "aarch64-apple-darwin" { "x86_64-unknown-linux-gnu" } else { "aarch64-apple-darwin" }` and `client2_host = worker_tc.info.host_triple.clone()` so the test exercises true cross-host scheduling and Action Cache sharing on both Linux and macOS hosts.
   - Uploads a minimal `src/lib.rs` to CAS and sends Request 1 with `host_triple = client1_host`, `target_triple = target`, `client_glibc = None`, and `normalized_args = ["--crate-name", "cross_demo", "--crate-type", "lib", "--emit=dep-info,metadata,link", "--out-dir", "/__many_rusts__/emit", "/__many_rusts__/src/lib.rs"]` (explicitly omitting `--target`, simulating a native foreign-host client!).
   - Asserts `Execute` succeeds on the real Worker (`exit_code == 0`, `.rlib` output present).
   - Sends Request 2 with `host_triple = client2_host` and identical `target_triple`, `normalized_args`, and inputs; asserts an immediate Action Cache hit (`action_cache_hits >= 1`, `ev.remote_duration_ms == 0`).
3. `e2e_dylib_proc_macro_enforces_host_abi_isolation_and_skips_linux_auto_install`:
   - Starts Coordinator + mock Linux worker (`host_triple = "x86_64-unknown-linux-gnu"`, `target_triples = ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]`, `auto_install_toolchains = true`).
   - Uploads `src/lib.rs` and `deps/0/libpm.dylib` to CAS and sends `ExecuteRequest` with `host_triple = "aarch64-apple-darwin"`, `target_triple = "aarch64-apple-darwin"`, `client_glibc = None`.
   - Asserts Coordinator returns `UnavailableReason`, does NOT assign to the Linux worker, and does NOT emit `InstallToolchain` to the Linux worker.
   - Connects a mock macOS worker (`host_triple = "aarch64-apple-darwin"`, `target_triples = ["aarch64-apple-darwin"]`, `glibc_version = None`); retries the same `ExecuteRequest` and asserts it IS assigned to and completed by the macOS worker.
4. `e2e_cross_target_auto_install_dispatched_to_linux_worker`:
   - Starts Coordinator + mock Linux worker (`host_triple = "x86_64-unknown-linux-gnu"`, `target_triples = ["x86_64-unknown-linux-gnu"]`, `auto_install_toolchains = true`).
   - Sends a pure-Rust `ExecuteRequest` (`host_triple = "aarch64-apple-darwin"`, `target_triple = "aarch64-apple-darwin"`, no `.so`/`.dylib`).
   - Asserts Coordinator returns `UnavailableReason` and sends `InstallToolchain` to the Linux worker with `requires_host_abi == false`, `target_triple == "aarch64-apple-darwin"`, and matching `commit_hash`.

### Done When

```bash
RUSTFLAGS="-D warnings" cargo test --test m4b_cross_compile_e2e
RUSTFLAGS="-D warnings" cargo test
cargo clippy --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo check --all-targets
```

- **Commit:** `test(cross): add Milestone 4b cross-compilation and cross-host E2E tests`
