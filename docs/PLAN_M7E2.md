# Plan: Milestone 7e-2 — BwoB `ClientVirtualSysroot` Bitcode Sharding (non-LTO `bin`/`test`)

## Summary

Milestone 7e-2 extends M7e-1 cross-arch LLVM bitcode CGU sharding to **non-LTO `bin` and `--test` targets** using `LinkMode::ClientVirtualSysroot`, unlocking native `aarch64` workers (`macbook-m4-vm`) for monolithic binaries/tests while staying 100% BwoB with zero local `.rlib` hydration and preserving `no_cache = true` for linked binaries. Shard 0 runs `rustc` with `-C linker-plugin-lto -C no-prepopulate-passes -C lto=no -C embed-bitcode=yes -C linker=many-rusts-lld-driver`, dispatches `.rcgu.bc` CGUs dynamically to remote bitcode workers (which need no sysroot, no `ld.lld`, and no host ABI), coordinates with `many-rusts-lld-driver` over a local Unix domain socket to swap every bitcode `.o` (including the allocator shim) for compiled native ELF `.o`s while stripping LTO linker flags (`-plugin-opt=*`, `--lto-*`, `-flto*`), and links remotely via `ld.lld` + client virtual sysroot (preserving reactive `LinkFallback` sysroot augmentation and M7c-2 overlapped live upload!).

## Prerequisites

- Base commit: `main` at `8851d95` (includes M7a, M7b, Trace Profiler, M7c-1a/1b, M7c-2a/2b, and M7e-1a/1b; Phases `7e2.1` and `7e2.2` anchor to symbols so they remain clean alongside M7c-3).
- Remote build/test hosts: `big-server-vm` (`RUSTC_WRAPPER="" ~/.cargo/bin/cargo`), `precision-5770-vm` (full `cargo test` + E2E + `clippy`), and `macbook-m4-vm` (`aarch64` cross-arch check). Never run `cargo` locally on `ragnarok`.
- No new external crate dependencies are required.

## Read First

- [docs/DESIGN_COLD_BUILDS.md](DESIGN_COLD_BUILDS.md) — §3.4 (M7e-2), §6 (Milestone 7e-2)
- [docs/SPIKE_M7E0.md](SPIKE_M7E0.md) — allocator shim bitcode `.rcgu.o` vs `rustc_link_symbols.rcgu.o` ELF
- [src/action_key.rs](../src/action_key.rs) — `analyze_bitcode_sharding`, `compute_bitcode_sharded_action_key`, `args_are_proc_macro`, `should_skip_action_cache`
- [src/client/wrap.rs](../src/client/wrap.rs) — `should_allow_cgu_sharding`, `allow_cgu_sharding`, `select_remote_link_mode`, `try_remote_execute`
- [src/coordinator/service.rs](../src/coordinator/service.rs) — `run_bitcode_sharded_attempt` (`JobEvent::LinkFallback`, `verify_and_pin_outputs_or_live`)
- [src/worker/lld_driver.rs](../src/worker/lld_driver.rs) — `translate_cc_args_to_lld`, `run_lld_driver_from_env`, `ENV_LLD_*`
- [src/worker/executor.rs](../src/worker/executor.rs) — `SysrootLldConfig`, `LocalProcessExecutor::execute` (bitcode Shard 0 loop, `lld_fallback.txt`, `DT_NEEDED`, `linked_glibc`)
- [src/worker/runner.rs](../src/worker/runner.rs) — `find_matching_toolchain_for_bitcode_shard0`, `run_assigned_job` (`allow_overlapped_upload`)

## What It Is, and What It Is Not

**What works when done:**
- `analyze_bitcode_sharding` accepts `LinkMode::ClientVirtualSysroot` non-LTO (`lto = off` / unset) `bin` and `--test` targets (strictly excluding `proc-macro`, `LinkMode::WorkerNativeLibc`, `-C lto=thin/fat/yes`, `-C codegen-units=1`, `-C opt-level=0`), sets `codegen_spec.embed_bitcode = false` for `bin`/`test` (avoiding wasted ThinLTO embedding), and `compute_bitcode_sharded_action_key` returns `None` for non-`LinkMode::None` requests (preserving `no_cache = true` for linked binaries).
- Client `wrap.rs` enables `allow_cgu_sharding` for non-proc-macro `ClientVirtualSysroot` invocations (both daemon and direct non-daemon paths), keeping `omit_output_blobs = false` and `no_cache = true`.
- Coordinator `run_bitcode_sharded_attempt` forwards genuine `JobEvent::LinkFallback` (with `missing_native_libs`) directly to the client for reactive sysroot augmentation while falling back to unsharded remote `ClientVirtualSysroot` on bitcode infrastructure errors (`JobEvent::Failed`), and accepts overlapped M7c-2 live uploads via `verify_and_pin_outputs_or_live`.
- `many-rusts-lld-driver` supports opt-in UDS `.o`-swap IPC (`MANY_RUSTS_LLD_BITCODE_IPC_SOCKET`) + LTO flag stripping (`-plugin-opt=*`, `--plugin-opt=*`, `--lto-*`, `-lto-*`, `-flto*`), detecting bitcode `.o`s via `LLVM_BITCODE_MAGIC`, swapping them for compiled ELF `.o`s from Shard 0 (including compiling the allocator shim locally on Shard 0), and separating bitcode IPC errors (`MANY_RUSTS_LLD_BITCODE_ERROR_FILE` → `ExecutionError`) from genuine sysroot/linker `LinkFallback` (`MANY_RUSTS_LLD_FALLBACK_FILE`).
- 4-test end-to-end suite (`tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`) covering cross-arch BwoB `bin` & `--test` sharding, reactive `LinkFallback` sysroot augmentation, Shard 0 disconnect fallback to unsharded remote `ClientVirtualSysroot`, and `-C lto=thin` exclusion (paired with unit tests in `lld_driver.rs` & `executor.rs` covering UDS `.o`-swap & `bc_lld_err.txt` vs `LinkFallback` separation).

**What is out of scope:**
- Cross-module `bin`/`test` ThinLTO (`-C lto=thin`) and fat-LTO (`cgu=1`).
- `LinkMode::WorkerNativeLibc` or `proc-macro` bitcode sharding.

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D5** | Unlock native `aarch64` workers for `x86_64` proc-macro-heavy non-LTO `bin`/`test` targets via BwoB `ClientVirtualSysroot` bitcode sharding (`M7e-2`). |

## Versions

No new external crate dependencies are added in Milestone 7e-2.

## Phase Dependency Graph

```text
  Phase 7e2.1 (Eligibility, Client & Coordinator:
               src/action_key.rs, src/client/wrap.rs, src/coordinator/service.rs)
        │                                       (runs IN PARALLEL with 7e2.2!)
  Phase 7e2.2 (Worker lld_driver UDS swap & Shard 0 ClientVirtualSysroot execution:
               src/worker/lld_driver.rs, src/worker/executor.rs, src/worker/runner.rs)
        │
        └──────────────────┬───────────────────┘
                           ▼
  Phase 7e2.3 (E2E Suite: tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs)
```

- **Phases 7e2.1** and **7e2.2** have strictly disjoint **Edit** lists and run **in parallel**!

---

## Phase 7e2.1 — `ClientVirtualSysroot` Bitcode Eligibility, Client Gate & Coordinator `LinkFallback` Forwarding

### Goal
Widen `analyze_bitcode_sharding` for non-LTO `ClientVirtualSysroot` `bin`/`test` targets (forcing `embed_bitcode = false` and `compute_bitcode_sharded_action_key = None`), lift the client `!is_remote_link` sharding gate in `src/client/wrap.rs` for non-proc-macro `ClientVirtualSysroot`, and forward genuine `JobEvent::LinkFallback` + allow overlapped live uploads in `run_bitcode_sharded_attempt`.

### Edit
- `src/action_key.rs`
- `src/client/wrap.rs`
- `src/coordinator/service.rs`

### Contracts

In `src/action_key.rs`:
- In `analyze_bitcode_sharding(req: &ExecuteRequest) -> BitcodeShardingAnalysis`:
  - Widen the `link_mode` check to accept BOTH `LinkMode::None as i32` AND `LinkMode::ClientVirtualSysroot as i32` (rejecting `LinkMode::WorkerNativeLibc` and unknown modes).
  - Track `let is_client_virtual_sysroot = req.link_mode == LinkMode::ClientVirtualSysroot as i32;`.
  - Crate-type & `--test` eligibility (and **remove** the standalone `is_test ||` rejection at `src/action_key.rs:613` since `is_test` is now enforced inside `crate_type_ok`!):
    - If `!is_client_virtual_sysroot` (`LinkMode::None`): unchanged (`!is_test && !crate_types.is_empty() && crate_types.iter().all(|ct| ct == "lib" || ct == "rlib")`).
    - If `is_client_virtual_sysroot`: strictly exclude `args_are_proc_macro(&req.normalized_args)`, and accept iff:
      - `bin`: `!is_test && (crate_types.is_empty() || (crate_types.len() == 1 && crate_types[0] == "bin"))`
      - OR `test`: `is_test && crate_types.iter().all(|ct| ct == "bin")`
  - Set `embed_bitcode: if is_client_virtual_sysroot { false } else { embed_bitcode }` on `BitcodeCodeGenSpec` (linked binaries never need `.llvmbc` embedded in their `.o`s, avoiding wasted ThinLTO embedding on remote workers).
- In `compute_bitcode_sharded_action_key(req: &ExecuteRequest) -> Option<String>`:
  - Immediately return `None` when `req.link_mode != LinkMode::None as i32` (binaries/tests are never cached in Action Cache).

In `src/client/wrap.rs`:
- Daemon path (where `allow_cgu_sharding` is computed):
  - Allow `allow_cgu_sharding` when `(!is_remote_link || (selected_link_mode == Some(LinkMode::ClientVirtualSysroot) && !classified.is_proc_macro_crate)) && should_allow_cgu_sharding(config.client.cgu_sharding, classified.is_metadata_only)`.
- Direct non-daemon path (`try_remote_execute` at `src/client/wrap.rs:5336`, which takes `is_proc_macro_crate: bool` and has no `classified` in scope — remote link kinds always require `is_compiled_emit`, so `is_metadata_only == false`):
  - Inside `if selected == LinkMode::ClientVirtualSysroot`: add `if !is_proc_macro_crate { req.allow_cgu_sharding = should_allow_cgu_sharding(config.client.cgu_sharding, false); }`.

In `src/coordinator/service.rs`:
- In `run_bitcode_sharded_attempt`:
  - Handle `Some(JobEvent::LinkFallback { reason, missing_native_libs })` BEFORE the generic `other` fallback arm (and **remove** the now-unreachable `Some(JobEvent::LinkFallback { reason, .. }) => reason,` sub-arm inside `other` at `src/coordinator/service.rs:2746` so `clippy -D warnings` passes!): abort `broker_tasks`, drop `cleanup_guard`, send `execute_event::Event::LinkFallback(LinkFallbackEvent { reason, missing_native_libs })` on `tx`, and return `ShardedAttemptOutcome::Done` (so client reactive sysroot augmentation works seamlessly instead of retrying unsharded!).
  - On `JobEvent::Completed` (`exit_code == 0`): replace `verify_and_pin_outputs(&state.cas, &result.outputs)` with `verify_and_pin_outputs_or_live(state, &result.outputs, should_allow_overlapped_upload(req))` so M7e-2 uncached materialized binaries also benefit from M7c-2 overlapped live upload cut-through!
- In `run_execute_task` (`src/coordinator/service.rs:3380`, `AssignDecision::NoEligibleWorker` arm):
  - When `attempted_sharded && exclude_worker_id.is_some()` hits `AssignDecision::NoEligibleWorker` (e.g., a 1-`x86_64` + 1-`aarch64` cluster where Shard 0's `x86_64` worker is the sole `ClientVirtualSysroot` worker and suffered a bitcode-only IPC error), clear `exclude_worker_id = None`, drop/reset `waiter = None;` (avoiding use-of-moved-value on `drop(waiter)` before looping!), and retry `try_assign_job_for_waiter` once (preferring a different healthy worker first whenever one exists, while falling back to unsharded remote execution on Shard 0's worker rather than hydrating BwoB stubs locally when it is the sole eligible worker!).

### Steps
1. Update `analyze_bitcode_sharding` and `compute_bitcode_sharded_action_key` + unit tests in `src/action_key.rs`.
2. Lift the `allow_cgu_sharding` gate for non-proc-macro `ClientVirtualSysroot` in `src/client/wrap.rs`.
3. Add explicit `JobEvent::LinkFallback` forwarding, `verify_and_pin_outputs_or_live`, and the `attempted_sharded && exclude_worker_id.is_some()` `NoEligibleWorker` retry in `src/coordinator/service.rs` (+ unit tests).

### Tests
- In `src/action_key.rs`:
  - `bitcode_sharding_analysis_client_virtual_sysroot_bin_and_test`: verifies eligible for `ClientVirtualSysroot` `bin` (both explicit `--crate-type bin` and implicit empty crate-types) and `--test` with `opt-level=2`, `embed_bitcode == false`, `compute_bitcode_sharded_action_key == None`; rejects `proc-macro`, `WorkerNativeLibc`, `-C lto=thin`, `-C lto=fat`, `-C codegen-units=1`, `-C opt-level=0`, and `LinkMode::None` `--test`/`bin`.
- In `src/coordinator/service.rs`:
  - `coordinator_bitcode_sharding_forwards_link_fallback_directly_to_client`: verifies `JobEvent::LinkFallback { missing_native_libs: ["libfoo.so.1"] }` cancels active bitcode tasks and forwards `ExecuteEvent::LinkFallback` directly to the client with zero unsharded retry.
  - `coordinator_bitcode_sharding_sole_worker_failure_retries_unsharded_on_same_worker`: verifies when the sole eligible `ClientVirtualSysroot` worker fails bitcode Shard 0 with `JobEvent::Failed`, clearing `exclude_worker_id` retries unsharded remotely on that worker instead of returning `UnavailableReason`.

### Done When
- `cargo test --lib action_key::tests` passes.
- `cargo test --lib client::wrap::tests` passes.
- `cargo test --lib coordinator::service::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7e-2): enable ClientVirtualSysroot bin/test bitcode sharding eligibility and LinkFallback forwarding`

---

## Phase 7e2.2 — `lld_driver` UDS Bitcode `.o` Swap, LTO Flag Stripping & Shard 0 `ClientVirtualSysroot` Execution

### Goal
Add opt-in LTO flag stripping and UDS `.o`-swap IPC in `many-rusts-lld-driver`, and wire Shard 0's UDS listener, allocator-shim local compile fallback, error sentinel separation, and `ClientVirtualSysroot` toolchain/overlap support in `src/worker/executor.rs` and `src/worker/runner.rs`.

### Edit
- `src/worker/lld_driver.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`

### Contracts

In `src/worker/lld_driver.rs`:
- New constants:
  - `pub const ENV_LLD_BITCODE_IPC_SOCKET: &str = "MANY_RUSTS_LLD_BITCODE_IPC_SOCKET";`
  - `pub const ENV_LLD_BITCODE_ERROR_FILE: &str = "MANY_RUSTS_LLD_BITCODE_ERROR_FILE";`
- Wire JSON protocol structs (`#[derive(Debug, Serialize, Deserialize)]`):
  ```rust
  #[derive(Debug, serde::Serialize, serde::Deserialize)]
  pub struct LldBitcodeSwapRequest {
      pub bitcode_objects: Vec<String>,
  }

  #[derive(Debug, serde::Serialize, serde::Deserialize)]
  pub struct LldBitcodeSwapResponse {
      pub ok: bool,
      pub replacements: HashMap<String, String>,
      pub error: Option<String>,
  }
  ```
- Add helper `pub fn translate_cc_args_to_lld_with_options(args: &[String], lld_bin: &Path, sysroot_dir: &Path, rustc_sysroot: &Path, meta: &SysrootMetadata, strip_lto_flags: bool) -> Result<(Vec<String>, Vec<String>), LldDriverError>` (keeping existing 5-arg `translate_cc_args_to_lld` calling it with `strip_lto_flags = false` so zero existing callers/tests break!).
  - When `strip_lto_flags == true`, strip LTO plugin flags emitted by `rustc -C linker-plugin-lto` across top-level args, `-Xlinker <arg>`, AND `-Wl,<csv>` tokens:
    - Single-token flags: `-plugin-opt=*`, `--plugin-opt=*`, `--lto-*`, `-lto-*`, `-flto`, `-flto=*`.
    - Two-token flags (consuming the next arg/token): `-plugin-opt <val>`, `--plugin-opt <val>` (including the 4-token `-Xlinker -plugin-opt -Xlinker <val>` form mirroring `-Xlinker -L -Xlinker <dir>` at `src/worker/lld_driver.rs:499–514`; if a dangling `-Xlinker -plugin-opt` is not followed by `-Xlinker <val>`, simply drop `-Xlinker -plugin-opt` without consuming an unrelated arg).
- Helper `fn collect_bitcode_object_arg_indices(lld_args: &[String], cwd: &Path) -> Vec<(usize, PathBuf)>`:
  - Iterates `lld_args` skipping values of value-taking flags (`-o`, `--output`, `-L`, `--library-path`, `-library-path`, `--dynamic-linker`, `-dynamic-linker`, `-soname`, `--soname`, `-h`, `-rpath`, `--rpath`, `--version-script`, `-version-script`, `-z`, `-u`, `--undefined`, `-e`, `--entry`, `-m`, `-l`, `--library`, `-Map`, `--Map`); for any positional arg not starting with `'-'` whose filename ends with `.o`, resolves relative paths against `cwd`, opens and reads exact 4 bytes via `file.read_exact(&mut magic)` (ignoring short/unreadable files), and includes `(idx, abs_path)` iff `magic == crate::worker::bitcode::LLVM_BITCODE_MAGIC`!
- In `run_lld_driver_from_env(args: &[String])` (extracting private `run_lld_driver_inner(args, lld_bin, sysroot_dir, rustc_sysroot, fallback_ref, bitcode_ipc_sock, bitcode_err_file) -> i32` so Rust 2024 unit tests exercise exit code `3` and `ENV_LLD_BITCODE_ERROR_FILE` vs `ENV_LLD_FALLBACK_FILE` without `unsafe` process-global `std::env::set_var`!):
  - Read optional `bitcode_ipc_sock = std::env::var_os(ENV_LLD_BITCODE_IPC_SOCKET).filter(|v| !v.is_empty()).map(PathBuf::from)` and `bitcode_err_file = std::env::var_os(ENV_LLD_BITCODE_ERROR_FILE).filter(|v| !v.is_empty()).map(PathBuf::from)`.
  - Call `translate_cc_args_to_lld_with_options(..., bitcode_ipc_sock.is_some())`.
  - If `let Some(sock_path) = bitcode_ipc_sock`:
    - Resolve `cwd = std::env::current_dir()`, call `let targets = collect_bitcode_object_arg_indices(&lld_args, &cwd);`.
    - If `!targets.is_empty()`:
      - Deduplicate `bitcode_objects: Vec<String>` (preserving order) before sending.
      - Connect via `std::os::unix::net::UnixStream::connect(&sock_path)` (set read/write timeouts e.g. 600s), send JSON `LldBitcodeSwapRequest { bitcode_objects }` + `\n` + `flush()`, read 1 response line via `BufReader::read_line` (capped at `4 MiB` via `.take(4 * 1024 * 1024)`), parse `LldBitcodeSwapResponse`.
      - On ANY connect/IO/JSON error, `!resp.ok`, or missing key in `resp.replacements`: write the error message to `bitcode_err_file` (NOT `fallback_file`!) and return exit code `3`!
      - Otherwise replace `lld_args[idx] = replacement` for every `(idx, abs_path)` in `targets`.
  - Proceed to `@rsp` batching + `Command::new(&lld_bin)` as before (preserving `ENV_LLD_FALLBACK_FILE` and `ld.lld` stderr for genuine linker/sysroot errors!).

In `src/worker/executor.rs`:
- When `ctx.bitcode_shard.is_some() && ctx.link_mode == LinkMode::ClientVirtualSysroot`:
  - Ensure `ctx.sysroot_lld` is present (already validated by `SysrootLldConfig` setup).
  - Bind the UDS socket in **`std::env::temp_dir().join(format!("mr-bc-lld-{}.sock", &Uuid::new_v4().simple().to_string()[..16]))`** (staying well under Linux's 108-byte `SUN_LEN` limit regardless of `--data-dir` length, matching `src/worker/runner.rs:3450–3453`!) guarded by a small `UnlinkOnDrop` RAII guard (always unlinking the socket on drop/early-return/cancel/timeout!), and define `let bc_lld_err_path = ctx.sandbox.job_dir.join("bc_lld_err.txt");` plus local `let mut bc_lld_swap_err: Option<String> = None;`.
  - Pass `ENV_LLD_BITCODE_IPC_SOCKET = bc_lld_sock_path` and `ENV_LLD_BITCODE_ERROR_FILE = bc_lld_err_path` on the `rustc` child `Command`!
  - Store `bc_lld_listener: Option<tokio::net::UnixListener>` (`Some` for `ClientVirtualSysroot` Bitcode Shard 0, `None` for `rlib`).
  - In the `rustc` `'rustc_wait: loop` `tokio::select!`, add an **irrefutable** accept arm `accept_res = async { bc_lld_listener.as_ref().expect("checked").accept().await }, if bc_lld_listener.is_some() && !lld_swap_handled =>` (setting `lld_swap_handled = true`):
    - On `Err(e)`: record `bc_lld_swap_err = Some(format!("bitcode lld IPC accept failed: {e}"))` (do not silently ignore!).
    - On `Ok((mut stream, _))`:
      1. Read 1 JSON line (`LldBitcodeSwapRequest`, capped at `4 MiB` via `AsyncReadExt::take(4 * 1024 * 1024)`) from `stream` raced with `cancel_fut`, `sleep(timeout)`, and `child.wait()`. (On `child.wait()` completion: disarm `pg_guard` and `break 'rustc_wait status`; on cancel/timeout: kill child process group, await `child.wait()`, disarm `pg_guard`, return `ExecutionError`; on read/parse error: record `bc_lld_swap_err = Some(...)` and send `ok: false` response!)
      2. Stop `watcher_stop`, await `watcher_handle` (raced with `cancel_fut`, `sleep(timeout)`, and `child.wait()` — handling cancel/timeout/child-exit identically!), and drain all remaining paths from `bc_path_rx` through `handle_bc_path`.
      3. Finish awaiting all `pending_remote` (via `result_rx` if `!result_rx_closed`) and all `bg_tasks` (still racing `cancel_fut`, `sleep(timeout)`, `result_rx`, `bg_tasks`, and `child.wait()` — on `child.wait()` disarm `pg_guard` and `break 'rustc_wait status`; on cancel/timeout/`LocalFailed`/`JoinSet` panic: kill child PG, await `child.wait()`, disarm `pg_guard`, return `ExecutionError`!).
      4. Build `replacements: HashMap<String, String>` inside `spawn_blocking` (raced with `cancel_fut`/`sleep`/`child.wait()`):
         - For each unique `obj_path_str` in `req.bitcode_objects`: extract filename (e.g., `foo.foo.<hash>-cgu.0.rcgu.o` or allocator shim), look up via `match_rlib_member_to_cgu(file_name, &compiled_objs)`.
         - If found: insert `(obj_path_str, elf_path.to_string_lossy().into_owned())`.
         - If NOT found (e.g., allocator shim `.rcgu.o` generated during `link_binary`): read `obj_path_str` bytes, verify `is_llvm_bitcode_bytes`, compile locally via `compile_bc_to_obj(&llvm_lib_path, &bytes, &codegen_spec)`, write to `bc_obj_dir.join(format!("shim-{idx}.o"))`, and insert into `replacements`!
      5. Write `serde_json::to_string(&LldBitcodeSwapResponse { ok: true, replacements, error: None }) + "\n"` (or `ok: false, error: Some(...)` while recording `bc_lld_swap_err = Some(...)`) to `stream` and flush/shutdown (recording `bc_lld_swap_err` if write/flush fails too!).
  - After `rustc` exits (immediately after extracting `exit_code`, **BEFORE** `if exit_code != 0`, `fallback_sentinel_path`, and `parse_lld_missing_native_libs`!):
    - Check **`if bc_lld_err_path.exists() || bc_lld_swap_err.is_some()`**: abort/drain `bc_driver` if still active and return `ExecutionOutcome::ExecutionError(format!("bitcode lld swap failed: {msg}"))` (triggering coordinator unsharded remote `ClientVirtualSysroot` retry, NEVER misclassifying a bitcode IPC error as `LinkFallback` or letting an anomalous exit-0 slip through!).
    - On `exit_code == 0`: guard existing `reconcile_and_repack_bitcode_rlibs` with `if ctx.link_mode != LinkMode::ClientVirtualSysroot` (output is already a linked native ELF binary/test!; existing synthetic `*.bc` deletion at `:1960–1988` and synthetic `llvm-bc` stderr filtering at `:1783–1785` already handle cleanup!). Continue through existing `ClientVirtualSysroot` ELF `DT_NEEDED` check + `linked_glibc` + upload!

In `src/worker/runner.rs`:
- Verify `find_matching_toolchain_inner(..., Some(target_arch))` enforces BOTH `supports_sysroot_lld_linking` (`lld_bin.is_file()`) AND `bitcode_sharding_supported` (`llvm_lib_path.is_file()`) on the **same** `DiscoveredToolchain` entry when `req.link_mode == LinkMode::ClientVirtualSysroot as i32` (it already enforces `require_lld` for `ClientVirtualSysroot` inside `find_matching_toolchain_inner`, so verify & unit-test this explicitly!).
- In `run_assigned_job`: allow M7c-2 overlapped live upload for `ClientVirtualSysroot` Bitcode Shard 0 (`let allow_overlapped_upload = should_allow_overlapped_upload(&req) && validated_shard.is_none();` — note `should_allow_overlapped_upload` is already `false` for cached `rlib`s and `true` for uncached materialized `ClientVirtualSysroot` binaries!).

### Steps
1. Add `ENV_LLD_BITCODE_IPC_SOCKET`, `ENV_LLD_BITCODE_ERROR_FILE`, `LldBitcodeSwapRequest`/`Response`, `translate_cc_args_to_lld_with_options`, `collect_bitcode_object_arg_indices`, and UDS swap logic in `src/worker/lld_driver.rs`.
2. Wire Shard 0 `ClientVirtualSysroot` UDS listener, allocator-shim compile fallback, `bc_lld_err.txt` check, and skipping `.rlib` repack in `src/worker/executor.rs`.
3. Allow M7c-2 overlapped upload on `ClientVirtualSysroot` Bitcode Shard 0 and add unit test verifying `find_matching_toolchain_for_bitcode_shard0` requires BOTH `lld_bin` and `llvm_lib_path` on the same toolchain in `src/worker/runner.rs`.

### Tests
- In `src/worker/lld_driver.rs`:
  - `lld_driver_strips_lto_plugin_flags_and_detects_bitcode_objects`: verifies `-Wl,-plugin-opt=O2,-plugin-opt=mcpu=x86-64`, `-Xlinker -plugin-opt -Xlinker O3`, `--lto-O2`, `-flto=thin` are stripped iff `strip_lto_flags == true` while preserving regular flags and `.o`/`.rlib` args; verifies `collect_bitcode_object_arg_indices` selects files starting with `LLVM_BITCODE_MAGIC` and skips ELF `.o` files and `-o <out>` values.
  - `lld_driver_uds_bitcode_swap_succeeds_and_separates_ipc_error_from_fallback`: spins up a local `UnixListener` and tests (a) successful UDS `.o`-swap rewriting `lld_args` and (b) IPC / `ok: false` response writing `ENV_LLD_BITCODE_ERROR_FILE` (and **NOT** `ENV_LLD_FALLBACK_FILE`) with exit code `3`.
- In `src/worker/executor.rs`:
  - `executor_bitcode_lld_error_sentinel_returns_execution_error_not_link_fallback`: runs a fake `rustc` script under `LinkMode::ClientVirtualSysroot` + `bitcode_shard` that writes BOTH `ENV_LLD_BITCODE_ERROR_FILE` and `ENV_LLD_FALLBACK_FILE` + `"linking with ... failed"` stderr and exits non-zero; asserts `LocalProcessExecutor::execute` returns `ExecutionOutcome::ExecutionError` (NOT `ExecutionOutcome::LinkFallback`).
- In `src/worker/runner.rs`:
  - `find_matching_toolchain_for_bitcode_shard0_requires_both_lld_and_llvm_for_virtual_sysroot`: verifies `ClientVirtualSysroot` Shard 0 matches only a toolchain having BOTH `supports_sysroot_lld_linking` (`lld_bin`) and `bitcode_sharding_supported` (`llvm_lib_path`).

### Done When
- `cargo test --lib worker::lld_driver::tests` passes.
- `cargo test --lib worker::executor::tests` passes.
- `cargo test --lib worker::runner::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7e-2): add lld_driver bitcode .o UDS swap, LTO flag stripping, and Shard 0 virtual-sysroot link`

---

## Phase 7e2.3 — BwoB `ClientVirtualSysroot` Bitcode Sharding E2E Suite

### Goal
Verify end-to-end BwoB `ClientVirtualSysroot` cross-arch bitcode sharding for non-LTO `bin` and `--test` targets, reactive sysroot augmentation, bitcode error fallback, and ThinLTO exclusion.

### Edit
- `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs` (new)

### Contracts & Tests

Create `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs` (starting with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` matching `tests/m6d1_sysroot_lld_e2e.rs:1`!) with 4 end-to-end tests (reusing `TestCoordinator` / `WritableTempDir` / `run_worker_with_shutdown_with_driver_exe(..., Some(PathBuf::from(MANY_RUSTS_BIN)))` from `tests/m6d1_sysroot_lld_e2e.rs:270,339` — NOT `run_worker_with_shutdown`, which would symlink `many-rusts-lld-driver` to the test harness binary! — plus `ClientTestEnv` / `build_base_sysroot` and `tests/m6d2_external_libs_e2e.rs:1726` `#[link(name = "...")]` + `LD_LIBRARY_PATH` pattern for Test 2, with `enable_bitcode_sharding = true`, `cgu_shard_min_duration_ms = 0`, selecting/waiting for a host toolchain having **BOTH** `bitcode_sharding_supported && llvm_lib_path.is_file()` AND `supports_sysroot_lld_linking && lld_bin.is_file()`, and passing `RUSTUP_TOOLCHAIN` if set):
1. **`m7e2_e2e_bwob_cargo_release_bin_and_test_cross_arch_bitcode_sharded_zero_rlib_downloads`:**
   - Starts real host worker (`RealWorkerHandle`, with `rust-lld` + `libLLVM.so`) + simulated opposite-arch remote bitcode worker (`host_triple = opposite_triple`, `target_triples = [opposite_triple]`, `supports_sysroot_lld_linking = false`, `supports_tree_bundles = false`, `bitcode_sharding_supported = true`, `llvm_targets` containing host arch, invoking real `compile_bc_to_obj` and recording compiled `cgu_id`s!).
   - Builds a Cargo workspace (`lib_dep` + `app_bin` with multiple modules + a separate multi-module integration test `tests/it_test.rs`) with `many-rusts cargo build --release` AND `many-rusts cargo test --release --no-run` under **BwoB (`MANY_RUSTS_BWOB=1`)**:
     - Asserts `lib_dep.rlib` remains a BwoB stub on client disk (zero `.rlib` hydration!),
     - Snapshots compiled `cgu_id`s between `cargo build` and `cargo test` and asserts the simulated opposite-arch worker compiled `>= 1` CGU for `app_bin` AND `>= 1` CGU for `it_test` (despite having NO `lld` and NO `tree_bundles`!),
     - Runs both the linked `app_bin` executable AND the linked `it_test` binary on the host and verifies expected output & exit code 0!
     - Asserts `app_bin` is NOT cached in Action Cache (`no_cache = true`).
2. **`m7e2_e2e_client_virtual_sysroot_bitcode_sharded_reactive_link_fallback`:**
   - Compiles a binary referencing an external dynamic library via `#[link(name = "...")]` under BwoB + cross-arch bitcode sharding; verifies Shard 0's `ld.lld` returns `LinkFallback { missing_native_libs }`, coordinator forwards it directly to the client, client augments its virtual sysroot and retries once, and the final linked binary runs cleanly!
3. **`m7e2_e2e_client_virtual_sysroot_shard0_disconnect_falls_back_unsharded_remote`:**
   - Uses a single-crate binary (or builds `lib_dep` first before connecting the disconnecting mock Shard 0 so the mock Shard 0 deterministically receives `app_bin`'s `ClientVirtualSysroot` `AssignJob` with `bitcode_shard_spec.is_some()`!): connects a higher-ranked mock Shard 0 worker (advertising `supports_sysroot_lld_linking = true`, `supports_tree_bundles = true`, `bitcode_sharding_supported = true`) that disconnects on `AssignJob` + a healthy real worker + opposite-arch bitcode worker; verifies coordinator falls back transparently to unsharded remote `ClientVirtualSysroot` linking on the real worker and produces a runnable binary (still 100% BwoB!).
4. **`m7e2_e2e_thin_lto_bin_excluded_from_bitcode_sharding_links_unsharded`:**
   - Builds a `ClientVirtualSysroot` binary with `-C lto=thin`; verifies `was_sharded == false`, zero `BitcodeCguTask`s dispatched to the opposite-arch worker, and the binary links and runs cleanly unsharded.

### Steps
1. Create `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs` implementing all 4 E2E tests.
2. Run `cargo test --test m7e2_bwob_bin_bitcode_sharding_e2e`, full `cargo test`, and `cargo clippy --all-targets -- -D warnings` on `precision-5770-vm` (and run `m7e2_bwob_bin_bitcode_sharding_e2e` on `macbook-m4-vm` for `aarch64` verification).

### Done When
- `cargo test --test m7e2_bwob_bin_bitcode_sharding_e2e` passes (4/4).
- Full `cargo test` passes across all unit and E2E suites.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`test(m7e-2): add end-to-end BwoB ClientVirtualSysroot bitcode sharding tests`
