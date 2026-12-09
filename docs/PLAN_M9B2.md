# Plan M9b-2 — Sandboxed Bitcode CGU Helper Subprocess (`linux-ns` Bitcode Sharding)

## Summary

Milestone M9b-2 re-enables distributed LLVM bitcode sharding (`bitcode_sharding_supported = true`) on `sandbox_mode = "linux-ns"` multi-tenant cloud workers without exposing the host worker daemon to untrusted `libLLVM` parsing, thin-archive `ar` symlink escapes, or host filesystem reads. It adds a hidden, zero-Tokio internal helper invocation (`many-rusts __internal-bitcode-compile`), runs it inside a fresh per-CGU `bwrap --unshare-all` sandbox with RO `libLLVM`/`input.bc`/`spec.json`, concurrent stderr draining, process-group timeout/drop cleanup, and RW `output.o` read back strictly through `safe_fs`, routes **all 4** `compile_bc_to_obj` call sites through this sandboxed runner in `linux-ns` mode, mounts `bc_objs` RO and the LLD bitcode IPC Unix socket into shard-0's `bwrap` container, hardens `LldBitcodeSwapRequest`, `inotify` `.rcgu.bc`, and `b"!<arch>\n"` `.rlib` repacking with `safe_fs` no-symlink confinement, and keeps nightly CGU plugin sharding (`cgu_sharding_supported = false`) strictly disabled in `linux-ns` mode.

## Prerequisites

- Base: M9b-1 merged into `main` (uses `src/worker/bwrap.rs` and `src/worker/safe_fs.rs` from Phase 9b1.3 `fbf36f3`).
- Remote build/test host with working `bubblewrap`: **`big-server-vm`** (`bubblewrap 0.11.1` verified) — **never** run `cargo` or `rustc` locally on `ragnarok`.

## Read first

- `docs/DESIGN_M9_CLOUD_SERVICE.md` §3.3, §4 (D13), §6 (M9b-2)
- `src/cli.rs` (`Invocation`, `parse_invocation` lines 239–296, exhaustive `Invocation` matches in `cli::tests` at lines 319–578)
- `src/main.rs` (`fn run() -> anyhow::Result<i32>`, lines 24–72)
- `src/worker/bitcode.rs` (`BitcodeCodeGenSpec` lines 33–48, `list_rlib_members`/`extract_rlib_member`/`repack_rlib_with_objects` 444–583, `compile_bc_to_obj` 886–1096 / 1288–1294)
- `src/worker/bwrap.rs` (`WorkerSandboxMode`, `BwrapMountSpec`, `append_base_system_ro_mounts`, `seed_base_mounted_ro`, `maybe_mount_ro_dir(args, mounted_ro, dir)`, `build_bwrap_rustc_command`, test literal at line 440)
- `src/worker/safe_fs.rs` (`open_confined_regular_file`, `read_opened_file_bounded`, `resolve_rel_under_root`)
- `src/worker/lld_driver.rs` (`ENV_LLD_BITCODE_IPC_SOCKET`, `ENV_LLD_BITCODE_ERROR_FILE`, `LldBitcodeSwapRequest`, `LldBitcodeSwapResponse`, lines 11–34, 845–1012)
- `src/worker/executor.rs` (`build_bitcode_lld_swap_replacements` 680–718, `match_rlib_member_to_cgu` 811–840, `BitcodeDriverState`/`spawn_local_compile`/`spawn_emit_cgu` 860–996, `reconcile_and_repack_bitcode_rlibs` 1227–1274, `LocalProcessExecutor::execute` 1355–1720, 2240–2280, 2675–2735, `vanished_transient_rcgu_bc_is_ignored_cleanly` 6354–6438)
- `src/worker/runner.rs` (lines 1710–1875, 2340–2620, 3241–3630, unit test call sites at 7490, 7660, 7730, 8673–8803)
- `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs` (lines 244–256, 1631–1680)

## What it is, and what it is not

**What works when done:**
- `linux-ns` workers with a valid helper executable (`driver_target_exe`) advertise `bitcode_sharding_supported = true` and `llvm_targets` while keeping `cgu_sharding_supported = false` (nightly CGU plugin stays disabled).
- All 4 `compile_bc_to_obj` sites (peer `run_bitcode_cgu_task`, shard-0 `spawn_local_compile`, shard-0 `build_bitcode_lld_swap_replacements`, shard-0 `reconcile_and_repack_bitcode_rlibs`) execute `libLLVM` strictly inside a fresh `bwrap --unshare-all` subprocess in `linux-ns` mode (and stay fast in-process in `sandbox_mode = "none"`).
- Shard-0's `bwrap` `rustc` + `many-rusts-lld-driver` communicate with the host worker over a bind-mounted pathname UDS (`/__many_rusts__/bc_lld.sock`, `0o600` on host), read host-compiled `.o` files from RO `/__many_rusts__/bc_objs`, and write swap errors to `/__many_rusts__/ctl/bc_lld_err.txt`.
- Every `.bc`/`.o` path received from `inotify` or `LldBitcodeSwapRequest` is confined to `emit_dir` / `tmp_dir` and read strictly via `safe_fs::open_confined_regular_file` + bounded read (blocking symlink/FIFO/arbitrary-path exfiltration).
- `.rlib` repacking rejects any non-regular entry in `emit_dir` and strictly verifies the 8-byte `b"!<arch>\n"` header (closing GNU thin-archive `!<thin>\n` host symlink escapes) and bounds `ar p` extraction.
- A crash (`SIGSEGV`/`SIGABRT`) or hang inside `libLLVM` on malformed bitcode stays isolated to the ephemeral helper subprocess without harming the worker daemon.

**Out of scope:**
- Re-enabling nightly CGU plugin sharding in `linux-ns` mode (explicitly forbidden by D13).
- Coordinator fair scheduling, quotas, and metering (M9d).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| **D13 / User Decision #1** | Never run `libLLVM` `compile_bc_to_obj` in-process on untrusted bitcode in `linux-ns` mode; wrap all 4 call sites in a `bwrap --unshare-all` helper subprocess with RO inputs and `safe_fs` read-back. |

## Versions

No new dependencies are added in M9b-2 (reuses existing `serde`, `serde_json`, `tempfile`, `tokio`, `libc`, `bwrap`).

## Phase dependency graph

```
Phase 9b2.1 (cli.rs, main.rs, worker/bitcode.rs, worker/bwrap.rs)
      │
      ▼
Phase 9b2.2 (worker/bwrap.rs, worker/bitcode.rs, worker/executor.rs, worker/runner.rs)
      │
      ▼
Phase 9b2.3 (tests/m9b2_bitcode_sandbox_e2e.rs)
```

---

## Phase 9b2.1 — Internal Bitcode Helper Subcommand (`__internal-bitcode-compile`) & `bwrap` Helper Runner

**Goal:** Add the hidden synchronous `many-rusts __internal-bitcode-compile` dispatch and the `bwrap --unshare-all` bitcode compilation runner with concurrent stderr draining, process-group timeout/drop cleanup, and `safe_fs` read-back.

**Edit:**
- `src/cli.rs`
- `src/main.rs`
- `src/worker/bitcode.rs`
- `src/worker/bwrap.rs`

**Contracts:**

1. **`src/cli.rs` & `src/main.rs`:**
   - Add variant `Invocation::InternalBitcodeCompile { args: Vec<String> }` to `Invocation`.
   - In `parse_invocation` (`src/cli.rs:247–270`), immediately after `argv0` checks (`many-rusts-rustdoc`, `many-rusts-lld-driver`, `many-rusts-cc`, `many-rusts-cxx`) and BEFORE `wrapper_mode_env` (`MANY_RUSTS_WRAPPER_MODE`) / clap parsing:
     ```rust
     if raw_args.get(1).map(String::as_str)
         == Some(crate::worker::bitcode::INTERNAL_BITCODE_COMPILE_SUBCOMMAND)
     {
         return Ok(Invocation::InternalBitcodeCompile {
             args: raw_args[2..].to_vec(),
         });
     }
     ```
     (Guarantees `many-rusts --help` never exposes `__internal-bitcode-compile` and skips Tokio startup completely!)
   - Update ALL 10 exhaustive `match` arms on `Invocation` in `src/cli.rs::tests` (`L319–324, L337–342, L367–372, L408–413, L426–429, L439–442, L454–459, L488–491, L551–554, L575–578`) to include `Invocation::InternalBitcodeCompile { .. }`.
   - In `src/main.rs` (`fn run() -> anyhow::Result<i32>`):
     - Handle `Invocation::InternalBitcodeCompile { args }` synchronously before Tokio runtime creation (mirroring `Invocation::LldDriver` at `src/main.rs:33–35`):
       ```rust
       if let Invocation::InternalBitcodeCompile { args } = invocation {
           return match many_rusts::worker::bitcode::run_internal_bitcode_compile_cli(&args) {
               Ok(()) => Ok(0),
               Err(err) => {
                   eprintln!("many-rusts __internal-bitcode-compile failed: {err:#}");
                   Ok(1)
               }
           };
       }
       ```
     - Add `Invocation::InternalBitcodeCompile { .. } => unreachable!("handled synchronously before Tokio runtime"),` to the second exhaustive `match invocation` block at `src/main.rs:54–70`.

2. **`src/worker/bitcode.rs`:**
   - Add `#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]` to `BitcodeCodeGenSpec`.
   - Constants:
     ```rust
     pub const INTERNAL_BITCODE_COMPILE_SUBCOMMAND: &str = "__internal-bitcode-compile";
     pub const MAX_BITCODE_INPUT_BYTES: usize = 512 * 1024 * 1024;
     pub const MAX_BITCODE_SPEC_BYTES: usize = 64 * 1024;
     pub const MAX_BITCODE_OBJECT_BYTES: usize = 512 * 1024 * 1024;
     ```
   - Public CLI handler:
     ```rust
     pub fn run_internal_bitcode_compile_cli(args: &[String]) -> anyhow::Result<()>
     ```
     - Parses exact flags `--llvm-lib <path>`, `--input <path>`, `--spec <path>`, `--output <path>` (rejecting unknown, duplicate, or missing flags/values).
     - Reads `<input>` bounded via `Read::take((MAX_BITCODE_INPUT_BYTES as u64).saturating_add(1))` (erroring if `> MAX_BITCODE_INPUT_BYTES`) and `<spec>` bounded via `Read::take((MAX_BITCODE_SPEC_BYTES as u64).saturating_add(1))`, deserializes `BitcodeCodeGenSpec` via `serde_json::from_slice`.
     - Calls `compile_bc_to_obj(&llvm_lib, &bc_bytes, &spec)?`.
     - Writes output atomically using `let parent = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));` + `tempfile::NamedTempFile::new_in(parent)` + `write_all` + `.persist(&output)`.
   - Defense-in-depth thin-archive protection on `list_rlib_members`, `extract_rlib_member`, and `repack_rlib_with_objects` (`bitcode.rs:444–583`):
     - Helper `pub fn verify_standard_ar_magic(file: &mut std::fs::File) -> anyhow::Result<()>` that rewinds `file.seek(SeekFrom::Start(0))?` and verifies the first 8 bytes equal `b"!<arch>\n"` (explicitly rejecting GNU thin archives `b"!<thin>\n"` and any other magic!).
     - Call `verify_standard_ar_magic` before invoking `ar t` / `ar p` / `ar rcsD` in `list_rlib_members`, `extract_rlib_member`, and `repack_rlib_with_objects`.
     - In `extract_rlib_member`, spawn `ar p` with piped stdout + stderr, drain stderr concurrently (capped at 16 KiB via `std::thread::scope`) while reading stdout bounded to `MAX_BITCODE_INPUT_BYTES` via `Read::take((MAX_BITCODE_INPUT_BYTES as u64).saturating_add(1))` (killing & reaping child and returning `Err` if exceeded) instead of unbounded `Command::output()`!

3. **`src/worker/bwrap.rs`:**
   - Extract the inline `RLIMIT_FSIZE` `pre_exec` block (`bwrap.rs:326–346`) into a shared `#[cfg(target_os = "linux")] fn apply_rlimit_fsize(cmd: &mut tokio::process::Command, max_job_fsize_bytes: u64)` helper used by BOTH `build_bwrap_rustc_command` and `run_bwrap_bitcode_compile`.
   - Public async runner (`#[cfg(target_os = "linux")]` real impl + `#[cfg(not(target_os = "linux"))]` error stub so macOS compiles cleanly):
     ```rust
     pub async fn run_bwrap_bitcode_compile(
         bwrap_bin: &Path,
         helper_exe: &Path,
         llvm_lib_path: &Path,
         bc_bytes: &[u8],
         spec: &BitcodeCodeGenSpec,
         max_job_fsize_bytes: u64,
         timeout: Duration,
     ) -> anyhow::Result<Vec<u8>>
     ```
   - Exact behavior on Linux:
     1. Reject `bc_bytes.len() > MAX_BITCODE_INPUT_BYTES`.
     2. Inside `tokio::task::spawn_blocking`: create ephemeral `tempfile::TempDir` with `in/` and `out/` subdirs, write `in/input.bc` (`bc_bytes`) and `in/spec.json` (`serde_json::to_vec(spec)?`), and canonicalize `helper_exe` and `llvm_lib_path` (verifying `canon_helper.is_file()` and `canon_llvm.is_file()`). Wrap `TempDir` in a small `Drop` guard that calls `crate::worker::sandbox::make_dirs_writable(work_dir.path())` before dropping `TempDir` so a compromised helper `chmod 000`-ing `/__many_rusts__/out` cannot leak temp dirs!
     3. Build `tokio::process::Command::new(bwrap_bin)` with `.env_clear()`:
        - `--unshare-all --die-with-parent --new-session --clearenv`
        - `append_base_system_ro_mounts(&mut args)`
        - `--tmpfs /tmp --proc /proc --dev /dev`
        - `let mut mounted_ro = seed_base_mounted_ro();`
        - `maybe_mount_ro_dir(&mut args, &mut mounted_ro, llvm_lib_dir)` (matching exact `(args, mounted_ro, dir)` order at `bwrap.rs:139`! Also mount `llvm_lib_path.parent()` if different from `llvm_lib_dir`.)
        - `--dir /__many_rusts__ --dir /__many_rusts__/bin`
        - `--ro-bind <canon_helper_exe> /__many_rusts__/bin/many-rusts`
        - `--ro-bind <in_dir> /__many_rusts__/in`
        - `--bind <out_dir> /__many_rusts__/out`
        - `--chdir /__many_rusts__/out`
        - `--setenv TMPDIR /tmp`
        - `-- /__many_rusts__/bin/many-rusts __internal-bitcode-compile --llvm-lib <canon_llvm> --input /__many_rusts__/in/input.bc --spec /__many_rusts__/in/spec.json --output /__many_rusts__/out/output.o`
        - `apply_rlimit_fsize(&mut cmd, max_job_fsize_bytes)`
        - `.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).process_group(0).kill_on_drop(true)`.
     4. Spawn child and immediately arm a `ProcessGroupKillGuard { pgid: Option<i32> }` whose `Drop` sends `if pgid > 0 { libc::kill(-pgid, libc::SIGKILL); }` if still armed (handles async cancellation via `tokio::select!`).
     5. Spawn a concurrent `stderr_task` draining `child.stderr` to EOF (storing up to `16 KiB` and discarding excess bytes so `libLLVM` never deadlocks on full pipe buffer or gets `SIGPIPE`!).
     6. Await `tokio::time::timeout(timeout, child.wait())`:
        - On `Ok(Ok(status))`: **disarm `ProcessGroupKillGuard` immediately** (prevents `SIGKILL` to a recycled PID!), await `stderr_task`, check `status.success()`. On non-zero exit / signal crash, return `Err` with exit code/signal and capped stderr.
        - On `Err(_elapsed)` (timeout): send `kill(-pgid, SIGKILL)`, await `child.wait()` (bounded reap), disarm `ProcessGroupKillGuard`, abort `stderr_task`, return timeout `Err`.
     7. On exit 0, inside `tokio::task::spawn_blocking`: read `out/output.o` strictly via `safe_fs::open_confined_regular_file(&out_dir, Path::new("output.o"))` + `safe_fs::read_opened_file_bounded(&mut file, MAX_BITCODE_OBJECT_BYTES)`, verify `crate::elf::is_elf_bytes(&obj_bytes)` (rejecting empty/non-ELF output), and return `Ok(obj_bytes)`.

**Steps:**
1. Update `src/cli.rs` (including all 10 exhaustive `Invocation` matches in `cli::tests`) and `src/main.rs` (both sync early return returning `Ok(0)`/`Ok(1)` and second `match` arm).
2. Update `src/worker/bitcode.rs` (`Serialize`/`Deserialize` on `BitcodeCodeGenSpec`, `run_internal_bitcode_compile_cli`, `verify_standard_ar_magic` rejecting `!<thin>\n`, bounded `extract_rlib_member`).
3. Update `src/worker/bwrap.rs` (shared `apply_rlimit_fsize`, `run_bwrap_bitcode_compile` + non-Linux stub).
4. Add unit tests in `src/cli.rs`, `src/worker/bitcode.rs`, and `src/worker/bwrap.rs`.

**Tests:**
- `cli::tests::parse_invocation_internal_bitcode_compile`: verifies `__internal-bitcode-compile` dispatches cleanly even when `wrapper_mode_env = true` (`MANY_RUSTS_WRAPPER_MODE`) and does not collide with wrapper/subcommand parsing.
- `worker::bitcode::tests::internal_bitcode_compile_cli_and_thin_archive_rejection`: compiles a real `.bc` via `run_internal_bitcode_compile_cli` into a valid ELF `.o` (gated `#[cfg(target_os = "linux")]` for real `libLLVM` compilation, matching `bitcode.rs:1582`), tests missing/duplicate/unknown flag rejection and oversized input rejection, and tests `verify_standard_ar_magic` / `repack_rlib_with_objects` rejecting a `!<thin>\n` archive!
- `worker::bwrap::tests::bwrap_bitcode_helper_isolation_symlink_crash_and_timeout`: runs `run_bwrap_bitcode_compile` with executable fake `#!/bin/sh` helper scripts (setting `PATH=/usr/bin:/bin` inside the script since `--clearenv` clears `PATH`!) inside real `/usr/bin/bwrap` on `big-server-vm` verifying: (a) valid ELF output + RO `/__many_rusts__/in/{input.bc,spec.json}` (attempt to modify `input.bc` fails!), (b) symlink `output.o -> /etc/passwd` rejected by `safe_fs`, (c) non-ELF `output.o` rejected by `is_elf_bytes`, (d) `kill -SEGV $$` signal crash / non-zero exit returns `Err` with capped stderr, (e) hang (`sleep 60`) killed cleanly on short timeout, and (f) missing helper returns `Err`.

**Done when:**
- `cargo test --lib cli::tests` passes.
- `cargo test --lib worker::bitcode::tests` passes on `big-server-vm`.
- `cargo test --lib worker::bwrap::tests -- --nocapture` passes on `big-server-vm` (actively running real `bwrap`!).
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9b2: add internal bitcode compile CLI dispatch and bwrap bitcode helper runner`

---

## Phase 9b2.2 — Wire All 4 `compile_bc_to_obj` Sites, Bind-Mounted LLD UDS, RO `bc_objs`, `safe_fs` Bitcode Reads & Re-Enable `linux-ns` Bitcode Sharding

**Goal:** Route all 4 `compile_bc_to_obj` call sites through the sandbox-aware async helper, mount `bc_objs` RO + bind-mount the `0o600` LLD bitcode IPC socket into shard-0's `bwrap` container, harden `LldBitcodeSwapRequest`, `inotify` `.rcgu.bc`, and `.rlib` repacking with `safe_fs` + `b"!<arch>\n"` confinement, and re-enable `bitcode_sharding_supported = true` (keeping nightly CGU plugin disabled!) in `linux-ns` mode.

**Edit:**
- `src/worker/bwrap.rs`
- `src/worker/bitcode.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`

**Contracts:**

1. **`src/worker/bwrap.rs`:**
   - Extend `WorkerSandboxMode::LinuxNs` (updating the existing literal in `bwrap.rs:440` with `helper_exe: None`):
     ```rust
     LinuxNs {
         bwrap_bin: PathBuf,
         max_job_fsize_bytes: u64,
         helper_exe: Option<PathBuf>,
     }
     ```
   - Extend `BwrapMountSpec<'a>`:
     ```rust
     pub bc_objs_host_dir: Option<&'a Path>,      // mounted RO at `/__many_rusts__/bc_objs`
     pub bc_lld_sock_host_path: Option<&'a Path>, // bind-mounted at `/__many_rusts__/bc_lld.sock`
     ```
   - In `build_bwrap_rustc_command`:
     - If `let Some(dir) = spec.bc_objs_host_dir`: emit `--ro-bind <dir> /__many_rusts__/bc_objs`.
     - If `let Some(sock) = spec.bc_lld_sock_host_path`: emit `--bind <sock> /__many_rusts__/bc_lld.sock`.

2. **`src/worker/bitcode.rs`:**
   - Add unified sandbox-aware async compiler:
     ```rust
     pub async fn compile_bc_to_obj_in_sandbox(
         sandbox_mode: &WorkerSandboxMode,
         llvm_lib_path: PathBuf,
         bc_bytes: Vec<u8>,
         spec: BitcodeCodeGenSpec,
         timeout: Duration,
     ) -> anyhow::Result<Vec<u8>>
     ```
     - `WorkerSandboxMode::None`: runs existing `compile_bc_to_obj(&llvm_lib_path, &bc_bytes, &spec)` inside `tokio::task::spawn_blocking` wrapped in `tokio::time::timeout(timeout, ...)`.
     - `WorkerSandboxMode::LinuxNs { bwrap_bin, max_job_fsize_bytes, helper_exe }`: requires `helper_exe.as_deref()` (bailing cleanly if `None`) and calls `crate::worker::bwrap::run_bwrap_bitcode_compile(...)`.

3. **`src/worker/executor.rs` (ALL 3 shard-0 `compile_bc_to_obj` sites + `bwrap` mounts + `safe_fs` confinement):**
   - At `executor.rs:1370`: KEEP rejecting `is_linux_ns && ctx.shard_execution.is_some()` (nightly CGU plugin stays disabled!), and reject `is_linux_ns && is_bitcode_shard` ONLY when `helper_exe.is_none()`!
   - Create `bc_obj_dir = ctx.sandbox.job_dir.join("bc_objs")` **BEFORE** building `BwrapMountSpec` (`executor.rs:1609`).
   - Right after `UnixListener::bind(&sock_path)` (`executor.rs:1548`), set `0o600` permissions on `sock_path` on Unix!
   - When `is_linux_ns && is_bitcode_shard`:
     - Pass `bc_objs_host_dir: Some(&bc_obj_dir)` and `bc_lld_sock_host_path: bc_lld_sock_path.as_deref()` to `BwrapMountSpec`.
     - ONLY when `bc_lld_sock_path.is_some() && bc_lld_err_path.is_some()` (`LinkMode::ClientVirtualSysroot`, matching `none` mode at `L1684`!), add `(ENV_LLD_BITCODE_IPC_SOCKET, "/__many_rusts__/bc_lld.sock")` and `(ENV_LLD_BITCODE_ERROR_FILE, "/__many_rusts__/ctl/bc_lld_err.txt")` to `bwrap` `env_vars`!
   - **Confined `safe_fs` path resolution & reads (applied unconditionally in BOTH `None` and `LinuxNs` modes!):**
     - Helper `resolve_emit_or_tmp_root_and_rel<'a>(emit_dir: &'a Path, tmp_dir: &'a Path, raw_path: &Path) -> Option<(&'a Path, PathBuf)>`: tries `safe_fs::resolve_rel_under_root(emit_dir, "/__many_rusts__/emit", raw_path)` then `safe_fs::resolve_rel_under_root(tmp_dir, "/__many_rusts__/tmp", raw_path)`.
     - **`spawn_emit_cgu` (`L940`) & `spawn_local_compile` (`L896`) & `BitcodeDriverState` (`L860–996`):**
       - Resolve `bc_path` via `safe_fs::resolve_rel_under_root(&emit_dir, "/__many_rusts__/emit", &bc_path)` (rejecting escapes!), then open via `safe_fs::open_confined_regular_file(&emit_dir, &rel_path)` + `read_opened_file_bounded(&mut file, MAX_BITCODE_INPUT_BYTES)` inside `spawn_blocking`: preserve `ErrorKind::NotFound => Ok(None)` (`Vanished`, keeping `vanished_transient_rcgu_bc_is_ignored_cleanly` at `L6354–6438` passing!), while failing hard immediately (`CguBgOutcome::LocalFailed` directly in `spawn_emit_cgu` — do NOT fall back to `spawn_local_compile` via `EmitFailed`!) on path escape / symlink (`ELOOP`) / FIFO / oversize!
       - **`spawn_local_compile` (Call Site #2, `L904`):** replace `compile_bc_to_obj` with `compile_bc_to_obj_in_sandbox(&sandbox_mode, llvm_lib_path, bc_bytes, codegen_spec, timeout).await`!
     - **`build_bitcode_lld_swap_replacements` (Call Site #3, `L680–718`, invoked at `L2244`):**
       - Convert to `async fn` (removing outer `spawn_blocking` at `L2244` and awaiting directly inside `tokio::select!`). Pass `emit_dir`, `tmp_dir`, `is_linux_ns`, `sandbox_mode`, `timeout`.
       - For EVERY `obj_path_str` in `req.bitcode_objects`: FIRST call `let (root, rel) = resolve_emit_or_tmp_root_and_rel(emit_dir, tmp_dir, Path::new(&obj_path_str)).ok_or_else(|| ...)?;` (rejecting any path outside `emit`/`tmp`!).
       - Keep `obj_path_str` as the response map key.
       - In the matched CGU branch (`match_rlib_member_to_cgu` returns `Some(elf_path)`): do NOT re-read the `.o` from disk; format replacement value as `format!("/__many_rusts__/bc_objs/{elf_file_name}")` using `elf_path.file_name()` when `is_linux_ns` (or `elf_path.to_string_lossy()` when `!is_linux_ns`)!
       - In the unmatched shim branch: inside `spawn_blocking`, open+read strictly via `safe_fs::open_confined_regular_file(root, &rel)` + `read_opened_file_bounded(&mut file, MAX_BITCODE_INPUT_BYTES)`. Preserve existing `anyhow::ensure!(is_llvm_bitcode_bytes(&bc_bytes), "bitcode swap object {obj_path_str} is not valid LLVM bitcode")`, compile via `compile_bc_to_obj_in_sandbox(&sandbox_mode, ...).await`, atomically write `shim_file_name = format!("shim-{shim_idx}.o")` into `bc_obj_dir`, and return `format!("/__many_rusts__/bc_objs/{shim_file_name}")` when `is_linux_ns` (or host path when `!is_linux_ns`)!
     - **`reconcile_and_repack_bitcode_rlibs` (Call Site #4, `L1227–1274`, invoked at `L2678`):**
       - Convert to `async fn` (removing outer `spawn_blocking` at `L2678` while running internal `WalkDir`/`ar` calls inside `spawn_blocking`).
       - During the `WalkDir::new(emit_dir).follow_links(false)` pass, **immediately reject** any entry where `!entry.file_type().is_dir() && !entry.file_type().is_file()` (blocks symlink/FIFO traps in `emit_dir` BEFORE `ar` ever runs!).
       - For each `*.rlib`, open via `safe_fs::open_confined_regular_file(emit_dir, rel)`, check `file.metadata()?.len() <= MAX_BITCODE_INPUT_BYTES as u64`, and call `crate::worker::bitcode::verify_standard_ar_magic(&mut file)?` (blocking GNU thin archives `!<thin>\n`!).
       - Compile any unmatched bitcode member via `compile_bc_to_obj_in_sandbox(&sandbox_mode, ...).await`!

4. **`src/worker/runner.rs` (Call Site #1 + split `enable_cgu_sharding` vs `enable_bitcode_sharding`):**
   - Populate `helper_exe: driver_target_exe.as_deref().and_then(|p| std::fs::canonicalize(p).ok()).filter(|p| p.is_file())` inside `WorkerSandboxMode::LinuxNs`.
   - Split feature flags cleanly (`runner.rs:1785–1821`):
     - `let enable_cgu_sharding = config.worker.enable_cgu_sharding && !is_linux_ns;` (nightly CGU plugin hydration `L1814`, warmup `L1864`, and auto-install plugin build `L2459` stay disabled in `linux-ns`!)
     - `let enable_bitcode_sharding = config.worker.enable_cgu_sharding && (!is_linux_ns || helper_exe.is_some());`
     - Split `L1813–1821` into TWO separate `if` blocks: `if enable_cgu_sharding { hydrate_cached_cgu_plugins(...); }` and `if !enable_bitcode_sharding { for tc in &mut discovered { tc.info.bitcode_sharding_supported = false; tc.info.llvm_targets.clear(); tc.llvm_lib_path = None; } }`!
     - Gate post-`InstallToolchain` bitcode zeroing (`L2516`) on `!enable_bitcode_sharding`.
   - In `Msg::BitcodeCguTask` (`L2583`): reject only when `!enable_bitcode_sharding`; pass `resolved_sandbox_mode.clone()` and `job_timeout` into `run_bitcode_cgu_task`.
   - Update `run_bitcode_cgu_task` (`runner.rs:3241`, updating `L2613` and all 4 unit-test call sites `L8673, L8722, L8761, L8803`):
     - Add `sandbox_mode: WorkerSandboxMode` and `job_timeout: Duration` parameters.
     - Replace `spawn_blocking(|| compile_bc_to_obj(...))` (`L3462`) with `compile_bc_to_obj_in_sandbox(&sandbox_mode, llvm_lib_path, bc_bytes, spec, job_timeout).await` inside `tokio::select!` with `cancel_rx`, simplifying `compile_res` (`L3465–3487`) from `Result<anyhow::Result<Vec<u8>>, JoinError>` to `anyhow::Result<Vec<u8>>`.
   - Update `run_assigned_job` (`runner.rs:3575`, updating `L2348` and all 3 unit-test call sites `L7490, L7660, L7730`):
     - Add `enable_bitcode_sharding: bool` parameter.
     - Keep rejecting `is_linux_ns && shard_spec.is_some()`, and reject `bitcode_shard_spec.is_some()` only when `!enable_bitcode_sharding`!

**Steps:**
1. Update `WorkerSandboxMode::LinuxNs` and `BwrapMountSpec` in `src/worker/bwrap.rs` and add `compile_bc_to_obj_in_sandbox` in `src/worker/bitcode.rs`.
2. Update `src/worker/executor.rs` (all 3 shard-0 call sites, `bc_objs` RO mount, `0o600` bind-mounted UDS, `safe_fs` bitcode/swap/`!<arch>\n` confinement, `vanished_transient_rcgu_bc_is_ignored_cleanly` update).
3. Update `src/worker/runner.rs` (`enable_bitcode_sharding` split, `helper_exe`, `run_bitcode_cgu_task` Call Site #1 + 4 test callers, `run_assigned_job` guard + 3 test callers).
4. Add unit test in `src/worker/executor.rs`.

**Tests:**
- `worker::executor::tests::bitcode_lld_swap_rejects_escaping_paths_and_symlinks_and_rewrites_linux_ns_paths`: verifies `build_bitcode_lld_swap_replacements` rejects paths outside `emit`/`tmp` and symlinks inside `emit`, uses `elf_path.file_name()` for matched CGUs (`/__many_rusts__/bc_objs/<elf_name>`) without re-reading matched `.o` from disk, and compiles shims to `/__many_rusts__/bc_objs/shim-0.o`!
- Existing `worker::bitcode::tests`, `worker::bwrap::tests`, `worker::executor::tests`, `worker::runner::tests` all pass.

**Done when:**
- `cargo test --lib worker::bitcode::tests` passes on `big-server-vm`.
- `cargo test --lib worker::bwrap::tests` passes on `big-server-vm`.
- `cargo test --lib worker::executor::tests` passes on `big-server-vm`.
- `cargo test --lib worker::runner::tests` passes on `big-server-vm`.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9b2: route all 4 compile_bc_to_obj sites through bwrap helper and re-enable linux-ns bitcode sharding`

---

## Phase 9b2.3 — End-to-End Multi-Worker `linux-ns` Bitcode Sharding & Fault-Isolation Tests

**Goal:** Prove end-to-end on `big-server-vm` that a 2-worker `linux-ns` multi-tenant cluster compiles a multi-CGU release binary & rlib via distributed bitcode sharding (inside `bwrap`, with bind-mounted LLD swap UDS and RO `bc_objs`, observed peer `BitcodeCguTask` traffic, and verified `sandbox_mode = "linux-ns"` registration), isolates malformed bitcode crashes cleanly in the helper subprocess, and fails closed when `driver_target_exe = None`.

**Edit:**
- `tests/m9b2_bitcode_sandbox_e2e.rs` (new)

**Steps:**
1. Create `tests/m9b2_bitcode_sandbox_e2e.rs` gated with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` (skipping cleanly with diagnostic ONLY if `probe_bwrap_sandbox(None).is_err()`, and verified actively running real `bwrap` on `big-server-vm`!).
2. Implement **3 concrete E2E tests:**
   - **`m9b2_e2e_linux_ns_two_worker_bitcode_sharded_release_binary_and_rlib`:**
     - Start an HTTPS multi-tenant Coordinator (`require_sandboxed_workers: Some(true)`, `enable_bitcode_sharding = true`, `cgu_shard_min_duration_ms = 0`) behind a TLS + `authorization`-header-forwarding `WorkerControlProxy` (adapted from `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`) recording `WorkerRegister.sandbox_mode`, `CoordinatorToWorker::BitcodeCguTask`, and `WorkerToCoordinator::BitcodeCguDone { ok: true }`.
     - Connect **2 real `linux-ns` workers** (`driver_target_exe = Some(PathBuf::from(env!("CARGO_BIN_EXE_many-rusts")))`).
     - Query `GetClusterStatus` with an **Admin** token (not Tenant, which anonymizes into `pool-0`!) and assert BOTH workers are registered with `bitcode_sharding_supported == true` and `cgu_sharding_supported == false`, and assert the proxy observed `sandbox_mode == "linux-ns"` in BOTH `WorkerRegister` frames!
     - Build a multi-module `#[inline(never)]` `lib_dep` + `app_bin` workspace with `many-rusts --bwob cargo build --release` (setting `MANY_RUSTS_COLOCATED_WORKER=1`, `MANY_RUSTS_HEDGE_DELAY_MS=0`, `MANY_RUSTS_CGU_SHARDING=1`, `MANY_RUSTS_BWOB=1`, `MANY_RUSTS_TRACE_FILE`, isolated `MANY_RUSTS_DAEMON_SOCKET`/`MANY_RUSTS_DATA_DIR`/`XDG_CONFIG_HOME`/`CARGO_HOME`, matching `RUSTUP_TOOLCHAIN`, and sanitized `MANY_RUSTS_*`/`RUSTFLAGS` env vars, matching `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs:244–256, 1631–1680`!).
     - Assert exit 0, proxy observed `>= 1` `BitcodeCguTask` AND `BitcodeCguDone { ok: true }` on a peer `linux-ns` worker, `MANY_RUSTS_TRACE_FILE` records `cgu_sharded == true` and `link_mode == Some("client_virtual_sysroot")` for `app_bin`, and executing the compiled `app_bin` prints expected output!
   - **`m9b2_e2e_malformed_bitcode_isolated_in_bwrap_helper_without_crashing_worker`:**
     - Discover the host toolchain's `llvm_lib_path` via `probe_llvm_lib_for_toolchain`, compile a tiny real `.bc` via host `rustc --emit=llvm-bc`, and invoke `run_bwrap_bitcode_compile` directly with real `CARGO_BIN_EXE_many-rusts` + real `bwrap` on: (a) the valid `.bc` (assert valid ELF `.o` returned), and (b) malformed/truncated garbage bytes starting with `LLVM_BITCODE_MAGIC` (assert clean `Err(...)` returned without crashing the host test process or leaving orphan processes, and a subsequent valid `.bc` compile succeeds!).
   - **`m9b2_e2e_linux_ns_worker_without_helper_exe_fails_closed_for_bitcode_sharding`:**
     - Start a real `linux-ns` worker with `driver_target_exe = None`; query Admin `GetClusterStatus` and assert `bitcode_sharding_supported == false` (fail-closed!), while a normal `LinkMode::None` `.rlib` remote compile via Tenant still succeeds inside `bwrap`!

**Tests:**
- All 3 tests in `tests/m9b2_bitcode_sandbox_e2e.rs`.

**Done when:**
- `cargo test --test m9b2_bitcode_sandbox_e2e` passes (3/3, actively running `bwrap` — NOT skipped!) on `big-server-vm`.
- Regression check: `m7e2_bwob_bin_bitcode_sharding_e2e` (legacy `none` mode) + `m9b1_worker_sandbox_and_validation_e2e` + `cargo clippy --all-targets -- -D warnings` pass.

**Commit:** `m9b2: add E2E tests for sandboxed linux-ns bitcode sharding and helper fault isolation`
