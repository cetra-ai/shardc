# Plan: Distributed & Cloud-Cached ThinLTO — Milestone 2b

## Summary

Milestone 2b completes end-to-end Distributed ThinLTO for explicit `-C linker-plugin-lto` Linux glibc binaries by implementing the Link Leader worker side on top of Milestone 2a:
1. A shared pure-Rust sequential `!<arch>\n` scanner refactored out of `guest_verify.rs`, a confined `O_NOFOLLOW` atomic regular-file writer (with `fstatat(AT_SYMLINK_NOFOLLOW)` pre-check) + unlinker in `safe_fs.rs`, and a streaming O(1)-RAM pure-Rust `.rlib` archive unpacker (`src/worker/rlib_unpack.rs`) that stages raw bitcode members and positional bitcode `.o` inputs deterministically under `/__shardc__/dtlto/<blake3>[_<n>].bc` (handling identical-byte distinct inputs via hardlinked `_<n>` suffixes), skips `lib.rmeta` / `lib.rmeta-link` / `rust.metadata.bin`, excludes `libcompiler_builtins` / `libprofiler_builtins`, respects `--whole-archive`/`--no-whole-archive`/`--push-state`/`--pop-state`, verifies ELF magic on non-bitcode members, and isolates duplicate native `.o` member names.
2. The sandbox-side `__internal-dtlto-distributor` subcommand (`src/cli.rs`, `src/main.rs`), `bwrap.rs` disk-backed `/__shardc__/dtlto` + `/__shardc__/dtlto.sock` + `/__shardc__/bin/shardc` mounts, and `lld_driver.rs` `.rlib` unpacking + `rust-lld --thinlto-distributor` invocation + Tier-2 whole-link fallback (with synchronous `CleanupForFallback` response, link-boost re-query + `apply_lld_thread_limit`, and shared `@rsp` spawn helper).
3. Host-side Link Leader IPC orchestration in `executor.rs` + `runner.rs`: confined `O_NOFOLLOW` `dist-file.json` validation & bounded streaming BLAKE3 input hashing into `ConfinedHostFile` handles (eliminating TOCTOU symlink/FIFO escapes), `DtltoHostBridge` with unified per-batch `mpsc::UnboundedSender<DtltoBatchEvent>` (handling late `ThinLtoBatchInputsReady` rejections and cleaning up partial uploads/disconnects), fail-closed zero-slot Link Leader parking/resume (`SlotControlMsg::ParkDtlto`/`ResumeDtlto` moving the resident permit into `slot_control_task` and returning permits on exit), Tier-1 host-sandboxed per-module local `clang-<major>` fallback via `run_bwrap_dtlto_compile_with_cgroup`, atomic `.native.o` materialization, and `emit_dir` + `dtlto` child cleanup before fallback and before `collect_emit_dir_entries`.
4. Full multi-worker E2E tests compiling real `-C linker-plugin-lto` Rust binaries through Coordinator + forwarding proxy + Link Leader + Peer Worker.

## Prerequisites
- Milestone 2a (`dtlto-m2a`, M2a-1 + M2a-2) complete and verified.
- Local Cargo commands MUST use `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent`.

## Read First
- `docs/DESIGN_DISTRIBUTED_THINLTO.md` (§3.1, §3.2.A, §3.2.B, §3.2.C, §3.2.E, §3.2.F, §4 D1/D3/D4/D5, §6 Milestone 2b)
- `src/dtlto_validate.rs`
- `src/worker/guest_verify.rs` (lines 40–50, 1540–1800, 2980–2995)
- `src/worker/safe_fs.rs` (lines 400–700)
- `src/worker/bitcode.rs` (lines 20–95)
- `src/worker/lld_driver.rs` (lines 11–55, 455–535, 1520–2485)
- `src/cli.rs` (lines 1–50, 714–815) and `src/main.rs` (lines 185–260, 435–455)
- `src/worker/bwrap.rs` (lines 19–60, 1118–1495, 2150–4080, `run_bwrap_dtlto_compile_with_cgroup`)
- `src/worker/executor.rs` (lines 40–55, 190–285, 1200–1310, 2370–2420, 2600–2780, 3040–3220, 3755–4135, 4785–4810)
- `src/worker/runner.rs` (lines 215–280, 2675–2700, 3465–3575, 3840–5025, 6150–6460, 6845–6895, 7645–8085, 8225–8250)
- `src/guest/worker.rs` (lines 625–675, 1340–1370)
- `tests/m6a1_tree_bundles_e2e.rs` (lines 590–620)

## What It Is, and What It Is Not
- **What works when done:**
  - Any Linux `ClientVirtualSysroot` link job with explicit `-C linker-plugin-lto` running on a `linux-ns` worker whose toolchain reports `supports_dtlto_leader == true` automatically unpacks bitcode `.rlib`s + positional bitcode `.o` inputs onto disk-backed `/__shardc__/dtlto/<blake3>[_<n>].bc`, runs `rust-lld -flavor gnu --thinlto-distributor=/__shardc__/bin/shardc --thinlto-distributor-arg=__internal-dtlto-distributor --thinlto-remote-compiler=/__shardc__/dtlto-clang`, parks the Link Leader at 0 compute slots (failing closed to Tier-2 fallback if parking is rejected) while peers compile ThinLTO modules across the cluster, resumes with priority, and finishes the native ELF link in one `rustc` invocation.
  - `--whole-archive` / `--no-whole-archive` / `--push-state` / `--pop-state` semantics are preserved, `libcompiler_builtins` / `libprofiler_builtins` are never unpacked, `lib.rmeta` / `lib.rmeta-link` are skipped, duplicate native `.o` member names never collide, distinct identical-byte `.bc` inputs get hardlinked `_<n>` suffixes, and `emit_dir` never leaks `.dist-file.json` / `.thinlto.bc` / `.imports` / `.native.o` intermediates.
  - Both Tier-1 per-module host-sandboxed `clang-<major>` fallback and Tier-2 whole-link single-worker `rust-lld` fallback succeed cleanly without failing the build.
- **What is out of scope:**
  - Cross-build Cloud ThinLTO Object Cache hits and per-build DTLTO telemetry (Milestone 3).
  - `.llvmbc` ELF section extraction from standard non-`linker-plugin-lto` `.rlib`s and transparent `-C lto=thin` → `-C linker-plugin-lto` translation (Milestone 4).
  - KVM Firecracker microVM Link Leader / Peer vsock parity (Milestone 5).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D1 | Toolchain-bundled `rust-lld` built-in `--thinlto-distributor` gated by `supports_dtlto_leader` (`linux-ns` in M2b). |
| D3 | Worker-side `.rlib` unpacking (raw bitcode in M2b; `.llvmbc` added in M4), excluding `libcompiler_builtins`/`libprofiler_builtins`, skipping `lib.rmeta`/`lib.rmeta-link`, respecting `--whole-archive`/`--push-state`/`--pop-state`, isolating duplicate native `.o` member names. |
| D4 | Zero-slot Link Leader parking during DTLTO wait (fail-closed if park rejected) + priority resume + two-phase digest-first brokering + transient upload via `DtltoService`. |
| D5 | Disk-backed `/__shardc__/dtlto/<blake3>[_<n>].bc` staging on `work_dir` volume (never tmpfs), confined `O_NOFOLLOW` IPC reads/writes (`ConfinedHostFile`), and two-tier fail-closed fallback. |

## Versions
- No new external crate dependencies in `Cargo.toml`.

## Phase Dependency Graph

```
Phase 1: Shared Pure-Rust ar Scanner, safe_fs Atomic Writer, & rlib_unpack.rs
         - src/worker/guest_verify.rs
         - src/worker/safe_fs.rs
         - src/worker/rlib_unpack.rs (new)
         - src/worker/mod.rs
   │
   ▼
Phase 2: __internal-dtlto-distributor CLI, lld_driver Unpack + Fallback, & bwrap Mounts
         - src/cli.rs
         - src/main.rs
         - src/worker/lld_driver.rs
         - src/worker/bwrap.rs
         - src/worker/executor.rs (2-line BwrapMountSpec `None` defaults ONLY)
   │
   ▼
Phase 3: Host Executor DTLTO IPC, Zero-Slot Parking Bridge, & Tier-1/Tier-2 Cleanup
         - src/worker/executor.rs
         - src/worker/runner.rs
         - src/guest/worker.rs (SlotControlMsg + ExecutionContext defaults)
         - src/worker/bwrap.rs (7 test ExecutionContext literals)
         - tests/m6a1_tree_bundles_e2e.rs (1 test ExecutionContext literal)
   │
   ▼
Phase 4: End-to-End Distributed ThinLTO Link Leader Integration Tests
         - tests/m2b_dtlto_link_leader_e2e.rs (new)
```

---

## Phase 1: Shared Pure-Rust `ar` Scanner, `safe_fs` Atomic Writer, & `rlib_unpack.rs`

**Goal:** Factor the pure-Rust sequential `!<arch>\n` parser out of `guest_verify.rs` so both `guest_verify.rs` and `rlib_unpack.rs` share one battle-tested implementation, add confined `O_NOFOLLOW` atomic regular-file writing (rejecting pre-existing symlinks/non-regular targets) and confined unlinking to `safe_fs.rs`, and implement streaming O(1)-RAM `src/worker/rlib_unpack.rs` for M2b raw-bitcode `.rlib` & positional `.o` staging.

**Edit:**
- `src/worker/guest_verify.rs`
- `src/worker/safe_fs.rs`
- `src/worker/rlib_unpack.rs` (new file)
- `src/worker/mod.rs`

**Contracts:**

In `src/worker/safe_fs.rs` (gated `#[cfg(unix)]` matching `open_confined_dir_nofollow` at `safe_fs.rs:541`, or with matching `Unsupported` stubs in `#[cfg(not(unix))] mod imp`):
- `pub fn write_confined_regular_file_atomic(root_dir: &Path, rel_path: &Path, bytes: &[u8], mode: u32) -> io::Result<()>`:
  - Validates `rel_path` is relative, non-empty, contains only `Component::Normal` segments (rejects `..`, `/`, `.`), splits into `(parent_rel, file_name)`.
  - **Parent-dir contract (unambiguous):** Requires parent directory to already exist under `root_dir` and opens it via `open_confined_dir_nofollow(root_dir, parent_rel)` (matching `hardlink_confined_regular_file` at `safe_fs.rs:555`, returning `ENOENT` or `ELOOP` on missing/symlink parent).
  - **Pre-existing symlink/non-regular target rejection:** Calls `libc::fstatat(dir_fd, file_name_cstr, &mut st, libc::AT_SYMLINK_NOFOLLOW)` BEFORE creating/renaming: if it succeeds and `(st.st_mode & libc::S_IFMT) != libc::S_IFREG`, immediately returns `Err(io::Error::new(io::ErrorKind::InvalidInput, "target is not a regular file"))` (if `ENOENT`, proceed; any other error returns `Err`).
  - Creates a unique sibling temp file inside that same parent `OwnedFd` via `libc::openat(dir_fd, tmp_name_cstr, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, mode as libc::c_uint)` (explicit `libc::c_uint` cast for macOS variadic C varargs safety!), writes all `bytes`, closes the FD, and atomically replaces the target via `libc::renameat(dir_fd, tmp_name_cstr, dir_fd, file_name_cstr)` (unlinking `tmp_name` on any write/rename error so no temp file leaks).
- `pub fn unlink_confined_file(root_dir: &Path, rel_path: &Path) -> io::Result<()>`:
  - Validates `rel_path` has only `Component::Normal` segments, opens parent via `open_confined_dir_nofollow` (treating `io::ErrorKind::NotFound` on parent open as `Ok(())`, matching `remove_dir_all_confined` at `safe_fs.rs:407`), and calls `libc::unlinkat(dir_fd, file_name_cstr, 0)`, treating `ENOENT` as `Ok(())`.

In `src/worker/rlib_unpack.rs` (exported in `src/worker/mod.rs`):
1. **Shared pure-Rust sequential `ar` scanner:**
   ```rust
   pub const MAX_RLIB_AR_MEMBERS: usize = 65_536;
   pub const MAX_GNU_LONG_NAMES_BYTES: u64 = 16 * 1024 * 1024;
   pub const MAX_BSD_LONG_NAME_BYTES: usize = 4_096;
   pub const DEFAULT_MAX_DTLTO_STAGED_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB

   #[derive(Debug, Clone)]
   pub struct ArMemberSpan {
       pub name: String,
       pub payload_offset: u64,
       pub payload_len: u64,
   }

   #[derive(Debug)]
   pub enum ArScanError {
       ThinArchive,
       InvalidFormat(String),
       Io(std::io::Error),
   }

   /// Sequential streaming `!<arch>\n` scanner handling standard 16-byte short names,
   /// GNU `//` long-name table (both `\n`/`/` and COFF NUL-terminated, preserving the exact
   /// `"embedded NUL byte in GNU long member name"` error message!), BSD `#1/<len>` (capped at
   /// `MAX_BSD_LONG_NAME_BYTES`), skipping `/` and `/SYM64/`, rejecting `!<thin>\n` and trailing garbage.
   pub fn scan_ar_members<R, F>(reader: &mut R, total_len: u64, on_member: F) -> Result<(), ArScanError>
   where
       R: std::io::Read + std::io::Seek,
       F: FnMut(&mut R, ArMemberSpan) -> Result<(), ArScanError>;

   /// Shared GNU `ld.lld` value-taking flag predicate (also delegated to by `lld_driver::is_value_taking_lld_flag`).
   pub fn is_value_taking_gnu_lld_flag(arg: &str) -> bool;
   ```
   - Refactor `guest_verify::verify_rlib_has_no_bitcode_members` to call `rlib_unpack::scan_ar_members` (preserving exact `GuestProtocolViolation` error semantics including `"embedded NUL byte in GNU long member name"` and passing all existing `guest_verify` tests unchanged!).
2. **Streaming O(1)-RAM `.rlib` & positional bitcode `.o` unpacker:**
   ```rust
   #[derive(Debug, Clone)]
   pub struct UnpackRlibsOutcome {
       pub rewritten_args: Vec<String>,
       pub staged_bitcode_count: usize,
       pub staged_native_count: usize,
       pub staged_total_bytes: u64,
   }

   #[derive(Debug)]
   pub enum UnpackRlibsError {
       /// Fail-closed fallback condition (unsupported thin archive, malformed ar, unknown non-ELF member,
       /// unbalanced `--pop-state`, nested `--start-lib`, staged byte cap exceeded, I/O error).
       Fallback(String),
   }

   pub fn unpack_rlibs_for_dtlto(
       lld_args: &[String],
       dtlto_stage_dir: &Path,
       canonical_dtlto_dir: &str,
       max_staged_bytes: u64,
       cwd: &Path,
   ) -> Result<UnpackRlibsOutcome, UnpackRlibsError>
   ```
   Exact invariants:
   - Tracks linker state across flat `lld_args`:
     - `whole_archive: bool` (initially `false`) + `state_stack: Vec<bool>` for `--push-state` / `-push-state` / `--pop-state` / `-pop-state` (fail closed with `Fallback` on unbalanced `--pop-state`!), updating `whole_archive` on `--whole-archive`, `-whole-archive`, `--no-whole-archive`, `-no-whole-archive`.
     - Track `in_start_lib: bool` on `--start-lib`/`--end-lib`: fail closed (`Fallback`) if an unpackable `.rlib` appears inside an already-open `--start-lib` (nested `--start-lib` is invalid in LLD).
     - Skips option values using `is_value_taking_gnu_lld_flag(arg)` (covering `-o`, `-L`, `-l`, `-T`, `-m`, `-z`, `-R`, `-O`, `--plugin-opt`, `-plugin-opt`, `-mllvm`, `--mllvm`, `--threads`, `--thinlto-jobs`, `--defsym`, `--wrap`, `--dynamic-list`, `--exclude-libs`, `--version-script`, `--soname`, `-h`, `-rpath`, `-e`, `--entry`, `-u`, `--undefined`, `--sysroot`, `--export-dynamic-symbol`, `--export-dynamic-symbol-list`, `--dependency-file`, `--thinlto-distributor`, `--thinlto-distributor-arg`, `--thinlto-remote-compiler`, `--thinlto-remote-compiler-arg`, `--thinlto-remote-compiler-prepend-arg`, etc.).
   - **Canonical bitcode naming with `_<n>` suffix for distinct identical-byte inputs (Design Doc D5):**
     - Track `bitcode_digest_counts: HashMap<String, usize>` across the entire link:
       - First occurrence of content digest `H` (`count == 0`): write/rename streamed file to `<dtlto_stage_dir>/<H>.bc`, emit `<canonical_dtlto_dir>/<H>.bc`.
       - Subsequent occurrences (`n >= 1`, e.g., two distinct empty CGUs or duplicate crates under `--whole-archive`): hardlink `<dtlto_stage_dir>/<H>.bc` → `<dtlto_stage_dir>/<H>_{n}.bc` (0 extra disk bytes!) and emit `<canonical_dtlto_dir>/<H>_{n}.bc` (preventing LLVM ThinLTO duplicate `ModuleIdentifier` collisions while keeping Coordinator CAS/transient dedup on content digest `H`!).
   - **Streaming O(1)-RAM staging & unified `max_staged_bytes` accounting:**
     - Stream ALL newly written files (`.rlib` bitcode members, `.rlib` native ELF `.o` members, AND positional bitcode `.o` files) in 64 KiB chunks into a sibling temp file while incrementally feeding `blake3::Hasher` and charging each chunk against `staged_total_bytes <= max_staged_bytes` (unlinking the temp file and returning `UnpackRlibsError::Fallback` immediately if exceeded!).
     - Create `<dtlto_stage_dir>/native` (`fs::create_dir_all`) lazily before staging the first native ELF `.o` member.
   - For each positional argument `arg` (not starting with `'-'`):
     - Resolve relative paths against `cwd`.
     - **Exclusion list:** Check filename stem `stem == "libcompiler_builtins" || stem.starts_with("libcompiler_builtins-") || stem == "libprofiler_builtins" || stem.starts_with("libprofiler_builtins-")` — pass through unchanged!
     - **`.rlib` archives:**
       - Pass 1 (O(1) RAM via `scan_ar_members`): inspect every member:
         - Skip metadata/symbol members: `name == "lib.rmeta" || name == "lib.rmeta-link" || name.ends_with(".rmeta") || name.ends_with(".rmeta-link") || name == "rust.metadata.bin" || name.starts_with("__.SYMDEF")`.
         - Peek magic via `is_llvm_bitcode_reader` (bitcode) or 4-byte `\x7fELF` check (native ELF `.o`). If a non-metadata member is NEITHER LLVM bitcode NOR `\x7fELF`, fail closed with `UnpackRlibsError::Fallback("unsupported non-ELF rlib member")`!
       - If Pass 1 finds **zero** bitcode members (pure native `.rlib`): pass the original `.rlib` path through unchanged without staging any files!
       - If Pass 1 finds `>= 1` bitcode member: Pass 2 streams each bitcode member to `<H>[_<n>].bc` and each native ELF `.o` member to `native/<archive_idx>_<member_idx>_<blake3>.o` (unique per archive+member index so duplicate member names like `stub.o` never collide!).
         - If `whole_archive == false`: emit `["--start-lib", staged_members..., "--end-lib"]`.
         - If `whole_archive == true`: emit `[staged_members...]` directly WITHOUT `--start-lib`/`--end-lib`.
     - **Standalone positional bitcode `.o` / `.rcgu.o` files:**
       - Open and check `is_llvm_bitcode_reader`; if raw LLVM bitcode: stream-hash into `<dtlto_stage_dir>/<H>[_<n>].bc` (charging `max_staged_bytes` on first write of `H`; hardlinking for `_<n>`) and rewrite arg to `<canonical_dtlto_dir>/<H>[_<n>].bc`.
       - Non-bitcode `.o` / `.a` / `.so` files pass through unchanged.

**Steps:**
1. Add `write_confined_regular_file_atomic` (with `fstatat(AT_SYMLINK_NOFOLLOW)` target check and `mode as libc::c_uint`) and `unlink_confined_file` to `src/worker/safe_fs.rs`.
2. Create `src/worker/rlib_unpack.rs` with `scan_ar_members`, `is_value_taking_gnu_lld_flag`, and `unpack_rlibs_for_dtlto`, and export it in `src/worker/mod.rs`.
3. Refactor `src/worker/guest_verify.rs::verify_rlib_has_no_bitcode_members` to delegate to `rlib_unpack::scan_ar_members`.
4. Add unit tests in `safe_fs.rs` and `rlib_unpack.rs`.

**Tests:**
- `worker::safe_fs::tests::write_confined_regular_file_atomic_and_unlink_reject_symlinks_and_traversal`: verifies atomic create + regular-file overwrite, pre-existing symlink target rejection (`InvalidInput`), symlink parent rejection (`ELOOP`), `..` traversal rejection, and `unlink_confined_file` idempotency (`ENOENT` on missing file or missing parent -> `Ok`).
- `worker::rlib_unpack::tests::unpack_rlibs_preserves_whole_archive_excludes_builtins_isolates_native_and_handles_ar_variants`: verifies GNU `//` long names, BSD `#1/` names, `lib.rmeta` AND ELF-headed `lib.rmeta-link` skipping, unknown non-ELF member fail-closed, `libcompiler_builtins` & `libprofiler_builtins` passthrough, pure-native `.rlib` passthrough, `--whole-archive` / `--push-state` / `--pop-state` omitting `--start-lib`/`--end-lib`, unbalanced `--pop-state` fail-closed, duplicate native `.o` member isolation in `native/`, identical-byte bitcode inputs emitting `<H>.bc` + hardlinked `<H>_1.bc`, positional bitcode `.o` canonical staging, `!<thin>\n` fail-closed, and unified `max_staged_bytes` cap across bitcode + native + positional `.o`.
- Existing `worker::guest_verify::tests::*` tests all pass unchanged.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- worker::safe_fs::tests worker::rlib_unpack::tests worker::guest_verify::tests` passes.

**Commit:** `feat(worker): add pure-Rust rlib bitcode unpacker, shared ar scanner, and confined atomic writer`

---

## Phase 2: `__internal-dtlto-distributor` CLI, `lld_driver.rs` Unpack + Tier-2 Fallback, & `bwrap.rs` Mounts

**Goal:** Add the `__internal-dtlto-distributor` subcommand (dispatched before `argv0_name`, cross-platform `#[cfg(unix)]` guarded in `main.rs`), mount disk-backed `/__shardc__/dtlto`, `/__shardc__/dtlto.sock`, and `/__shardc__/bin/shardc` in `bwrap.rs`, and wire `lld_driver.rs` to unpack bitcode inputs, invoke `rust-lld --thinlto-distributor`, and perform clean Tier-2 whole-link fallback (waiting for `CleanupForFallback` response, re-querying link boost + `apply_lld_thread_limit`, and reusing `@rsp` batching).

**Edit:**
- `src/cli.rs`
- `src/main.rs`
- `src/worker/lld_driver.rs`
- `src/worker/bwrap.rs`
- `src/worker/executor.rs` (2-line `BwrapMountSpec` `None` defaults ONLY so Phase 2 compiles cleanly!)

**Contracts:**

In `src/cli.rs` & `src/main.rs`:
- Add `pub const INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND: &str = "__internal-dtlto-distributor";` and `Invocation::InternalDtltoDistributor { args: Vec<String> }` (updating any exhaustive `Invocation` test matches in `src/cli.rs`).
- **CRITICAL dispatch ordering in `parse_invocation` (`src/cli.rs`):** Check `raw_args.get(1).map(String::as_str) == Some(INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND)` **BEFORE** the `argv0_name` (`shardc-lld-driver`) check!
- In `src/main.rs`: handle `Invocation::InternalDtltoDistributor { args }` synchronously **before** Tokio runtime creation (mirroring `Invocation::InternalBitcodeCompile` with `#[cfg(unix)]` calling `shardc::worker::lld_driver::run_dtlto_distributor_from_args(&args)` and `#[cfg(not(unix))]` exiting 1, plus `unreachable!` arm in the async `match invocation`).

In `src/worker/lld_driver.rs`:
- Env var constants:
  - `pub const ENV_LLD_DTLTO_IPC_SOCKET: &str = "SHARDC_LLD_DTLTO_IPC_SOCKET";`
  - `pub const ENV_LLD_DTLTO_DIR: &str = "SHARDC_LLD_DTLTO_DIR";`
  - `pub const ENV_LLD_DTLTO_HELPER: &str = "SHARDC_LLD_DTLTO_HELPER";`
  - `pub const ENV_LLD_DTLTO_FALLBACK_SENTINEL: &str = "SHARDC_LLD_DTLTO_FALLBACK_SENTINEL";`
  - `pub const DTLTO_REMOTE_COMPILER_MARKER: &str = "/__shardc__/dtlto-clang";`
  - `pub const MAX_DTLTO_IPC_RESPONSE_BYTES: usize = 64 * 1024;`
- UDS newline-delimited JSON protocol over `ENV_LLD_DTLTO_IPC_SOCKET`:
  ```rust
  #[derive(Debug, Clone, Serialize, Deserialize)]
  #[serde(tag = "kind", rename_all = "snake_case")]
  pub enum LldDtltoIpcRequest {
      Distribute { dist_file_path: String },
      CleanupForFallback { reason: String },
  }

  #[derive(Debug, Clone, Serialize, Deserialize)]
  pub struct LldDtltoIpcResponse {
      pub ok: bool,
      #[serde(default)]
      pub fallback_whole_link: bool,
      #[serde(default)]
      pub error: String,
  }
  ```
- `pub fn run_dtlto_distributor_from_args(args: &[String]) -> i32`:
  - Helper `write_fallback_sentinel_if_set(reason: &str)` writes `reason` to `ENV_LLD_DTLTO_FALLBACK_SENTINEL` (if set).
  - Extracts `<dist-file.json>` (last positional arg); if missing, writes sentinel and returns `1`.
  - **Absolutize relative `dist_file_path`:** If `Path::new(&raw_path).is_relative()`, join onto `std::env::current_dir()` and lexically normalize before sending so host `resolve_rel_under_root` always resolves it cleanly!
  - Connects to `ENV_LLD_DTLTO_IPC_SOCKET` (`write_timeout(Some(Duration::from_secs(30)))`, **`read_timeout(None)`** because `Distribute` can legitimately run for minutes!), sends `LldDtltoIpcRequest::Distribute { dist_file_path }`, reads 1 newline-delimited response line bounded to `MAX_DTLTO_IPC_RESPONSE_BYTES`.
  - On **any** IPC connect/write/read/JSON-parse error: writes sentinel + logs error to stderr + returns `1` (so infra errors always trigger Tier-2 fallback instead of failing the build!).
  - On valid `resp`: if `resp.ok` returns `0`; if `!resp.ok && resp.fallback_whole_link` writes sentinel + logs `resp.error` to stderr + returns `1`; if `!resp.ok && !resp.fallback_whole_link` logs `resp.error` to stderr WITHOUT writing sentinel + returns `1`.
- **Disallowed raw lld flags (`is_disallowed_raw_ld_flag` + `translate_cc_args_to_lld_with_cwd`):**
  - Reject single-token `--thinlto-{distributor,remote-compiler,index-only,emit-imports-files,prefix-replace,object-suffix-replace,single-module}*` AND both `-plugin-opt=thinlto-*` and `--plugin-opt=thinlto-*` (except existing benign cache/jobs flags already handled/stripped!).
  - In `translate_cc_args_to_lld_with_cwd`, ALSO reject two-token `("-plugin-opt" | "--plugin-opt", val)` where `val.starts_with("thinlto-")` (so two-token `-plugin-opt thinlto-index-only` cannot bypass single-token checks!).
- Update `is_value_taking_lld_flag` to delegate to `crate::worker::rlib_unpack::is_value_taking_gnu_lld_flag(arg)` plus Darwin-only flags.
- Factor `lld_driver.rs:2317–2408` into a reusable `spawn_lld_with_optional_rsp(lld_bin, prefix_args, args, ...)` helper so BOTH DTLTO (whose unpacked args routinely exceed 64 KiB!) and Tier-2 fallback use `@rsp` batching cleanly.
- In `run_lld_driver_inner` (armed ONLY when `meta.flavor == SysrootFlavor::Linux && bitcode_ipc_sock.is_none()` AND `ENV_LLD_DTLTO_IPC_SOCKET` + `ENV_LLD_DTLTO_DIR` + `ENV_LLD_DTLTO_HELPER` are set AND `prefix_args == ["-flavor", "gnu"]`):
  1. Snapshot `original_lld_args = lld_args.clone()` BEFORE unpacking AND BEFORE `apply_lld_thread_limit`!
  2. Call `rlib_unpack::unpack_rlibs_for_dtlto(&original_lld_args, Path::new(&dtlto_dir), crate::dtlto_validate::DTLTO_CANONICAL_DIR, rlib_unpack::DEFAULT_MAX_DTLTO_STAGED_BYTES, &cwd)`.
  3. Helper `send_cleanup_for_fallback_and_wait(sock, reason)`: connects to `ENV_LLD_DTLTO_IPC_SOCKET`, sends `LldDtltoIpcRequest::CleanupForFallback { reason }`, and **awaits** the host's `LldDtltoIpcResponse` line (bounded 30s timeout; non-fatal log on IPC error) BEFORE returning — guaranteeing zero cleanup race with Tier-2 `rust-lld`!
  4. If `Ok(outcome)` AND `outcome.staged_bitcode_count > 0`:
     - Build `dtlto_args = outcome.rewritten_args`, append `["--thinlto-distributor=<helper>", "--thinlto-distributor-arg=__internal-dtlto-distributor", "--thinlto-remote-compiler=/__shardc__/dtlto-clang"]`, apply `apply_lld_thread_limit(&mut dtlto_args, max_threads, meta.flavor)`.
     - Remove any stale sentinel at `ENV_LLD_DTLTO_FALLBACK_SENTINEL` and spawn `rust-lld` via `spawn_lld_with_optional_rsp`.
     - If exit 0 -> return `0`!
     - If non-zero AND sentinel file exists (Tier-2 whole-link fallback):
       - Remove sentinel, call `send_cleanup_for_fallback_and_wait(&dtlto_sock, &reason)`.
       - Re-query `request_link_boost_over_uds` (falling back to initial `max_threads` if absent/0) and apply `apply_lld_thread_limit(&mut original_lld_args, fallback_threads, meta.flavor)`.
       - Spawn `rust-lld` with `original_lld_args` via `spawn_lld_with_optional_rsp` and return its exit code!
  5. If unpacking returns `Err(UnpackRlibsError::Fallback(reason))`:
     - Call `send_cleanup_for_fallback_and_wait(&dtlto_sock, &reason)`, apply `apply_lld_thread_limit(&mut original_lld_args, max_threads, meta.flavor)`, and proceed directly with `original_lld_args` via `spawn_lld_with_optional_rsp`!

In `src/worker/bwrap.rs`:
- Add to `BwrapMountSpec<'a>`:
  - `pub dtlto_host_dir: Option<&'a Path>` (mounted RW `--bind <dtlto_host_dir> /__shardc__/dtlto` — disk-backed on `work_dir`, NEVER tmpfs!)
  - `pub dtlto_sock_host_path: Option<&'a Path>` (mounted `--bind <dtlto_sock_host_path> /__shardc__/dtlto.sock`)
  - When `dtlto_host_dir.is_some()` and `lld_driver_host_exe` is `Some(exe)`, also mount `--ro-bind <canon_exe> /__shardc__/bin/shardc` inside `/__shardc__/bin`.
- Set `dtlto_host_dir: None, dtlto_sock_host_path: None` at all existing `BwrapMountSpec` literals in `bwrap.rs` and `executor.rs:3113`.

**Steps:**
1. Update `src/cli.rs` and `src/main.rs` with `INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND` dispatched before `argv0_name` (and `#[cfg(unix)]`/`#[cfg(not(unix))]` in `main.rs`).
2. Update `src/worker/bwrap.rs` (`BwrapMountSpec` + `/__shardc__/dtlto`, `/__shardc__/dtlto.sock`, `/__shardc__/bin/shardc` mounts) and add `None` fields at `BwrapMountSpec` sites in `bwrap.rs` and `executor.rs`.
3. Update `src/worker/lld_driver.rs` with DTLTO env constants, UDS IPC structs, `run_dtlto_distributor_from_args`, flag guards (including two-token `-plugin-opt thinlto-*`), reusable `@rsp` spawn helper, `.rlib` unpack integration, and Tier-2 whole-link fallback (waiting for `CleanupForFallback` ack + boost re-query + `apply_lld_thread_limit`).
4. Add unit tests in `cli.rs`, `bwrap.rs`, and `lld_driver.rs`.

**Tests:**
- `cli::tests::internal_dtlto_distributor_takes_precedence_over_lld_driver_argv0`: verifies `["shardc-lld-driver", "__internal-dtlto-distributor", "foo.json"]` AND `["/__shardc__/bin/shardc", "__internal-dtlto-distributor", "foo.json"]` both parse as `Invocation::InternalDtltoDistributor`.
- `worker::lld_driver::tests::dtlto_distributor_ipc_and_tier2_whole_link_fallback`: verifies `run_dtlto_distributor_from_args` absolutizes relative `dist_file_path`, succeeds -> exit 0, `fallback_whole_link = true` -> writes sentinel + exit 1, IPC transport error -> writes sentinel + exit 1, explicit `fallback_whole_link = false` -> no sentinel; verifies `is_disallowed_raw_ld_flag` & `translate_cc_args_to_lld_with_cwd` reject `--thinlto-distributor`, `--plugin-opt=thinlto-index-only`, and two-token `-plugin-opt thinlto-index-only`; verifies `run_lld_driver_inner` waits for `CleanupForFallback` response, re-queries boost + thread limit, and succeeds via Tier-2 fallback on unpack failure or distributor fallback sentinel.
- `worker::bwrap::tests::bwrap_rustc_mounts_disk_backed_dtlto_dir_sock_and_shardc_helper`: verifies `build_bwrap_rustc_command` emits `--bind <dir> /__shardc__/dtlto`, `--bind <sock> /__shardc__/dtlto.sock`, and `--ro-bind <exe> /__shardc__/bin/shardc`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- cli::tests::internal_dtlto worker::lld_driver::tests::dtlto_ worker::bwrap::tests::bwrap_rustc_mounts_disk_backed_dtlto` passes.

**Commit:** `feat(worker): add __internal-dtlto-distributor, lld_driver DTLTO unpack/fallback, and bwrap mounts`

---

## Phase 3: Host Executor DTLTO IPC, Zero-Slot Parking Bridge, & Tier-1/Tier-2 Cleanup

**Goal:** Wire the Link Leader host executor (`executor.rs`) and worker session (`runner.rs`) together: confine and validate `dist-file.json` into `ConfinedHostFile` handles (zero TOCTOU symlink/FIFO escapes), broker two-phase DTLTO batches via `DtltoHostBridge` with unified `DtltoBatchEvent` mailbox, enforce fail-closed zero-slot Link Leader parking/resume (`SlotControlMsg::ParkDtlto`/`ResumeDtlto`), execute Tier-1 host-sandboxed local `clang-<major>` fallback, materialize validated ELF `.native.o` outputs atomically via `safe_fs`, and scrub DTLTO intermediates from `<job_dir>/dtlto` children and `emit_dir` before fallback and before `collect_emit_dir_entries`.

**Edit:**
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `src/guest/worker.rs` (`SlotControlMsg::ParkDtlto`/`ResumeDtlto` fail-closed arms + `ExecutionContext.dtlto_config: None`)
- `src/worker/bwrap.rs` (7 unit-test `ExecutionContext` literals: `dtlto_config: None`)
- `tests/m6a1_tree_bundles_e2e.rs` (1 test `ExecutionContext` literal: `dtlto_config: None`)

**Contracts:**

In `src/worker/executor.rs`:
1. **Zero-slot Link Leader parking on `SlotControlMsg`:**
   ```rust
   #[derive(Debug)]
   pub enum SlotControlMsg {
       Release(u32),
       RequestBoost {
           desired_extra: u32,
           reply_tx: tokio::sync::oneshot::Sender<u32>,
       },
       /// Park Link Leader at 0 compute slots while peers execute DTLTO modules.
       /// Returns `true` iff Coordinator acknowledged parking and all worker permits were released.
       ParkDtlto {
           reply_tx: tokio::sync::oneshot::Sender<bool>,
       },
       /// Resume Link Leader with priority (1 base + 0..=desired_extra_slots).
       /// Returns total granted slots (`0` iff cancelled/rejected/disconnected).
       ResumeDtlto {
           desired_extra: u32,
           reply_tx: tokio::sync::oneshot::Sender<u32>,
       },
   }
   ```
   - Update `lld_boost_listener` handling so a second boost connection (after Tier-2 whole-link fallback re-runs `rust-lld`) is still served cleanly instead of dropping after the first connection.
2. **TOCTOU-safe `ConfinedHostFile` & `DtltoHostBridge` trait on `ExecutionContext` (`executor.rs:196`):**
   ```rust
   /// Confined handle opened via `safe_fs::open_confined_regular_file` /
   /// `safe_fs::hardlink_confined_regular_file` (NEVER raw `fs::File::open` on a PathBuf!).
   #[derive(Debug, Clone)]
   pub struct ConfinedHostFile {
       pub root_dir: PathBuf,
       pub rel_path: PathBuf,
       pub size_bytes: u64,
   }

   #[derive(Debug)]
   pub struct DtltoBatchExecutionOutcome {
       pub results: Vec<crate::proto::ThinLtoJobResult>,
   }

   #[async_trait::async_trait]
   pub trait DtltoHostBridge: Send + Sync {
       /// Two-phase Coordinator batch submit -> upload missing transient blobs via `safe_fs` -> Ok(()).
       /// MUST cancel the batch and remove mailbox on any upload/count failure after Phase-1 accept!
       async fn submit_and_upload_missing(
           &self,
           submit: crate::proto::ThinLtoBatchSubmit,
           digest_to_host_file: HashMap<String, ConfinedHostFile>,
       ) -> Result<(), String>;

       /// Signal inputs ready and collect all `job_count` `ThinLtoJobResult` frames (also handling late
       /// `ThinLtoRequestBlobs { rejected_reason }` rejections from `mark_dtlto_batch_inputs_ready`!).
       async fn run_batch_and_collect_results(
           &self,
           batch_id: &str,
           parent_job_id: &str,
           job_count: usize,
       ) -> Result<DtltoBatchExecutionOutcome, String>;

       /// Download a CAS-backed `.o` output (when `obj_zstd_inline` is empty) into raw bytes.
       async fn download_output_object(
           &self,
           digest: &str,
           expected_raw_size: u64,
       ) -> Result<Vec<u8>, String>;

       /// Best-effort cancel of an active batch and mailbox cleanup on timeout/error/fallback.
       async fn cancel_batch(&self, batch_id: &str, parent_job_id: &str, reason: &str);
   }

   #[derive(Clone)]
   pub struct DtltoLinkLeaderConfig {
       pub llvm_major: u32,
       pub target_triple: String,
       pub bridge: Arc<dyn DtltoHostBridge>,
       pub local_clang_bin: Option<PathBuf>,
       pub work_dir: PathBuf,
   }
   ```
   *(Note: `bwrap_bin`, `max_job_fsize_bytes`, `cgroup_cpu`, `seccomp_mode` already live on `LocalProcessExecutor::sandbox_mode` and `timeout` / `min_memory_bytes` live on `ExecutionContext`!)*
   - Add `pub dtlto_config: Option<DtltoLinkLeaderConfig>` to `ExecutionContext` (setting `None` in `src/guest/worker.rs:1346`, the 7 test literals in `src/worker/bwrap.rs`, and `tests/m6a1_tree_bundles_e2e.rs:596`).
3. **Host-enforced `dist-file.json` IPC handler (`handle_dtlto_ipc_connection`):**
   - Armed ONLY when `is_linux_ns && ctx.link_mode == LinkMode::ClientVirtualSysroot && ctx.dtlto_config.is_some() && crate::action_key::args_have_linker_plugin_lto(&ctx.normalized_args)`.
   - Strip `ENV_LLD_DTLTO_IPC_SOCKET`, `ENV_LLD_DTLTO_DIR`, `ENV_LLD_DTLTO_HELPER`, `ENV_LLD_DTLTO_FALLBACK_SENTINEL` from client `normalized_env` in BOTH `linux-ns` and non-ns branches!
   - Create disk-backed `<job_dir>/dtlto` (mode `0700`) and `<tmp>/mr-dt-*/s` UDS (`0600`), pass env vars (`ENV_LLD_DTLTO_IPC_SOCKET = "/__shardc__/dtlto.sock"`, `ENV_LLD_DTLTO_DIR = "/__shardc__/dtlto"`, `ENV_LLD_DTLTO_HELPER = "/__shardc__/bin/shardc"`, `ENV_LLD_DTLTO_FALLBACK_SENTINEL = "/__shardc__/ctl/dtlto_fallback"`).
   - **UDS IPC DoS bounds & child/cancel select:**
     - Bound request line reads to `16 KiB` with `10s` read/write timeouts (mirroring `BITCODE_IPC_*_TIMEOUT`).
     - Cap at **1 `Distribute`** and at most **4 total accepts** per link job (reject extra `Distribute` with `{ ok: false, fallback_whole_link: true }`).
     - Run the long-running `Distribute` future inside the `executor.rs` event loop selected against `child.wait()`, `cancel_fut`, and job `timeout` so premature `rustc`/`rust-lld` death, cancellation, or timeout immediately aborts the future, calls `cfg.bridge.cancel_batch(...)`, cancels & reaps any in-flight Tier-1 `bwrap` child, and cleans temp `stage_dir`!
   - On `LldDtltoIpcRequest::Distribute { dist_file_path }`:
     1. Resolve `dist_file_path` strictly under `<job_dir>/emit` or `<job_dir>/dtlto` via `safe_fs::resolve_rel_under_root`; if under `emit`, insert its relative path into `tracked_emit_intermediates`! Read bounded (`MAX_DIST_FILE_JSON_BYTES = 64 MiB`) via `safe_fs::read_confined_bytes`.
     2. Parse JSON (`#[serde(default)]` on `common.inputs` and `job.{args,inputs,outputs}`). Reject if `common.inputs` is non-empty or `jobs` is empty or `> MAX_DTLTO_JOBS_PER_LINK`.
     3. Validate `common.args`: must start with `[DTLTO_REMOTE_COMPILER_MARKER, "-c", ...]`; strip those 2 leading tokens and validate the remainder via `crate::dtlto_validate::validate_dtlto_common_backend_args(&rest, &cfg.target_triple)`.
     4. For each job `i` (strict confinement & exact `job.args` tokens!):
        - Require `job.args` to contain **exclusively** 1 positional `<primary.bc>`, 1 `-fthinlto-index=<idx.thinlto.bc>`, and 1 `-o <out>` / `-o<out>` matching `job.outputs == [out]` — reject any unexpected/duplicate token fail-closed with `fallback_whole_link = true`!
        - Require `out` to resolve strictly inside `<job_dir>/emit` (record `out_rel` in `tracked_emit_intermediates`).
        - Require `job.inputs.len() >= 2`, `job.inputs[0] == primary`, `job.inputs[1] == idx`.
        - **Strict single-component `/__shardc__/dtlto/` confinement for `primary` and every `import` (`job.inputs[2..]`):** must resolve strictly under `<job_dir>/dtlto` with `rel.components().count() == 1` (single filename directly inside `/__shardc__/dtlto/`, matching `.thinlto.bc` `MODULE_PATH`, NEVER under `emit` or nested subdirs!). Only `idx` (`job.inputs[1]`) may resolve under `<job_dir>/emit` or `<job_dir>/dtlto` (if under `emit`, record in `tracked_emit_intermediates` along with any matching `.imports` sibling).
        - Bounded streaming hash via `open_confined_regular_file`: verify `file.metadata()?.len() <= MAX_DTLTO_SINGLE_INPUT_BYTES` AND read with `.take(MAX_DTLTO_SINGLE_INPUT_BYTES + 1)` into `blake3::Hasher` (rejecting sparse/growing files > cap!), recording `ConfinedHostFile { root_dir, rel_path, size_bytes }` in `digest_to_host_file` (enforcing `<= MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH`).
        - Canonical stage filenames: `primary_bc_name` = single-component filename under `/__shardc__/dtlto/` (`<blake3>[_<n>].bc`), `index_bc_name` = `format!("{index_digest}.thinlto.bc")`, each import `name` = single-component filename under `/__shardc__/dtlto/`.
     5. Generate `batch_id = format!("dtlto-{}", uuid::Uuid::new_v4().simple())` and run `validate_dtlto_batch_submit(&submit)`.
     6. Phase 1 + Phase 2 upload: call `cfg.bridge.submit_and_upload_missing(submit, digest_to_host_file.clone()).await` (on `Err` -> clean intermediates, return `fallback_whole_link = true`).
     7. **Fail-closed zero-slot parking (prevents `max_concurrent_jobs = 1` deadlock!):**
        - Require `ctx.slot_control_tx` is `Some` AND `SlotControlMsg::ParkDtlto` returns `true`! If `slot_control_tx.is_none()` OR `ParkDtlto` returns `false`: immediately call `cfg.bridge.cancel_batch(&batch_id, &ctx.job_id, "park rejected").await`, clean intermediates, and return `{ ok: false, fallback_whole_link: true }`!
     8. Call `cfg.bridge.run_batch_and_collect_results(&batch_id, &ctx.job_id, job_count).await` (on `Err`: call `cfg.bridge.cancel_batch(...)`, resume slots via Step 9, clean intermediates, return `fallback_whole_link = true`).
     9. **Priority resume:** Send `SlotControlMsg::ResumeDtlto { desired_extra: DEFAULT_LINK_BOOST_SLOTS.saturating_sub(1) }`!
        - If `granted_slots == 0` (cancelled/rejected/disconnected): abort job cleanly with `ExecutionError` (never continue `rust-lld` with 0 slots or update cgroup to 0!).
        - Update `current_held_slots = granted_slots`, `last_cgroup_slots = granted_slots`, and `cgroup_guard.update_cpu_slots(granted_slots)`!
     10. **Validate & materialize remote `.o` results + Tier-1 local fallback:**
         - Verify every `ThinLtoJobResult` satisfies `res.batch_id == batch_id`, `res.parent_job_id == ctx.job_id`, `res.job_index < job_count`, and exact-once coverage of `0..job_count` (reject duplicate/missing indices -> `fallback_whole_link = true`).
         - For each `!compile_locally`: verify `obj_raw_size > 0 && obj_raw_size <= MAX_BITCODE_OBJECT_BYTES as u64`, obtain raw bytes (`decompress_bitcode_inline` or `cfg.bridge.download_output_object`), verify `bytes.len() as u64 == obj_raw_size`, BLAKE3 == `obj_digest`, and `is_valid_object_for_target(&bytes, &cfg.target_triple)`, then write atomically via `safe_fs::write_confined_regular_file_atomic(&ctx.sandbox.emit_dir, &out_rel, &bytes, 0o644)`.
         - For `compile_locally == true`: if `cfg.local_clang_bin` is `Some(clang_bin)`, compile each locally in a fresh `bwrap` sandbox via `run_bwrap_dtlto_compile_with_cgroup` (passing `min_memory_bytes: ctx.min_memory_bytes`, bounded concurrency `<= granted_slots`, staging deduplicated `(name, digest)` inputs into a temp `stage_dir` inside `cfg.work_dir` via `safe_fs::hardlink_confined_regular_file` with `open_confined_regular_file` copy fallback on `EXDEV`, wiring child `cancel_tx` + cleanup of `stage_dir` in `spawn_blocking`), verify ELF, and write atomically via `safe_fs::write_confined_regular_file_atomic`. If `local_clang_bin` is `None` or any Tier-1 compile fails -> clean intermediates and return `{ ok: false, fallback_whole_link: true }`!
     11. Reply `{ ok: true }` so `rust-lld` finishes the final native ELF link!
   - **Safe nested cleanup helper `cleanup_dtlto_intermediates` (used by `CleanupForFallback` AND post-`rustc` before `collect_emit_dir_entries`):**
     - For `<job_dir>/dtlto` (mounted inside `bwrap`): NEVER remove `<job_dir>/dtlto` itself; iterate its direct entries and remove each via `safe_fs::remove_dir_all_confined(&dtlto_dir, Path::new(&name))` (cleaning `native/` and all staged `.bc` files without following symlinks!).
     - For `<job_dir>/emit`: unlink every path in `tracked_emit_intermediates` via `safe_fs::unlink_confined_file(&emit_dir, rel)`, AND walk `WalkDir::new(&emit_dir).follow_links(false)` unlinking any regular file ending in `.dist-file.json`, `.thinlto.bc`, `.imports`, or `.native.o` via `safe_fs::unlink_confined_file(&emit_dir, rel)`.

In `src/worker/runner.rs`:
1. **`MatchedToolchain` & `run_assigned_job` plumbing:**
   - Add `supports_dtlto_leader: bool` to `MatchedToolchain` (`runner.rs:8072`, populated in `find_matching_toolchain_inner` at `runner.rs:8230`).
   - Construct `DtltoServiceClient<CoordinatorChannel>` (same auth interceptor + `MAX_GRPC_MESSAGE_BYTES` as `wrap_cas_client` at `runner.rs:3470`) and pass `resolved_sandbox_mode`, `discovered_dtlto_clangs`, `dtlto_client`, and the DTLTO mailboxes into `run_assigned_job`.
   - Arm `dtlto_config: Some(...)` on `ExecutionContext` ONLY when `matches!(resolved_sandbox_mode, WorkerSandboxMode::LinuxNs { .. })`, `link_mode == LinkMode::ClientVirtualSysroot`, `crate::action_key::request_requires_bundled_rust_lld(&req)`, `matched_supports_dtlto_leader`, `SUPPORTED_DTLTO_TARGETS.contains(&req.target_triple.as_str())`, `rustdoc_test.is_none()`, `validated_bitcode.is_none()`, `validated_shard.is_none()`, and parsed toolchain `llvm_major >= 22`.
2. **Zero-slot resident permit lifecycle in `slot_control_task`:**
   - Move `let mut resident_permit: Option<OwnedSemaphorePermit> = Some(permit);` into `slot_control_task`, and have `slot_control_task` **return** `(resident_permit, extra_permits)` when `rx` closes so `run_assigned_job` keeps holding the returned permits until after `out_tx.send(JobCompleted / JobError)`!
   - State guards in `slot_control_task`:
     - `Release(n)`: unchanged (only touches `extra_permits`).
     - `RequestBoost`: if `resident_permit.is_none()` (parked), immediately `reply_tx.send(0)` and `continue`.
     - `ParkDtlto { reply_tx }`:
       - If `resident_permit.is_none()`, immediately reply `false`.
       - Register `dtlto_park_mailboxes[job_id]`, send `DtltoLeaderParkRequest { job_id }`, wait up to 5s (selected against `reply_tx.closed()`).
       - Remove mailbox and check `ack_rx.try_recv()` for late ack (mirroring `runner.rs:7723–7728`). If timed out/cancelled AFTER a late `parked == true` arrived (or if the main session loop receives a `DtltoLeaderParkAck { parked: true }` with no waiting mailbox!), immediately send `DtltoLeaderResumeRequest { job_id, desired_extra_slots: 0 }` (and/or reply `false`) so Coordinator and Worker never desync!
       - If `parked == true`: drop `extra_permits.take()` AND `resident_permit.take()` (dropping local semaphore usage to **0**!) and reply `true`; else reply `false`.
     - `ResumeDtlto { desired_extra, mut reply_tx }`:
       - If `resident_permit.is_some()` (already unparked), reply `1 + extra_permits.as_ref().map_or(0, |p| p.num_permits()) as u32`.
       - Register `dtlto_resume_mailboxes[job_id]`, send `DtltoLeaderResumeRequest { job_id, desired_extra_slots: desired_extra }`, wait (selected against `reply_tx.closed()`, NO 500ms timeout!) for `DtltoLeaderResumeGrant { granted_slots }`.
       - If `granted_slots == 0` or closed: reply `0` and continue.
       - Acquire `granted_slots` via `tokio::select! { biased; _ = reply_tx.closed() => { /* cancelled — drop permits on exit */ break; }, res = Arc::clone(&semaphore_c).acquire_many_owned(granted_slots) => res }` (NEVER hanging `handle.await` on cancel!).
       - Split 1 into `resident_permit`, remainder into `extra_permits`, reply `granted_slots`.
3. **Unified `DtltoBatchEvent` mailbox, disconnect cleanup & `GrpcDtltoHostBridge`:**
   - Define `enum DtltoBatchEvent { RequestBlobs(ThinLtoRequestBlobs), JobResult(ThinLtoJobResult) }` and `dtlto_batch_mailboxes: Arc<Mutex<HashMap<String, mpsc::UnboundedSender<DtltoBatchEvent>>>>` (plus `dtlto_park_mailboxes` and `dtlto_resume_mailboxes`).
   - Route `ThinLtoRequestBlobs`, `ThinLtoJobResult`, `DtltoLeaderParkAck`, `DtltoLeaderResumeGrant` in the main `WorkerSession` loop into these mailboxes.
   - **Session disconnect cleanup (`runner.rs:5007–5018`):** Clear `dtlto_park_mailboxes`, `dtlto_resume_mailboxes`, and `dtlto_batch_mailboxes` alongside `slot_grant_mailboxes` / `bitcode_result_mailboxes` before `job_tasks.join_next()`!
   - `GrpcDtltoHostBridge`:
     - `submit_and_upload_missing`: registers `(batch_id, tx)` in `dtlto_batch_mailboxes` (storing `rx` in the bridge), sends `ThinLtoBatchSubmit`, awaits first `DtltoBatchEvent::RequestBlobs(req)` (note: Phase-1 cache hits in M3 arrive AFTER `RequestBlobs` on the same channel so they are buffered cleanly for `run_batch_and_collect_results`!). If `!req.rejected_reason.is_empty()` -> remove mailbox and return `Err`. If `!req.missing_digests.is_empty()` -> stream `DtltoTransientChunk`s via `DtltoServiceClient::upload_transient_blobs` opening each digest via `safe_fs::open_confined_regular_file` (re-verifying exact `size_bytes`/EOF, chunking at `CHUNK_SIZE_BYTES`, compressing via `compress_chunk_level` + `adaptive_zstd_level`, emitting `zstd_data: Vec::new(), raw_len: 0` for 0-byte blobs, setting `batch_id`/`digest`/`total_size` on chunk 0, and asserting `resp.blobs_uploaded as usize == req.missing_digests.len()`). **On ANY upload/count error after Phase-1 accept:** call `self.cancel_batch(&batch_id, &parent_job_id, "transient upload failed").await` and remove mailbox before returning `Err`!
     - `run_batch_and_collect_results`: sends `ThinLtoBatchInputsReady`, loops reading `DtltoBatchEvent`: on `JobResult(r)` pushes to `results` until `results.len() == job_count`; on `RequestBlobs(late)` (Coordinator `mark_dtlto_batch_inputs_ready` rejection!) immediately calls `cancel_batch` and returns `Err(late.rejected_reason)`. Removes mailbox via RAII guard on drop!
     - `download_output_object`: pulls `digest` via `pull_digests_into_cas_singleflight` into `sandbox_mgr.cas`, reads verified raw bytes while holding `PinGuard`.
     - `cancel_batch`: removes mailbox and sends `ThinLtoBatchCancel`.

**Steps:**
1. Update `src/worker/executor.rs`: `SlotControlMsg`, `ConfinedHostFile`, `DtltoHostBridge`, `DtltoLinkLeaderConfig` on `ExecutionContext`, `normalized_env` stripping, second boost connection support, `handle_dtlto_ipc_connection` (selected with `child.wait()`/`cancel_fut`/`timeout`), Tier-1 local `bwrap`+`clang-<major>` fallback, and `cleanup_dtlto_intermediates`.
2. Update `src/guest/worker.rs`, `src/worker/bwrap.rs` (7 tests), and `tests/m6a1_tree_bundles_e2e.rs` for `SlotControlMsg` / `ExecutionContext`.
3. Update `src/worker/runner.rs`: `MatchedToolchain.supports_dtlto_leader`, `DtltoServiceClient` plumbing, `slot_control_task` resident permit move + `ParkDtlto`/`ResumeDtlto` + return permits, unified `DtltoBatchEvent` mailboxes + disconnect cleanup, and `GrpcDtltoHostBridge`.
4. Add unit tests in `executor.rs` and `runner.rs`.

**Tests:**
- `worker::executor::tests::dtlto_dist_file_validation_confinement_and_emit_dir_cleanup`: verifies valid `dist-file.json` parsing & flag stripping, rejects non-single-component or `emit`-rooted primary/imports, rejects unexpected `job.args` tokens, rejects symlink/FIFO replacement on `ConfinedHostFile`, rejects >cap sparse input, rejects `ParkDtlto == false` fail-closed (calling `cancel_batch`), verifies Tier-1 local fallback, and verifies `cleanup_dtlto_intermediates` removes `<job_dir>/dtlto/native/` + `emit_dir` intermediates while keeping `<job_dir>/dtlto` mountpoint intact.
- `worker::runner::tests::slot_control_park_and_resume_dtlto_releases_and_reacquires_resident_permit`: verifies `ParkDtlto` drops semaphore permits `N -> 0` on `ParkAck`, rejects `RequestBoost` while parked, `ResumeDtlto` re-acquires `granted_slots` on `ResumeGrant`, cancel during blocked `acquire_many_owned` exits promptly without hanging, and returned permits stay alive until `run_assigned_job` drops them.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- worker::executor::tests::dtlto_ worker::runner::tests::slot_control_park` passes.

**Commit:** `feat(worker): wire Link Leader DTLTO IPC, zero-slot parking, and two-tier fallback`

---

## Phase 4: Milestone 2b End-to-End Distributed ThinLTO Integration Tests

**Goal:** Prove end-to-end Distributed ThinLTO on a real multi-crate `-C linker-plugin-lto` Linux Rust binary compiled and linked through a real Coordinator, forwarding test proxy, Link Leader worker, and Peer Worker(s), deterministically exercising peer distribution, zero-slot parking, `--whole-archive`, Tier-1 per-module fallback, and Tier-2 whole-link fallback.

**Edit:**
- `tests/m2b_dtlto_link_leader_e2e.rs` (new file)

**Steps:**
1. Gate with `#![cfg(all(target_os = "linux", target_env = "gnu"))]`.
2. Discover a matching `(rustup toolchain with supports_dtlto_leader, host clang-<major>)` + `bwrap` (gracefully skip only if host lacks `bwrap` or a matching toolchain+`clang-22+` pair). Sanitize `SHARDC_*` / `RUSTFLAGS` env vars on spawned `rustc` processes (matching `SANITIZED_ENV_VARS` in `tests/m1_linker_plugin_lto_and_dtlto_caps_e2e.rs:60–124`).
3. Pass `Some(PathBuf::from(env!("CARGO_BIN_EXE_shardc")))` via `run_worker_with_shutdown_with_driver_exe` (`runner.rs:2679`) so `/__shardc__/bin/shardc` inside `bwrap` is the real `shardc` binary!
4. Include a lightweight test-only forwarding `WorkerService` proxy in front of the real `CoordinatorState` that: (i) strips `dtlto_clang_backends` from `w-leader`'s `WorkerRegister` (and strips `toolchains` from `w-peer`'s `WorkerRegister` in Test 1) so Coordinator routes deterministically, and (ii) records wire frames (`ThinLtoBatchSubmit`, `DtltoLeaderParkRequest`/`Ack`, `ThinLtoBackendTask`/`Done` per worker, `ThinLtoJobResult`, `ThinLtoRequestBlobs`, `DtltoLeaderResumeRequest`/`Grant`) for exact assertions!

**Tests:**
- `m2b_real_rust_linker_plugin_lto_binary_distributes_thinlto_across_peer_with_cap_one`: compiles a real 2-crate Rust library (`-C linker-plugin-lto`) + binary (`-C linker-plugin-lto`), links remotely with tenant `max_concurrent_jobs = 1` across `w-leader` (stripped `dtlto_clang_backends`) and `w-peer` (stripped `toolchains`); asserts recorded wire frames prove `w-leader` parked & resumed without deadlock and `w-peer` executed `>= 1` `ThinLtoBackendTask` returning `ok = true`, executes the resulting ELF binary verifying expected cross-crate output, asserts `dtlto_transient.live_bytes() == 0`, and asserts `ActionResult.outputs` contains zero `.dist-file.json`/`.thinlto.bc`/`.imports`/`.native.o` files.
- `m2b_tier1_per_module_local_fallback_and_tier2_whole_link_fallback_produce_valid_binary`: (a) runs with only `w-leader` (proxy strips `dtlto_clang_backends` so Coordinator emits `ThinLtoJobResult { compile_locally: true }` while `w-leader` still has its real local `clang-<major>`) -> asserts recorded `compile_locally == true` and succeeds via Tier-1 host-sandboxed local `clang` fallback; (b) runs with `dtlto_transient_cas_max_bytes = 0` -> asserts recorded `ThinLtoRequestBlobs { rejected_reason != "" }` and succeeds via Tier-2 single-worker `rust-lld` whole-link fallback; executes both resulting binaries!
- `m2b_whole_archive_constructor_preserved_during_rlib_unpacking`: compiles a real `-C linker-plugin-lto` `libctor.rlib` containing a `.init_array` constructor + `main.o`, invokes `shardc-lld-driver` with `-Wl,--whole-archive <libctor.rlib> -Wl,--no-whole-archive` wired to the real host DTLTO IPC + Coordinator + Peer Worker, asserts DTLTO distributed ThinLTO modules AND executing the linked binary runs the `.init_array` constructor!

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --test m2b_dtlto_link_leader_e2e` passes.
- Full unit test suite `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib` passes.

**Commit:** `test(e2e): add Milestone 2b end-to-end Distributed ThinLTO Link Leader tests`
