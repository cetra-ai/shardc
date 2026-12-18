# Plan: Milestone 4 — Lazy On-Demand Thin-Binary Stubs (`SHARDC_EXEC_STUB_V1`)

This plan implements Milestone 4 of `docs/DESIGN_THIN_TARGET_AND_COMPAT.md` (§2.2F): adding `client.thin_binaries = "tests" | "all" | "off"` (default `"tests"`, env `SHARDC_THIN_BINARIES`), the secure 6-line `SHARDC_EXEC_STUB_V1` shebang executable stub format (with `# coordinator=<advisory-url>` match check and `# checksum=<32-char-blake3-hex>` integrity check), coordinator retention confirmation (`cas_retained = matched_action_key.is_some()`), decoupling `omit_stub_eligible` from `omit_exec_stubs`, the multi-call `shardc-exec-stub` helper dispatched via `std::env::args_os()` at the top of `src/main.rs` (resolving symlinks with `canonicalize` + `.arg0(&invoked_path)`, handling read-only parent directories, hydrating atomically via M3a daemon CAS + CoW reflink + macOS `codesign` + preserved `mtime`, and `execv`ing in place), and full `shardc hydrate` support for `SHARDC_EXEC_STUB_V1` files.

## Prerequisites

- Base branch: `main` at `3d2471a` or later (Milestones 1, 2, 3a, and 3b merged).
- Toolchain: stable `rustc` / `cargo` on Linux x86_64.
- Work in a git worktree under `.claude/worktrees/<name>` on a dedicated branch; never edit the primary checkout directly.

## Read first

- `docs/DESIGN_THIN_TARGET_AND_COMPAT.md` §2.2F, §3 (M4 row), §5 (Milestone 4).
- `src/config.rs` lines 92–200, 570–585 (`SHARDC_COORDINATOR`), 710–745, 1690–1705 (`ClientConfig`, `client_bin_dir`).
- `src/stub.rs` lines 1–95, 185–275, 315–400 (`is_stub_eligible_output`, `read_stub_file`, `read_matching_stub_mtime`, `hydrate_stub_atomic`, `hydrate_stub_from_file`).
- `src/client/cargo_cmd.rs` lines 975–1030 (`install_wrapper_symlink`, `ensure_rustdoc_wrapper_symlink`).
- `src/main.rs` lines 1–95 (`run`, pre-Tokio dispatch).
- `src/client/daemon.rs`: `RemoteDaemonOutcomeWire::Completed` (`L752`), `RemoteDaemonOutcome::Completed` (`L1124`), `RemotePipelineOutcome::Completed` (`L8128`), `try_complete_from_ac_hit` (`L8616–8695`), local AC hit (`L8938–9090`), `PrepareAction` (`L9322`), `GetActionResult` (`L9402`), `Execute` completion (`L10015–10140`), `execute_client_shards` (`L10597`), `download_action_outputs` / `download_action_outputs_staged`, `DaemonClient::hydrate_stubs` (`L14475`), `DaemonClient::hydrate_stubs_direct_with_transport` (`L14564`), and test literals (`L16434, 16448, 16471, 26272, 34162, 34188, 34232, 35310, 35333, 35351`).
- `src/client/remote_exec.rs` lines 470–790 (`materialize_remote_outputs_with_cas_pins`), 1040–1135 (`try_finalize_remote`).
- `src/client/wrap.rs` lines 500–525 (`should_omit_output_blobs`), 2395–2445 (`omit_output_blobs`, `no_cache`), 2866, 3235, 4020, 12479, 12679–15820.
- `src/client/hydrate.rs` lines 4095–4130 (`discover_stubs_recursively`).
- `tests/m8b_binary_action_cache_e2e.rs` lines 1910–2040; `tests/m7e2_thin_target_bin_bitcode_sharding_e2e.rs` lines 1795–1945; `tests/m6d1_sysroot_lld_e2e.rs` lines 1248–1360; `tests/m6d2_external_libs_e2e.rs` lines 1438–1545.

## What it is, and what it is not

- **What works when done:**
  - `client.thin_binaries` (`"tests"` default, `"all"`, `"off"`, env `SHARDC_THIN_BINARIES`) controls lazy binary stubbing.
  - With default `"tests"`, `cargo build --tests` / `cargo test --no-run` writes tiny (`<= 512`-byte) `0o755` `SHARDC_EXEC_STUB_V1` stubs for daemon-executed remote-linked `--test` binaries whenever coordinator confirms `matched_action_key.is_some()` (skipping downloading hundreds of MB of unexecuted test binaries!), while `[[bin]]`, `cdylib`, `proc-macro`, and `build_script_*` remain eagerly materialized.
  - With `"all"`, both `--test` and `[[bin]]` remote-linked binaries emit `SHARDC_EXEC_STUB_V1` stubs (still strictly excluding `cdylib`, `proc-macro`, and `build_script_*`).
  - Executing any `SHARDC_EXEC_STUB_V1` binary (directly, via `cargo test`, or through a symlink!) triggers `shardc-exec-stub` via `#!`, resolves symlinks via `canonicalize` (preventing infinite `execve` loops while preserving `invoked_path` via `.arg0()`), preserves arbitrary non-UTF-8 arguments (`args_os()`), validates checksum & advisory coordinator URL against trusted user config/env (NEVER redirecting auth tokens), hydrates the real binary via daemon CAS (`EnsureCasBlobs` + CoW reflink + `chmod 0o755` + macOS `codesign` + preserved `mtime` + atomic rename, or staging fallback if parent dir is read-only, or direct gRPC fallback without calling `CasStore::open()`), and `execv`s the hydrated binary in place.
  - `shardc hydrate` discovers and materializes both `MRSTUB01` and `SHARDC_EXEC_STUB_V1` stubs (including macOS `codesign` on both `consume_staged = true` and `false` paths).
  - If the coordinator does not confirm retention (`matched_action_key.is_none()`), or if running without a daemon (`--no-daemon`), or if the shebang path exceeds 120 bytes or contains whitespace, `shardc` transparently downloads and materializes the real binary eagerly.
- **What is out of scope:**
  - `--no-daemon` direct mode (`try_remote_execute` / `finalize_remote_success`) intentionally downloads linked binaries eagerly (it already sets `no_cache = true` when `selected_link_mode` is `None`, avoiding dead code in `try_remote_execute`).
  - Windows `.exe` stub launchers (Linux and macOS only).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| D1 | Default `client.thin_binaries = ThinBinariesMode::Tests` (`"tests"`). `"all"` also stubs `RemoteLinkKind::Bin`; `"off"` disables exec-stubbing. `RemoteLinkKind::Cdylib`, `RemoteLinkKind::ProcMacro`, and `build_script_*` are ALWAYS excluded. |
| D2 | `SHARDC_EXEC_STUB_V1` format (`<= 512` bytes, mode `0o755`, matching `DESIGN_THIN_TARGET_AND_COMPAT.md` §2.2F): line 1 `#!/<shebang_path>`, line 2 `# SHARDC_EXEC_STUB_V1`, line 3 `# digest=<64_hex_blake3>`, line 4 `# size=<u64>`, line 5 `# coordinator=<advisory_url>`, line 6 `# checksum=<32_hex_blake3_of_lines_2_to_5>`. ZERO untrusted `config=` / `socket=` fields; `# coordinator=` is strictly an advisory match check against user's trusted `config.client.coordinator_url` (refusing mismatch rather than redirecting!). |
| D3 | Shebang helper symlink `<resolved_data_dir>/client/bin/shardc-exec-stub -> <canonical current_exe>` installed atomically via `ensure_exec_stub_symlink` (calling `create_dir_all(bin_dir)` first). Reject exec-stubbing (fall back to eager download) if shebang path is non-UTF-8, `> 120` bytes, or contains ASCII whitespace/NUL. |
| D4 | Coordinator retention gate & strict decoupling of `emit_stubs` vs `omit_exec_stubs`: propagate `cas_retained: bool` (`matched_action_key.is_some()`) on `RemotePipelineOutcome::Completed`, `RemoteDaemonOutcomeWire::Completed` (`#[serde(default)]`), and `RemoteDaemonOutcome::Completed`. In `wrap.rs`, keep `emit_stubs = should_omit_output_blobs(...)` distinct from `omit_output_blobs = emit_stubs || exec_stub_shebang.is_some()`. In `daemon.rs`, compute `is_linked_binary = request_is_linked_binary(&req)`, `omit_stub_eligible = req.omit_output_blobs && !is_linked_binary`, and `omit_exec_stubs = req.omit_output_blobs && cas_retained && is_linked_binary`. |
| D5 | In `src/main.rs`, inspect `std::env::args_os()` BEFORE `std::env::args().collect()`. In `src/client/exec_stub.rs`, resolve `target_path = fs::canonicalize(&invoked_path)` (preventing symlink infinite `execve` loops), handle read-only parent dirs via staging fallback, and invoke `Command::new(&exec_target).arg0(&invoked_path).args(user_args).exec()`. |
| D6 | Recognize BOTH `MRSTUB01` and `SHARDC_EXEC_STUB_V1` in `src/stub.rs::read_matching_stub_mtime` and `src/client/hydrate.rs::discover_stubs_recursively`, and run `maybe_codesign_staged_macho` BEFORE `set_times` in `src/stub.rs::hydrate_stub_from_file(..., consume_staged = true)` and `hydrate_stub_atomic` so macOS Apple Silicon executables are always ad-hoc signed on every hydration path. |

## Versions

No new crate dependencies are added.

## Phase dependency graph

```
Phase 1 (Config ThinBinariesMode + SHARDC_EXEC_STUB_V1 format/codesign + shardc-exec-stub helper + main.rs dispatch)
   │
   ▼
Phase 2 (cas_retained propagation + daemon/wrap/remote_exec omission & emission + shardc hydrate + E2E suite)
```

---

## Phase 1: `ThinBinariesMode` config, `SHARDC_EXEC_STUB_V1` format, `codesign` & `shardc-exec-stub` helper

**Goal:** Add `client.thin_binaries` config, the 6-line `SHARDC_EXEC_STUB_V1` parse/write/hydrate APIs (with checksum, advisory coordinator, macOS `codesign` on all hydration paths, and integration into `read_matching_stub_mtime`), atomic `shardc-exec-stub` symlink helper, and symlink-/read-only-/non-UTF-8-safe `shardc-exec-stub` execution runtime.

**Edit:**
- `src/config.rs`
- `src/stub.rs`
- `src/client/cargo_cmd.rs`
- `src/client/mod.rs`
- `src/client/exec_stub.rs` *(new file)*
- `src/main.rs`

**Contracts:**

In `src/config.rs`:
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThinBinariesMode {
    Off,
    #[default]
    Tests,
    All,
}
```
Add `pub thin_binaries: ThinBinariesMode` to `ClientConfig` (default `ThinBinariesMode::Tests`; env `SHARDC_THIN_BINARIES` parsed case-insensitively `"off" | "tests" | "all"`, returning a clear `anyhow::Error` on invalid value).

In `src/stub.rs`:
```rust
pub const EXEC_STUB_HEADER: &str = "# SHARDC_EXEC_STUB_V1";
pub const MAX_EXEC_STUB_BYTES: usize = 512;
pub const MAX_EXEC_STUB_SHEBANG_PATH_BYTES: usize = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecStubMetadata {
    pub digest: String,
    pub size_bytes: u64,
    pub coordinator_url: String,
}

/// Returns `true` for linked executable outputs eligible for `SHARDC_EXEC_STUB_V1`:
/// `is_executable` is `true`, `!is_stub_eligible_output(rel_path)`, `!rel_path.contains(".dSYM/")`,
/// filename does not contain `".so."` (versioned shared library), and extension is not one of
/// `rlib | rmeta | so | dylib | dll | d | pdb | a | o | dwo | bc`.
pub fn is_exec_stub_eligible_output(rel_path: &str, is_executable: bool) -> bool;

/// Computes the 32-char lowercase hex BLAKE3 checksum over canonical lines 2..=5:
/// `format!("{EXEC_STUB_HEADER}\n# digest={digest}\n# size={size_bytes}\n# coordinator={coordinator_url}\n")`
/// (first 16 bytes of BLAKE3 hash = 32 hex chars).
pub fn compute_exec_stub_checksum(digest: &str, size_bytes: u64, coordinator_url: &str) -> String;

/// Parses a `SHARDC_EXEC_STUB_V1` shebang stub strictly:
/// - `bytes.len() <= MAX_EXEC_STUB_BYTES` and starts with `b"#!"`
/// - Exactly 6 non-empty lines (optional trailing `\n`, no extra lines):
///   - Line 1: `#!<path>` (non-empty path)
///   - Line 2: `# SHARDC_EXEC_STUB_V1`
///   - Line 3: `# digest=<64_hex>` (validated via `CasStore::validate_digest`)
///   - Line 4: `# size=<u64>`
///   - Line 5: `# coordinator=<non-empty, no whitespace/control chars>`
///   - Line 6: `# checksum=<32_hex>` matching `compute_exec_stub_checksum(digest, size, coordinator)`
pub fn parse_exec_stub_bytes(bytes: &[u8]) -> Option<ExecStubMetadata>;

/// Reads `path` (non-following via `symlink_metadata`, regular file `1..=MAX_EXEC_STUB_BYTES`)
/// and returns `Ok(Some(meta))` iff it is a valid `SHARDC_EXEC_STUB_V1` stub.
pub fn read_exec_stub_file(path: &Path) -> anyhow::Result<Option<ExecStubMetadata>>;

/// Validates that `shebang_path` is absolute, UTF-8, `<= MAX_EXEC_STUB_SHEBANG_PATH_BYTES`,
/// non-empty, and contains no ASCII whitespace or NUL.
pub fn is_valid_exec_stub_shebang_path(shebang_path: &Path) -> bool;

/// Atomically writes a `0o755` `SHARDC_EXEC_STUB_V1` stub file at `dest`
/// (rejecting invalid `shebang_path`, invalid digest, `coordinator_url` that is empty or
/// contains ASCII whitespace/control chars, or rendered output `> MAX_EXEC_STUB_BYTES`).
pub fn write_exec_stub_atomic(
    dest: &Path,
    shebang_path: &Path,
    meta: &ExecStubMetadata,
) -> anyhow::Result<()>;

/// Atomically hydrates a `SHARDC_EXEC_STUB_V1` stub at `stub_path` from a verified
/// staged/CAS file at `staged_path` without mutating or unlinking `staged_path`,
/// using `reflink_or_copy_to_dest_atomic(..., is_executable = true, Some(orig_mtime))`.
/// Returns `Ok(false)` if `stub_path` was already hydrated concurrently.
pub fn hydrate_exec_stub_from_file(
    stub_path: &Path,
    expected: &ExecStubMetadata,
    staged_path: &Path,
    verified_digest: &str,
) -> anyhow::Result<bool>;
```
Update `src/stub.rs`:
- `read_matching_stub_mtime(stub_path, expected_digest)` (`L220–253`): recognize BOTH `MRSTUB01` (exact 108-byte file via `read_stub_file`) AND `SHARDC_EXEC_STUB_V1` (via `read_exec_stub_file`), returning `Ok(Some(orig_mtime))` if either matches `expected_digest`, `Ok(None)` if neither is a stub (already hydrated), or `Err` on digest mismatch!
- `hydrate_stub_atomic` (`L318–328`) and `hydrate_stub_from_file` `consume_staged == true` branch (`L373–391`): apply `set_permissions(mode)` -> close/drop handle -> call `crate::client::wrap_common::maybe_codesign_staged_macho(path, expected.is_executable)?` -> reopen for write and call `set_times(FileTimes::new().set_modified(orig_mtime))` (AFTER `codesign`, since `codesign` bumps `mtime`!) -> atomic `persist`/`rename`!

In `src/client/cargo_cmd.rs`:
```rust
pub const EXEC_STUB_BIN_NAME: &str = "shardc-exec-stub";

/// Atomically creates or updates `<bin_dir>/shardc-exec-stub` pointing to `self_exe`
/// (calling `std::fs::create_dir_all(bin_dir)` first, mirroring `ensure_rustdoc_wrapper_symlink`).
pub fn ensure_exec_stub_symlink(bin_dir: &Path, self_exe: &Path) -> anyhow::Result<PathBuf>;
```

In `src/client/exec_stub.rs` (exported via `pub mod exec_stub;` in `src/client/mod.rs`):
```rust
/// Multi-call entry point when `argv[0]` basename is `shardc-exec-stub`.
/// Accepts raw `OsString` args from `std::env::args_os()` to preserve non-UTF-8 arguments.
pub fn run_exec_stub_cli(raw_os_args: &[std::ffi::OsString]) -> anyhow::Result<i32>;
```

**Delicate logic (`src/client/exec_stub.rs`):**
1. **Symlink resolution & already-hydrated fast path (zero infinite `execve` loop!):**
   - If `raw_os_args.len() < 2`, print usage error to stderr and return `Ok(1)`.
   - `let invoked_path = PathBuf::from(&raw_os_args[1]);` and `let user_args = &raw_os_args[2..];`.
   - Resolve symlinks via `let target_path = fs::canonicalize(&invoked_path).with_context(|| format!("failed to resolve stub path {}", invoked_path.display()))?;`.
   - Call `read_exec_stub_file(&target_path)?`:
     - If `None`: a concurrent process already hydrated `target_path`! Immediately execute via `exec_replacing_process(&target_path, &invoked_path, user_args)` (without building a Tokio runtime or loading config!).
2. **Trusted config loading & advisory coordinator match check (ZERO untrusted redirection!):**
   - Load config strictly from invoking user's trusted sources: `let config = Config::load(None)?;` (respecting `SHARDC_CONFIG`, `SHARDC_COORDINATOR`, `SHARDC_DAEMON_SOCKET`, `SHARDC_DATA_DIR`, etc.).
   - Advisory match check: normalize trailing `'/'` on `meta.coordinator_url` and `config.client.coordinator_url`; if they differ, print a clear error to stderr (`shardc-exec-stub: stub {} was built against coordinator {} which differs from configured coordinator {}; refusing to redirect credentials (run with matching config or rebuild)`, target_path, stub_coord, cfg_coord) and return `Ok(1)`!
3. **Hydration with read-only parent directory fallback & zero-loop guarantee:**
   - Helper `fn parent_dir_is_writable(target_path: &Path) -> bool`: probes `tempfile::NamedTempFile::new_in(parent).is_ok()` (immediately dropping the probe file) so read-only parent directories are detected cleanly BEFORE downloading AND without relying on `std::io::Error` crossing the UDS JSON boundary!
   - Also keep `fn is_readonly_fs_err(err: &anyhow::Error) -> bool` checking `ErrorKind::PermissionDenied` / `EROFS` as defense-in-depth for in-process `hydrate_exec_stub_from_file`.
   - Helper `fn stage_exec_stub_copy_for_readonly(staging_dir: &Path, target_path: &Path) -> anyhow::Result<PathBuf>`: creates `staging_dir` and copies the stub file to `<staging_dir>/.exec-ro-<pid>-<uuid>` so `dc.hydrate_stubs` or `hydrate_stubs_direct_with_transport` hydrates that writable temp copy directly.
   - Build a lightweight current-thread Tokio runtime (`tokio::runtime::Builder::new_current_thread().enable_all().build()?`).
   - Inside `rt.block_on(...)`, obtain the final executable path `exec_path: PathBuf` (normally `target_path`, or a private staged executable under `config.client_staging_dir()` if `target_path.parent()` is read-only!):
     - **Path A (Daemon):** try `DaemonClient::connect_or_spawn(&config).await`:
       - Call `dc.ensure_cas_blobs(&config.client.coordinator_url, vec![CasBlobRequest { digest: meta.digest.clone(), size_bytes: meta.size_bytes, is_executable: true }]).await`:
         - If `!outcome.missing_digests.is_empty()`: print actionable error (`shardc-exec-stub: binary {} (digest {}) is no longer in coordinator CAS; re-run your build to rebuild it`) and return `Ok(1)`.
         - If `outcome.cas_enabled` and `let Some(pinned) = outcome.pinned.first()`:
           - Try `hydrate_exec_stub_from_file(&target_path, &meta, &pinned.path, &pinned.digest)`:
             - `Ok(_)`: `exec_path = target_path.clone()`.
             - `Err(err)` if `is_readonly_fs_err(&err)`: create `config.client_staging_dir()`, pick unique staging path `.exec-ro-<pid>-<uuid>`, call `crate::client::materialize::reflink_or_copy_to_dest_atomic(&pinned.path, &ro_path, true, None)?`, set `exec_path = ro_path`!
             - `Err(err)`: propagate `err`.
           - Drop `outcome.uds_claim_guard`.
         - Else (`!outcome.cas_enabled`):
           - Let `hydrate_dest = if parent_dir_is_writable(&target_path) { target_path.clone() } else { stage_exec_stub_copy_for_readonly(&config.client_staging_dir(), &target_path)? };`.
           - Call `dc.hydrate_stubs(&config.client.coordinator_url, &[HydrateTarget { path: hydrate_dest.clone(), stub }]).await?`:
             - On `HydrateOutcome::MissingBlobs { .. }`: print actionable error and return `Ok(1)`!
             - On `HydrateOutcome::Ok { .. }`: `exec_path = hydrate_dest`.
     - **Path B (Direct gRPC fallback if daemon unavailable/errored — NEVER calling `CasStore::open()`):**
       - Build `let transport = crate::transport::CoordinatorClientTransport::from_client_config(&config.client)?;`.
       - Let `hydrate_dest = if parent_dir_is_writable(&target_path) { target_path.clone() } else { stage_exec_stub_copy_for_readonly(&config.client_staging_dir(), &target_path)? };`.
       - Call `DaemonClient::hydrate_stubs_direct_with_transport(&config.client.coordinator_url, &[HydrateTarget { path: hydrate_dest.clone(), stub }], &transport).await?` (exact 3-arg signature!).
       - On `HydrateOutcome::MissingBlobs { .. }`: print actionable error and return `Ok(1)`!
       - On `HydrateOutcome::Ok { .. }`: `exec_path = hydrate_dest`.
   - Drop `rt` BEFORE executing!
   - **Final anti-loop guard:** verify `read_exec_stub_file(&exec_path)?.is_none()` before calling `exec_replacing_process(&exec_path, &invoked_path, user_args)` (if still a stub, bail with an explicit error rather than ever re-entering `shardc-exec-stub`!).
4. **Process replacement preserving `argv[0]` & non-UTF-8 `user_args`:**
   ```rust
   fn exec_replacing_process(
       exec_path: &Path,
       invoked_path: &Path,
       user_args: &[std::ffi::OsString],
   ) -> anyhow::Result<i32> {
       use std::os::unix::process::CommandExt;
       let err = std::process::Command::new(exec_path)
           .arg0(invoked_path)
           .args(user_args)
           .exec();
       eprintln!("shardc-exec-stub: failed to exec {}: {err}", exec_path.display());
       Ok(if err.kind() == std::io::ErrorKind::NotFound { 127 } else { 126 })
   }
   ```

**Steps:**
1. In `src/config.rs`: add `ThinBinariesMode`, `ClientConfig.thin_binaries` (default `ThinBinariesMode::Tests`), `SHARDC_THIN_BINARIES` env parsing, and unit test `client_thin_binaries_mode_defaults_toml_and_env_overrides`.
2. In `src/stub.rs`:
   - Implement `EXEC_STUB_HEADER`, `MAX_EXEC_STUB_BYTES`, `MAX_EXEC_STUB_SHEBANG_PATH_BYTES`, `ExecStubMetadata`, `is_exec_stub_eligible_output`, `compute_exec_stub_checksum`, `parse_exec_stub_bytes`, `read_exec_stub_file`, `is_valid_exec_stub_shebang_path`, `write_exec_stub_atomic`, and `hydrate_exec_stub_from_file`.
   - Update `read_matching_stub_mtime` to recognize BOTH `MRSTUB01` and `SHARDC_EXEC_STUB_V1`, and add `maybe_codesign_staged_macho` BEFORE `set_times` in `hydrate_stub_atomic` and `hydrate_stub_from_file` (`consume_staged == true`).
   - Add unit tests in `src/stub.rs`:
     - `exec_stub_roundtrip_validation_and_rejection_of_tampered_checksum_extra_lines_or_bad_shebang` (tests valid 6-line roundtrip, mode `0o755`, tampered checksum/digest/size rejected, extra untrusted `config=` line rejected, >120 byte / whitespace shebang rejected, `is_exec_stub_eligible_output` rejecting `.rlib`/`.so`/`.so.1`/`.dylib`/`.dll`/`.d`/`.rcgu.o`/`.dwo`/`.bc`/non-exec).
     - `hydrate_exec_stub_from_file_preserves_mtime_sets_0755_and_is_idempotent` (verifies `hydrate_exec_stub_from_file` AND `hydrate_stub_from_file` on a `SHARDC_EXEC_STUB_V1` file preserve mtime, set `0o755`, leave CAS source untouched, and return `Ok(false)` on second call!).
3. In `src/client/cargo_cmd.rs`: add `EXEC_STUB_BIN_NAME` and `ensure_exec_stub_symlink` (calling `std::fs::create_dir_all(bin_dir)` + `install_wrapper_symlink`).
4. Create `src/client/exec_stub.rs` and declare `pub mod exec_stub;` in `src/client/mod.rs`.
5. In `src/main.rs:31` (top of `run()`, BEFORE `std::env::args().collect()`!): check `std::env::args_os()` `argv[0]` basename == `"shardc-exec-stub"` and dispatch to `shardc::client::exec_stub::run_exec_stub_cli(&raw_os_args)`.

**Tests:**
- `config::tests::client_thin_binaries_mode_defaults_toml_and_env_overrides`
- `stub::tests::exec_stub_roundtrip_validation_and_rejection_of_tampered_checksum_extra_lines_or_bad_shebang`
- `stub::tests::hydrate_exec_stub_from_file_preserves_mtime_sets_0755_and_is_idempotent`

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- --test-threads=8 config::tests stub::tests` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo check --all-targets` passes.

**Commit:** `feat(thin-bin): add ThinBinariesMode, SHARDC_EXEC_STUB_V1 format, and shardc-exec-stub helper`

---

## Phase 2: Retention-gated exec-stub emission, daemon omission, `shardc hydrate` & E2E suite

**Goal:** Propagate `cas_retained` (`matched_action_key.is_some()`), strictly decouple `omit_stub_eligible` from `omit_exec_stubs`, emit `SHARDC_EXEC_STUB_V1` for eligible daemon-executed remote-linked binaries, support exec-stubs in `shardc hydrate`, and verify lazy hydration + symlink invocation + non-UTF-8 args + `cdylib` exclusion + unconfirmed-retention fallback end-to-end.

**Edit:**
- `src/client/daemon.rs`
- `src/client/remote_exec.rs`
- `src/client/wrap.rs`
- `src/client/hydrate.rs`
- `tests/m8b_binary_action_cache_e2e.rs`
- `tests/m7e2_thin_target_bin_bitcode_sharding_e2e.rs`
- `tests/m6d1_sysroot_lld_e2e.rs`
- `tests/m6d2_external_libs_e2e.rs`
- `tests/m4_thin_binaries_e2e.rs` *(new E2E test file)*

**Contracts:**

In `src/client/daemon.rs`:
- Add `#[serde(default)] pub cas_retained: bool` to `RemoteDaemonOutcomeWire::Completed` (`L752`), `pub cas_retained: bool` to `RemoteDaemonOutcome::Completed` (`L1124`), and `cas_retained: bool` to `RemotePipelineOutcome::Completed` (`L8128`).
- Decouple `omit_stub_eligible` and `omit_exec_stubs` in BOTH `execute_remote_pipeline_with_options` AND `try_complete_from_ac_hit` (`L8616–8695`):
  ```rust
  let cas_retained = matched_action_key.as_deref().is_some_and(|k| !k.is_empty());
  let is_linked_binary = crate::action_key::request_is_linked_binary(&req);
  let omit_stub_eligible = req.omit_output_blobs && !is_linked_binary;
  let omit_exec_stubs = req.omit_output_blobs && cas_retained && is_linked_binary;
  ```
- Pass BOTH `omit_stub_eligible: bool` AND `omit_exec_stubs: bool` into `download_outputs_with_transport_retry`, `download_outputs_for_pipeline`, `download_action_outputs`, and `download_action_outputs_staged` (with `execute_client_shards` at `L10597` and unit test callers at `L16434, 16448, 16471, 34162, 34188, 34232, 35310, 35333, 35351` passing `omit_exec_stubs = false`, forwarding `cas_retained` at both UDS bridge sites `L5926 -> 5955` and `L14366 -> 14385`, and optionally asserting `!cas_retained` in the legacy JSON `match` at `L26272`).
- Inside `download_action_outputs`, `download_action_outputs_staged`, AND the local-AC hit path (`L8938–9009`: BOTH `needs_cas_download` at `L8939–8942` AND the `!needs_cas_download` fast loop at `L8950–8956`, plus passing both booleans to `download_outputs_with_transport_retry` at `L9004`):
  - Skip downloading an output iff `(omit_stub_eligible && is_stub_eligible_output(&output.rel_path)) || (omit_exec_stubs && crate::stub::is_exec_stub_eligible_output(&output.rel_path, output.is_executable))`, counting its `size_bytes` once per unique skipped digest into `thin_target_bytes_avoided`!

In `src/client/wrap.rs`:
```rust
fn should_stub_linked_binary(
    thin_target_enabled: bool,
    mode: crate::config::ThinBinariesMode,
    link_kind: crate::client::classify::RemoteLinkKind,
    no_cache: bool,
    crate_name: Option<&str>,
    thin_target_hydrate_crates: &[String],
) -> bool;
```
- Returns `false` if `!thin_target_enabled || no_cache || mode == ThinBinariesMode::Off`.
- Defensively returns `false` if `crate_name.is_some_and(|n| n.starts_with("build_script_"))`.
- Matches `mode`:
  - `ThinBinariesMode::Tests` -> `matches!(link_kind, RemoteLinkKind::Test)`
  - `ThinBinariesMode::All` -> `matches!(link_kind, RemoteLinkKind::Test | RemoteLinkKind::Bin)`
  - `ThinBinariesMode::Off` -> `false`
  *(Strictly excludes `RemoteLinkKind::None`, `RemoteLinkKind::ProcMacro`, and `RemoteLinkKind::Cdylib`!)*
- Returns `false` if `crate_name` matches `thin_target_hydrate_crates` (normalized `-` -> `_`).

In `src/client/remote_exec.rs`:
- Add `exec_stub_target: Option<(&Path, &str)>` (`(shebang_path, coordinator_url)`) to `materialize_remote_outputs_with_cas_pins` and `try_finalize_remote` ONLY (keeping `materialize_remote_outputs`, `finalize_remote_success`, and `try_remote_execute` signatures UNCHANGED — `--no-daemon` downloads linked binaries eagerly!).
- Inside `try_finalize_remote`: gate `let effective_exec_stub = if cas_retained { exec_stub_target } else { None };` and pass `effective_exec_stub` to `materialize_remote_outputs_with_cas_pins`!
- Inside `materialize_remote_outputs_with_cas_pins`:
  - Add `StagedContent::ExecStub(ExecStubMetadata)` variant.
  - When `let Some((_shebang, coord_url)) = exec_stub_target` and `is_exec_stub_eligible_output(&output.rel_path, output.is_executable)`: validate `CasStore::validate_digest(&output.digest)` and stage `StagedContent::ExecStub(ExecStubMetadata { digest: output.digest.clone(), size_bytes: output.size_bytes, coordinator_url: coord_url.to_string() })`.
  - When persisting `StagedContent::ExecStub(meta)`: call `write_exec_stub_atomic(&dest, shebang, meta)`!

**Delicate logic:**
1. **Computing `no_cache`, `emit_stubs`, `exec_stub_shebang`, and `omit_output_blobs` in `src/client/wrap.rs:2399–2425`:**
   - Compute `no_cache` FIRST (using existing `should_set_no_cache_for_remote_link`).
   - Compute `let emit_stubs = should_omit_output_blobs(thin_target_enabled, is_remote_link, is_proc_macro_crate, classified.crate_name.as_deref(), &config.client.thin_target_hydrate_crates);` (remains `false` for all non-proc-macro remote links!).
   - Compute `exec_stub_shebang: Option<PathBuf>` (ONLY when `daemon.is_some()` AND `should_stub_linked_binary(...)` is `true`!):
     - Call `resolve_exec_stub_shebang_path(config)` (absolutize/canonicalize `bin_dir` via `std::fs::create_dir_all` + `fs::canonicalize` or `cwd.join`, get canonical `current_exe()`, call `ensure_exec_stub_symlink(&abs_bin_dir, &exe)`, verify `is_valid_exec_stub_shebang_path(&link_path)`). On error or invalid path (`> 120` bytes, relative, or whitespace), log debug and set `None` (eager fallback).
   - Compute `let omit_output_blobs = emit_stubs || exec_stub_shebang.is_some();` (sent on `ExecuteRequest.omit_output_blobs`!).
   - Pass **`emit_stubs`** (NOT `req.omit_output_blobs`!) as the `emit_stubs` argument into `try_finalize_remote` (`L2866, L3235`) and `try_remote_execute` (`L4020`), and pass `exec_stub_shebang.as_deref().map(|p| (p, config.client.coordinator_url.as_str()))` into `try_finalize_remote`!
2. **All 4 `cas_retained` sites in `src/client/daemon.rs`:**
   - `try_complete_from_ac_hit` (`L8616–8695`, covering both `PrepareAction` at `L9322` and `GetActionResult` at `L9402`): `cas_retained = matched_action_key.as_deref().is_some_and(|k| !k.is_empty())` (and compute `omit_stub_eligible` + `omit_exec_stubs` inside `try_complete_from_ac_hit` before calling `download_outputs_with_transport_retry`).
   - Local AC hit (`L8938–9090`): `cas_retained = !entry.matched_action_key.is_empty()`.
   - `Execute` completion `exit_code == 0` (`L10015–10073`): `cas_retained = ev.matched_action_key.as_deref().is_some_and(|k| !k.is_empty())`.
   - `Execute` completion `exit_code != 0` (`L10127–10139`): `cas_retained = false`.
3. **`shardc hydrate` discovery & stale cleanup (`src/client/hydrate.rs:3687, 4097–4127`):**
   - In `discover_stubs_recursively` (`L4097–4127`):
     - If `meta.len() == STUB_FILE_LEN as u64`: existing `read_stub_file` path.
     - Else if `meta.len() > 0 && meta.len() as usize <= MAX_EXEC_STUB_BYTES && (meta.permissions().mode() & 0o111) != 0`: call `read_exec_stub_file(entry.path())`; on `Ok(Some(exec_meta))` push `HydrateTarget { path: lexical_normalize(entry.path()), stub: StubMetadata { digest: exec_meta.digest, size_bytes: exec_meta.size_bytes, is_executable: true, artifact_kind: StubArtifactKind::Other, linked_glibc: None } }`!
   - In `cleanup_stale_stubs` (`L3687`): also recognize `read_exec_stub_file(path)` matching `*digest` so evicted `SHARDC_EXEC_STUB_V1` stubs are cleaned up cleanly by `shardc hydrate`!
4. **Existing eager-ELF test binary assertions (4 files):**
   - Set `thin_binaries = "off"` in the eager-ELF `shardc.toml` configs of:
     - `tests/m8b_binary_action_cache_e2e.rs:1911–1915` (`m8b_e2e_client_virtual_sysroot_bin_and_test_warm_ac_hit`)
     - `tests/m7e2_thin_target_bin_bitcode_sharding_e2e.rs:1798–1806` (`m7e2_e2e_client_virtual_sysroot_bitcode_sharded_bin_and_test`)
     - `tests/m6d1_sysroot_lld_e2e.rs:1250–1255` (`e2e_m6d1_client_virtual_sysroot_proc_macro_and_bin_on_newer_glibc_worker`)
     - `tests/m6d2_external_libs_e2e.rs:1440–1445` (`e2e_m6d2_external_dylibs_and_in_target_so_stubs_on_newer_glibc_worker`)

**Steps:**
1. Update `src/client/daemon.rs` (`cas_retained` across `RemotePipelineOutcome::Completed`, `RemoteDaemonOutcomeWire::Completed`, `RemoteDaemonOutcome::Completed`, UDS bridge sites `L5926 -> 5955` and `L14366 -> 14385`, decoupled `omit_stub_eligible` vs `omit_exec_stubs`, all 4 completion paths + local AC hit `L8939–8956, 9004`, `execute_client_shards` at `L10597`, and test sites at `L16434, 16448, 16471, 26272, 34162, 34188, 34232, 35310, 35333, 35351`).
2. Update `src/client/remote_exec.rs` (`exec_stub_target` on `materialize_remote_outputs_with_cas_pins` & `try_finalize_remote`, `StagedContent::ExecStub`, `cas_retained` gate).
3. Update `src/client/wrap.rs` (`should_stub_linked_binary`, `resolve_exec_stub_shebang_path`, decoupled `emit_stubs` vs `omit_output_blobs`, passing `exec_stub_target` to `try_finalize_remote`, updating the 10 `RemoteDaemonOutcome::Completed` test literals with `cas_retained: false`, `materialize_remote_outputs_with_cas_pins` test call at `L12479` with `None`, and 13 `try_finalize_remote` test calls at `L12679–15820` with `None`, plus unit test `should_stub_linked_binary_matrix_excludes_cdylib_proc_macro_and_no_cache`).
4. Update `src/client/hydrate.rs` (`discover_stubs_recursively` at `L4097–4127` and `cleanup_stale_stubs` at `L3687` to also detect/clean `SHARDC_EXEC_STUB_V1` files using `lexical_normalize(entry.path())`).
5. Update `tests/m8b_binary_action_cache_e2e.rs`, `tests/m7e2_thin_target_bin_bitcode_sharding_e2e.rs`, `tests/m6d1_sysroot_lld_e2e.rs`, and `tests/m6d2_external_libs_e2e.rs` (`thin_binaries = "off"` on the 4 eager-ELF `it_test`/`app_bin --test` configs).
6. Create `tests/m4_thin_binaries_e2e.rs` with 4 deterministic E2E tests (using `RealWorkerHandle` with `ClientVirtualSysroot` link mode — matching `m8b_binary_action_cache_e2e.rs` — and `SHARDC_BIN` so `current_exe()` is `shardc`):
   - `m4_e2e_default_tests_mode_stubs_test_bins_hydrates_on_exec_and_keeps_bin_cdylib_eager`:
     - Workspace with `[[bin]] app_bin`, standard integration test `tests/it_test.rs`, and a `cdylib` crate.
     - Run `shardc cargo build --release` + `shardc cargo test --release --no-run` (default `thin_binaries = "tests"`):
       - Assert `app_bin` and `lib*.so` (`cdylib`) ARE real ELF64 binaries eagerly on disk!
       - Assert `it_test` (`RemoteLinkKind::Test`) IS a `SHARDC_EXEC_STUB_V1` stub (`<= 512` bytes, `0o755`) and coordinator `download_blob` was NOT called for its digest!
     - Run `shardc cargo test --release --test it_test`:
       - Assert `it_test` hydrates transparently via `shardc-exec-stub`, passes `1 passed`, is now a real ELF64 binary preserving `orig_mtime`, and a second `shardc cargo test --release --test it_test` runs directly with 0 recompilations and 0 CAS downloads!
   - `m4_e2e_all_mode_stubs_bin_symlink_non_utf8_and_shardc_hydrate_materializes`:
     - Workspace with TWO `[[bin]]` targets: `app_bin` (prints `"ok"`) and `non_utf8_arg` (verifies `std::env::args_os().nth(1).as_deref() == Some(OsStr::from_bytes(&[0xff, 0xfe]))` and `argv[0]` ends with `"my_symlink_alias"`!).
     - Build both with `SHARDC_THIN_BINARIES=all` -> assert BOTH `app_bin` and `non_utf8_arg` are `SHARDC_EXEC_STUB_V1` stubs on disk with 0 download calls!
     - Create symlink `<tmp>/my_symlink_alias -> <non_utf8_arg_stub>` and execute `<tmp>/my_symlink_alias` directly with raw non-UTF-8 arg `OsStr::from_bytes(&[0xff, 0xfe])` (passing `SHARDC_CONFIG`, `SHARDC_DAEMON_SOCKET`, `SHARDC_DATA_DIR`):
       - Assert exit 0 (proves symlink hydration without infinite `execve` loop, preserved `argv[0]`, and preserved non-UTF-8 `OsString`!), assert `<tmp>/my_symlink_alias` is STILL a symlink, and assert `<non_utf8_arg_stub>` is now a real ELF64 binary preserving `orig_mtime`!
     - Run `shardc hydrate` -> assert `app_bin` is materialized as a real ELF64 `0o755` binary preserving `mtime` and runs cleanly!
   - `m4_e2e_unconfirmed_retention_falls_back_to_eager_download`:
     - Coordinator configured with `max_cached_binary_bytes = 0` (`matched_action_key == None`) -> build `it_test` with default `thin_binaries = "tests"` -> assert `it_test` is eagerly downloaded as a real ELF64 binary (NOT a dangling stub!).
   - `m4_e2e_off_mode_downloads_test_binaries_eagerly`:
     - Build `it_test` with `SHARDC_THIN_BINARIES=off` -> assert `it_test` is a real ELF64 binary on disk immediately after `cargo test --release --no-run`!

**Tests:**
- Unit (`src/client/wrap.rs`): `should_stub_linked_binary_matrix_excludes_cdylib_proc_macro_and_no_cache`.
- E2E (`tests/m4_thin_binaries_e2e.rs`): all 4 tests above.
- Regression E2E: `tests/m8b_binary_action_cache_e2e.rs`, `tests/cdylib_remote_link_e2e.rs`, `tests/m7e2_thin_target_bin_bitcode_sharding_e2e.rs`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- --test-threads=8 client::wrap::tests::should_stub_linked_binary` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test m4_thin_binaries_e2e --test m8b_binary_action_cache_e2e --test cdylib_remote_link_e2e -- --test-threads=4` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo check --all-targets` passes.

**Commit:** `feat(thin-bin): gate lazy thin-binary stubs on coordinator retention and add shardc hydrate + E2E`
