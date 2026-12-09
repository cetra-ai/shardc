# Plan M9b-1 — Server-Side Request Allowlist, `bwrap` `rustc` Sandbox, No-Symlink Host Boundary & Pool Enforcement

## Summary

Milestone M9b-1 closes worker execution and host-boundary escape vectors for multi-tenant cloud clusters while preserving 100% backwards compatibility for trusted LAN workers (`sandbox_mode = "none"`). It strips linker-only `-C`/`--codegen` flags on non-linking (`LinkMode::None`) client invocations so workspaces with custom Cargo linkers (`clang`, `mold`, `lld`) pass validation cleanly; adds a strict shared server/worker request allowlist (`src/coordinator/validate.rs`); adds a Linux/Unix no-symlink confined file-reader (`src/worker/safe_fs.rs`) and fd-based ELF inspection helpers (`src/elf.rs`) closing host symlink exfiltration and live TOCTOU races from sandbox-writable dirs; implements Linux `bwrap` per-job sandboxing (`sandbox_mode = "linux-ns"`) aligned to `/__many_rusts__` with `--unshare-all` (zero network), RO bind-mounted base-system/toolchain/CRT/CAS inputs and RO `many-rusts-lld-driver` binary, disabled shared `EpochJobserver` FIFO and nightly CGU plugin sharding, `bitcode_sharding_supported = false` until M9b-2, and a fail-closed startup `bwrap` self-test probe; and enforces `allowed_pools` + `require_sandboxed_workers` across all 5 Coordinator dispatch paths while blocking `Tenant` principals from triggering `auto_install_toolchains`.

## Prerequisites

- Base commit: `9dc177d` (`main`, post-M9a-1 + website brand rename; Phases 9b1.1–9b1.3 run in parallel with M9a-2 on `big-server-vm` which has `bubblewrap 0.11.1` verified; Phase 9b1.4 integrates cleanly on top of merged M9a-2).
- Remote build/test hosts: `big-server-vm` (has working `bubblewrap 0.11.1`) and `precision-5770-vm` — **never** run `cargo` or `rustc` locally on `ragnarok`.

## Read first

- `docs/DESIGN_M9_CLOUD_SERVICE.md` §2, §3.3, §4 (D13), §5, §6 (M9b-1)
- `proto/many_rusts.proto` (`WorkerRegister` lines 394–408)
- `src/config.rs` (`CoordinatorConfig`, `WorkerConfig`, env overrides)
- `src/cli.rs` (`Command::Coordinator` lines 47–62 / exhaustive test 703–711, `Command::Worker` lines 63–88 / exhaustive test 512–525)
- `src/client/classify.rs` (lines 525–700, 1060–1095, 1440–1765)
- `src/elf.rs` (lines 103–125, 367–465)
- `src/worker/sandbox.rs` (lines 20–60, 175–490)
- `src/worker/executor.rs` (lines 29–90, 260–275, 445–575, 1260–1730, 2250–2340, 2500–2945)
- `src/worker/runner.rs` (lines 1745–2055, 2435–2575, 3543–4060)
- `src/coordinator/state.rs` (lines 370–415, 728–815, 1103–1760, 4670–4950)
- `src/coordinator/service.rs` (lines 2125–2180, 3005–3025, 3850–4000, 14230–14450)
- `tests/m6a1_tree_bundles_e2e.rs` (lines 585–615)
- `tests/m9a1_multitenant_auth_e2e.rs` (lines 625–650, 675–960)

## What it is, and what it is not

**What works when done:**
- Workspaces using custom linkers (`-C linker=clang`, `-C link-arg=-fuse-ld=mold`) compile non-linking (`lib`/`rlib`/`check`) crates remotely without failing server validation, and client `classify.rs` keeps parity with server `validate.rs` (`-C ar`, `-C profile-generate`, `-C llvm-args` fall back cleanly to `LocalOnly`).
- Coordinator and Worker reject malicious `ExecuteRequest` / `ExecuteShardsRequest` arguments (`@rsp`, `--target`, `-o`, `--sysroot`, `--emit=*=<path>`, `--env-set`, unsafe `-C`/`--codegen`, non-`embed-metadata` `-Z`, `..`/NUL/newlines, non-`/__many_rusts__` paths, stdin `-`) and dangerous env vars (`LD_*`, `DYLD_*`, `GCC_EXEC_PREFIX`, `PATH`, `TMPDIR`, `MANY_RUSTS_*`, etc.).
- Workers configured with `worker.sandbox_mode = "linux-ns"` (`--sandbox-mode linux-ns`) run a fail-closed `bwrap` startup self-test probe, run every `rustc` job inside an isolated network/PID/mount/IPC/UTS namespace rooted at `/__many_rusts__` with RO base-system/CAS/toolchain/CRT/lld-driver mounts and ephemeral RW `emit`/`tmp`/`ctl`, read all outputs/sentinels/pipelined metadata strictly through no-symlink confined host opens (with zero live TOCTOU race and fd-based ELF inspection), disable shared jobserver FIFO / nightly CGU plugin / in-process bitcode sharding, and advertise `sandbox_mode = "linux-ns"`.
- Multi-tenant Coordinators default `require_sandboxed_workers = true`, enforce `allowed_pools` and `sandbox_mode == "linux-ns"` across all 5 dispatch paths + `GetClusterStatus` + wait-queue slot reservation, and forbid `Tenant` principals from triggering `auto_install_toolchains`.

**Out of scope:**
- Sandboxed bitcode CGU helper subprocess re-enabling bitcode sharding in `linux-ns` mode (M9b-2).
- Per-job cgroups v2 `pids.max` / memory limits (deferred to dedicated container/cgroup isolation work).
- Firecracker microVMs, macOS/Windows worker sandboxing.

## Decisions this plan relies on

| ID | Summary |
|---|---|
| **D13** | Strict server-side arg/env allowlist + Linux `bwrap` namespace sandbox (`linux-ns`) with RO CAS/toolchain/CRT/lld-driver bind mounts, mandatory no-symlink host-boundary reads, isolated net/pid ns, disabled shared jobserver FIFO & nightly CGU plugin sharding, and fail-closed startup probe. |
| **User Decision #1** | Require Linux `bwrap` for multi-tenant cloud workers (`sandbox_mode = "none"` needs no `bwrap` for trusted LAN); M9b-1 sets `bitcode_sharding_supported = false` on `linux-ns` workers until M9b-2 wraps `compile_bc_to_obj`. |

## Versions

No new Rust crate dependencies are added in M9b-1 (uses `libc` already in `Cargo.toml` for `openat` / `O_NOFOLLOW` / `fstat` / `getrlimit` / `setrlimit`, plus runtime `bwrap` binary when `sandbox_mode = "linux-ns"`).

## Phase dependency graph

```
Phase 9b1.1 (proto, config, classify.rs, cli.rs, main.rs, runner.rs, state.rs, service.rs, m9a1 test)
      │
      ▼
Phase 9b1.2 (coordinator/validate.rs, coordinator/mod.rs, worker/safe_fs.rs, worker/mod.rs)
      │
      ▼
Phase 9b1.3 (worker/bwrap.rs, worker/mod.rs, worker/sandbox.rs, worker/executor.rs, elf.rs, worker/runner.rs, tests/m6a1_tree_bundles_e2e.rs)
      │
      ▼  (after M9a-2 merges into main!)
Phase 9b1.4 (coordinator/state.rs, coordinator/service.rs, tests/m9a1_multitenant_auth_e2e.rs)
      │
      ▼
Phase 9b1.5 (tests/m9b1_worker_sandbox_and_validation_e2e.rs)
```

---

## Phase 9b1.1 — Proto `WorkerRegister.sandbox_mode`, Sandbox Config & Client Non-Linking Linker-Flag Stripping

**Goal:** Add `sandbox_mode = 14` to `WorkerRegister`, add sandbox config/CLI flags, and strip linker-only `-C`/`--codegen` flags on `LinkMode::None` (`RemoteEligible`) builds while keeping `classify.rs` in parity with `validate.rs`.

**Edit:**
- `proto/many_rusts.proto`
- `src/config.rs`
- `src/client/classify.rs`
- `src/cli.rs`
- `src/main.rs`
- `src/worker/runner.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `tests/m9a1_multitenant_auth_e2e.rs`

**Contracts:**

1. **`proto/many_rusts.proto` & existing `WorkerRegister` literals:**
   - Add field `14` to `WorkerRegister`:
     ```protobuf
     // Worker execution sandbox mode: "" / "none" or "linux-ns".
     string sandbox_mode = 14;
     ```
   - Update ALL 4 non-`..Default::default()` `WorkerRegister` initializers:
     1. `src/worker/runner.rs:2029–2043`: add `sandbox_mode: config.worker.sandbox_mode.clone(),`
     2. `src/coordinator/state.rs:4676–4690` and `4861–4878`: add `..Default::default()` (or `sandbox_mode: String::new(),`)
     3. `src/coordinator/service.rs:14232–14246`: add `..Default::default()` (or `sandbox_mode: String::new(),`)
     4. `tests/m9a1_multitenant_auth_e2e.rs:631–645`: add `..Default::default()` (or `sandbox_mode: String::new(),`)

2. **`src/config.rs`:**
   - Constants:
     ```rust
     pub const SANDBOX_MODE_NONE: &str = "none";
     pub const SANDBOX_MODE_LINUX_NS: &str = "linux-ns";
     pub const DEFAULT_MAX_JOB_FSIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
     ```
   - Add to `CoordinatorConfig` (with `Default`):
     ```rust
     /// `None` resolves to `true` when `multi_tenant = true`, `false` in legacy LAN mode.
     pub require_sandboxed_workers: Option<bool>, // default: None
     ```
     Helper: `pub fn resolved_require_sandboxed_workers(&self) -> bool { self.require_sandboxed_workers.unwrap_or(self.multi_tenant) }`.
   - Add to `WorkerConfig` (with `Default`):
     ```rust
     pub sandbox_mode: String,            // default: "none"
     pub bwrap_path: Option<PathBuf>,     // default: None
     pub max_job_fsize_bytes: u64,        // default: DEFAULT_MAX_JOB_FSIZE_BYTES
     ```
   - Helper `pub fn normalize_and_validate_sandbox_mode(mode: &str) -> anyhow::Result<String>`: trims whitespace, lowercases, maps `""` → `"none"`, accepts `"none" | "linux-ns"`, and returns `Err` on any other value.
   - Env overrides & unconditional normalization in `Config::load_with_env`:
     - `MANY_RUSTS_COORDINATOR_REQUIRE_SANDBOXED_WORKERS` (`Some(parse_env_bool(...))`)
     - `MANY_RUSTS_WORKER_SANDBOX_MODE` (sets `config.worker.sandbox_mode`)
     - `MANY_RUSTS_WORKER_BWRAP_PATH` (`filter(|s| !s.is_empty()).map(PathBuf::from)`)
     - `MANY_RUSTS_WORKER_MAX_JOB_FSIZE_BYTES` (`u64`)
     - Unconditionally normalize & validate `config.worker.sandbox_mode = normalize_and_validate_sandbox_mode(&config.worker.sandbox_mode)?;` (covering TOML as well as env!) and normalize `if config.worker.bwrap_path.as_ref().is_some_and(|p| p.as_os_str().is_empty()) { config.worker.bwrap_path = None; }`.

3. **CLI flags in `src/cli.rs` & `src/main.rs`:**
   - `Command::Coordinator` (`src/cli.rs:47–62`, exhaustive destructuring test `703–711`): add `#[arg(long)] require_sandboxed_workers: Option<bool>`. In `main.rs`, if `Some(val)` override `config.coordinator.require_sandboxed_workers = Some(val)`. Update exhaustive destructuring test in `src/cli.rs`.
   - `Command::Worker` (`src/cli.rs:63–88`, exhaustive destructuring test `512–525`): add `#[arg(long)] sandbox_mode: Option<String>` and `#[arg(long)] bwrap_path: Option<PathBuf>`. In `main.rs`, if `Some(mode)` set `config.worker.sandbox_mode = normalize_and_validate_sandbox_mode(&mode)?;`; if `Some(path)` set `config.worker.bwrap_path = if path.as_os_str().is_empty() { None } else { Some(path) }`. Update exhaustive destructuring test in `src/cli.rs`.

4. **`src/client/classify.rs`:**
   - Update `is_linker_only_codegen_val(val: &str) -> bool` to include `"linker-flavor"`:
     ```rust
     matches!(key.replace('_', "-").as_str(), "linker" | "linker-flavor" | "link-arg" | "link-args")
     ```
   - Update `check_codegen_value` (`lines 646–658`) to also reject `"ar"`, `"profile-generate"`, `"llvm-args"`, `"passes"`, `"dlltool"`, `"remark-dir"`, and path-bearing `"linker-plugin-lto=<path>"` (allow bare `"linker-plugin-lto"` or boolean `yes|no|true|false|y|n|on|off`, returning `LocalOnly` on anything else) so client classification stays in exact parity with `validate.rs`!
   - Track a separate `linker_only_codegen_indices: Vec<usize>` alongside `linker_only_indices` (populated ONLY at the `-C`/`--codegen` branches where `is_linker_only_codegen_val(val)` is true — NEVER for `-L native=` or `-l`, which `rlib` builds still need for static lib bundling!).
   - Helper:
     ```rust
     fn strip_indices_and_remap(
         args: &[String],
         strip: &[usize],
         input_rs_arg_idx: &mut usize,
         direct_externs: &mut [DirectExtern],
         last_emit_val_idx: Option<&mut Option<usize>>,
     ) -> Vec<String>
     ```
     Reuse in both `RemoteEligible` and `build_shardable_local_link`.
   - **CRITICAL ordering in BOTH `RemoteEligible` return paths (`lines 1443–1532`):** Strip `linker_only_codegen_indices` from `normalized_args` (remapping `input_rs_arg_idx` and `direct_externs`) **BEFORE** the `if !saw_out_dir { normalized_args.splice(0..0, ...); }` prefix insertion!

**Steps:**
1. Update `proto/many_rusts.proto` and the 4 `WorkerRegister` initializers.
2. Update `src/config.rs`, `src/cli.rs`, `src/main.rs`.
3. Update `src/client/classify.rs` with `linker_only_codegen_indices` stripping (before `!saw_out_dir` splice), `strip_indices_and_remap`, and `check_codegen_value` parity.
4. Add unit tests in `src/config.rs`, `src/cli.rs`, and `src/client/classify.rs`.

**Tests:**
- `client::classify::tests::remote_eligible_strips_linker_only_codegen_flags_and_preserves_native_libs`: verifies `-C linker=clang`, `-C linker-flavor=ld.lld`, `-C link-arg=-fuse-ld=mold`, `--codegen=link-args=-Wl,-z,relro` are stripped on `--crate-type lib` and `--emit=metadata` (both with AND without `--out-dir`!) while `-L native=...`, `-l static=foo`, `input_rs_arg_idx`, and `direct_externs[*].arg_idx` remain exact; also verifies `-C ar=x`, `-C profile-generate=/tmp`, `-C llvm-args=-foo` classify as `LocalOnly`.
- `config::tests::sandbox_config_defaults_and_validation`: checks `resolved_require_sandboxed_workers`, `normalize_and_validate_sandbox_mode` (`""` → `"none"`, `"LINUX-NS"` → `"linux-ns"`, rejects `"invalid"`), and empty `bwrap_path` normalization.

**Done when:**
- `cargo test --lib client::classify::tests` passes.
- `cargo test --lib config::tests` passes.
- `cargo test --lib cli::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9b1: add sandbox_mode proto/config and strip linker-only -C flags on non-linking builds`

---

## Phase 9b1.2 — Server-Side Request Allowlist (`validate.rs`) & No-Symlink Host-Boundary Reader (`safe_fs.rs`)

**Goal:** Implement the shared Coordinator+Worker strict argument/env allowlist (`src/coordinator/validate.rs`) and the `openat`/`O_NOFOLLOW`/`fstat`-verified confined host file reader (`src/worker/safe_fs.rs`).

**Edit:**
- `src/coordinator/validate.rs` (new)
- `src/coordinator/mod.rs`
- `src/worker/safe_fs.rs` (new)
- `src/worker/mod.rs`

**Contracts:**

1. **`src/coordinator/validate.rs`:**
   ```rust
   pub fn validate_execute_request_args_and_env(req: &ExecuteRequest) -> Result<(), String>;
   pub fn validate_execute_shards_request(req: &ExecuteShardsRequest) -> Result<(), String>;
   pub fn validate_remap_overrides(overrides: &[RemapOverride]) -> Result<(), String>;
   ```
   - **`req.target_triple` & `req.link_mode`:**
     - Validate `LinkMode::try_from(req.link_mode)` explicitly (reject unknown `link_mode` integer values!).
     - Reuse `crate::worker::toolchain::validate_toolchain_spec(&req.target_triple)` AND reject `req.target_triple.to_ascii_lowercase().ends_with(".json")` (blocks custom target specs and leading-`-` flag injection!).
   - **Strict allowlist arg rules (`validate_normalized_args(args: &[String], link_mode: LinkMode)`):**
     - Reject any arg containing `\0`, `\n`, or `\r`.
     - Reject any arg (before or after `--`) starting with `@` (clients expand response files before RPC).
     - Track `after_double_dash: bool = false`; upon seeing `"--"`, set `after_double_dash = true` and treat all subsequent args strictly as positional args!
     - **Before `"--"`, enforce a strict flag allowlist (NO unknown `-*` or `--*` flags pass through, closing POSIX short-option bundling like `-gC linker=/bin/sh` or `-go/tmp/pwn`!):**
       - **Exact 0-arg flags:** `"-O"`, `"-g"`, `"-v"`, `"--test"`, `"--verbose"` (exact match only — NEVER bundled forms like `-gC`, `-OC`, `-vC`, `-gZ`, `-go...`, `-gL...`!).
       - **Value-taking short flags** (all reject missing trailing value when 2-arg):
         - `-C <v>` / `-C<v>` (and `--codegen <v>` / `--codegen=<v>`): validated by codegen rules below.
         - `-Z <v>` / `-Z<v>`: allow ONLY `embed-metadata` (after `_`→`-`) with no value or `=yes|=no|=true|=false|=y|=n|=on|=off`. Reject all other `-Z` flags (including bare `-Z` without value).
         - `-L <v>` / `-L<v>`: strip optional allowed kind prefix (`dependency=`, `crate=`, `native=`, `all=`); reject `framework=` or any unknown kind prefix; the path MUST satisfy `is_under_canonical_root(path)`.
         - `-l <v>` / `-l<v>`: reject `/`, `\`, `..`, and `@` anywhere in the value; parse optional `kind[:mods]=` prefix (if `=` present, allow ONLY `static` or `dylib` kind before `:`/`=`, rejecting `framework` or unknown kinds) and optional `:rename` suffix on the name; require the library name (and optional rename) to be non-empty and NOT start with `'-'` (closing `-l dylib:+verbatim=@evil.rsp` / `-l dylib:+verbatim=-specs=evil.spec`, while still allowing modifiers like `-l static:-bundle=foo`!).
         - `-W <v>` / `-W<v>`, `-A <v>` / `-A<v>`, `-D <v>` / `-D<v>`, `-F <v>` / `-F<v>`: allow lint values (reject `-W help` / `-W=help` / `-Whelp`).
       - **Value-taking long flags** (both `--flag <v>` and `--flag=<v>`, all rejecting missing trailing value):
         - `--out-dir`: optional, but when present MUST equal `"/__many_rusts__/emit"`.
         - `--emit`: reject empty value, any empty comma-separated item (`--emit=link,`), or any item containing `=` (no custom output path redirection!).
         - `--codegen`: validated by codegen rules below.
         - `--extern`: if `v` contains `=`, the path after the first `=` MUST satisfy `is_under_canonical_root(path)`.
         - `--remap-path-prefix`: split with `rsplit_once('=')`; `<from>` MUST satisfy `is_under_canonical_root(from)`; `<to>` is an arbitrary virtual display path (may be absolute outside `/__many_rusts__`, e.g., `/cargo/registry`, checked only for `\0`/`\n`/`\r`).
         - `--crate-name`, `--crate-type`, `--remap-path-scope`, `--allow`, `--warn` (reject value `"help"`), `--deny`, `--forbid`, `--force-warn`, `--edition`, `--cfg`, `--check-cfg`, `--error-format`, `--json`, `--color`, `--diagnostic-width`, `--cap-lints`: allowed with non-empty value (matching `src/client/classify.rs:851–1398`!).
       - **Any other arg starting with `'-'`** (including `"-"`, `-o*`, `-h*`, `-V*`, `-g*`/`-O*`/`-v*` with len > 2, `--target*`, `--sysroot*`, `--print*`, `--explain*`, `--env-set*`, or any unknown `--*` flag): **REJECT immediately!**
     - **Codegen rules (`-C` / `--codegen`):**
       - Reject empty value or leading `'='` (`val.is_empty() || val.starts_with('=')`).
       - Normalize key `k = val.split_once('=').map(|(k, _)| k).unwrap_or(val).replace('_', "-")`; reject `k.is_empty()`.
       - Always reject: `"linker"`, `"ar"`, `"linker-flavor"`, `"dlltool"`, `"profile-use"`, `"profile-sample-use"`, `"profile-generate"`, `"incremental"`, `"save-temps"`, `"llvm-args"`, `"passes"`, `"remark-dir"`, `"help"`.
       - For `"linker-plugin-lto"`: allow ONLY bare (`None`) or boolean (`yes|no|true|false|y|n|on|off`); reject path values!
       - For `"extra-filename"`: reject any value containing `/`, `\`, or `..`.
       - For `"link-arg"` / `"link-args"`:
         - Reject missing `=value` or empty value.
         - If `link_mode == LinkMode::None`, reject (stripped by client in Phase 9b1.1!).
         - If linking (`WorkerNativeLibc` or `ClientVirtualSysroot`), split `"link-args"` on ASCII whitespace and validate every top-level token:
           - Every top-level token MUST be non-empty and MUST start with `'-'` (rejects bare CWD filenames like `evil.c` or `evil_script`!).
           - Reject any top-level token containing `'/'`, `'\\'`, `'@'`, or `".."`, ending with `.so`/`.o`/`.a`/`.ld`/`.lds` (case-insensitive) or containing `.so.`, or matching/starting with `-T`, `-script`, `--script`, `-version-script`, `--version-script`, `-dynamic-list`, `--dynamic-list`, `-fuse-ld`, `--ld-path`, `--plugin`, `-plugin`, `-fplugin`, `-dynamic-linker`, `--dynamic-linker`, `-dependency-file`, `--dependency-file`, `-L`, `-l`, `-I`, `-B`, `-specs`, `--specs`, `-wrapper`, `-o`, `--output`, `-sysroot`, `--sysroot`, `-Map`, `--Map`, `-Xlinker`, `-Wa,`, `-Wp,`, `-Xassembler`, `-Xpreprocessor`, `-save-temps`, `--save-temps`, `-MF`, `-MD`, `-MMD`, `--reproduce`, `-mllvm`, `--mllvm`, `-x`, `--chroot`.
           - For a `-Wl,<rest>` top-level token: split `<rest>` on `','` into sub-tokens `subs`:
             - `subs` must be non-empty and `subs[0]` MUST start with `'-'`.
             - Track `expect_safe_val: bool = false` across `subs`:
               - Reject any sub-token that is empty or contains `'/'`, `'\\'`, `'@'`, or `".."` or ends with `.so`/`.o`/`.a`/`.ld`/`.lds` or contains `.so.`.
               - If `expect_safe_val` is true: consume the value (allowing safe non-`'-'` values after `-z`, `-u`, `--undefined` — e.g., `-Wl,-z,relro`, `-Wl,-z,now`, `-Wl,-z,noexecstack`), reset `expect_safe_val = false`, and continue!
               - Otherwise the sub-token MUST start with `'-'` (rejects bare positional linker scripts like `-Wl,evil_script` or `-Wl,--as-needed,evil_script`!).
               - Allow exact safe `-B` sub-tokens `"-Bsymbolic" | "-Bsymbolic-functions" | "-Bdynamic"` (preserving parity with `classify.rs:548`!), while rejecting `"-Bstatic"` and any other `"-B*"`.
               - Reject all other unsafe prefixes (`-T`, `-script`, `--script`, `-version-script`, `--version-script`, `-dynamic-list`, `--dynamic-list`, `-fuse-ld`, `--ld-path`, `--plugin`, `-plugin`, `-fplugin`, `-dynamic-linker`, `--dynamic-linker`, `-dependency-file`, `--dependency-file`, `-L`, `-l`, `-I`, `-specs`, `--specs`, `-wrapper`, `-o`, `--output`, `-sysroot`, `--sysroot`, `-Map`, `--Map`, `--reproduce`, `-mllvm`, `--mllvm`, `--chroot`).
               - If sub-token is `"-z"`, `"-u"`, or `"--undefined"`, set `expect_safe_val = true` (reject if trailing with no following value!).
       - For `"target-cpu"`: reject `"native"`.
     - Helper `fn is_under_canonical_root(path: &str) -> bool { (path == "/__many_rusts__" || path.starts_with("/__many_rusts__/")) && !has_dotdot_component(path) }`.
     - Validate positional / non-flag arguments (any arg not starting with `'-'`, or any arg after `"--"`):
       - Reject `"-"` (stdin input!).
       - Reject any arg containing `..` as a path component.
       - Reject any arg starting with `"/"` unless it starts with `"/__many_rusts__/"`.
   - **`validate_remap_overrides` & `validate_execute_shards_request`:**
     - `validate_execute_shards_request`: calls `validate_execute_request_args_and_env(base_request)?` and `validate_remap_overrides(&req.remap_overrides)?`.
     - `validate_remap_overrides`: for each `RemapOverride { from_canonical, to }`, reject `\0`/`\n`/`\r`, reject `from_canonical.contains('=')`, and require `is_under_canonical_root(from_canonical)`.
   - **Env rules (`validate_normalized_env(env: &[EnvVar])`):**
     - Reject empty key, key `> 128` bytes, key containing `=` / `\0` / whitespace / ASCII control chars, or value containing `\0`.
     - Reject forbidden keys (exact match + uppercase check for exact & prefixes):
       - Exact: `"PATH"`, `"TMPDIR"`, `"TEMP"`, `"TMP"`, `"HOME"`, `"RUSTC"`, `"CARGO"`, `"RUSTC_WRAPPER"`, `"RUSTC_WORKSPACE_WRAPPER"`, `"CARGO_HOME"`, `"RUSTUP_HOME"`, `"CARGO_MAKEFLAGS"`, `"MAKEFLAGS"`, `"MFLAGS"`, `"GCC_EXEC_PREFIX"`, `"COMPILER_PATH"`, `"LIBRARY_PATH"`, `"CPATH"`, `"C_INCLUDE_PATH"`, `"CPLUS_INCLUDE_PATH"`, `"OBJC_INCLUDE_PATH"`, `"DEPENDENCIES_OUTPUT"`, `"SUNPRO_DEPENDENCIES"`, `"COLLECT_GCC"`, `"COLLECT_GCC_OPTIONS"`, `"LLVM_PROFILE_FILE"`, `"GCONV_PATH"`, `"GLIBC_TUNABLES"`, `"MALLOC_CHECK_"`, `"HOSTALIASES"`, `"LOCPATH"`, `"NLSPATH"`, `"ENV"`, `"BASH_ENV"`.
       - Uppercase prefixes: `"LD_"`, `"DYLD_"`, `"MANY_RUSTS_"`.

2. **`src/worker/safe_fs.rs` (Unix `openat` + `O_NOFOLLOW` + `fstat` confined opens):**
   ```rust
   /// Safely opens a regular file strictly beneath `root_dir` at relative path `rel_path`,
   /// rejecting symlinks at EVERY path component, `..`/absolute/root/NUL components,
   /// and non-regular files (FIFOs, sockets, devices, directories).
   pub fn open_confined_regular_file(root_dir: &Path, rel_path: &Path) -> std::io::Result<std::fs::File>;

   /// Reads up to `max_bytes` from a confined regular file using `Read::take(max_bytes + 1)`
   /// (never trusting `fstat.st_size` to pre-allocate; errors with `InvalidData` if > `max_bytes`).
   pub fn read_confined_bytes(root_dir: &Path, rel_path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>>;

   /// Reads up to `max_bytes` from an already-opened verified `File` using `Read::take(max_bytes + 1)`.
   pub fn read_opened_file_bounded(file: &mut std::fs::File, max_bytes: usize) -> std::io::Result<Vec<u8>>;

   /// Reads at most `max_bytes` UTF-8-lossy text from a confined regular file via `Read::take(max_bytes)`
   /// (truncating cleanly at `max_bytes`; intended for sentinel diagnostic files).
   pub fn read_confined_string_capped(root_dir: &Path, rel_path: &Path, max_bytes: usize) -> std::io::Result<String>;

   /// Streams BLAKE3 hash + exact byte count strictly from an already-opened verified `File` fd (rewinding to 0 first).
   pub fn hash_opened_file_streaming(file: &mut std::fs::File) -> anyhow::Result<(String, u64)>;

   /// Opens a confined regular file and streams its BLAKE3 hash + exact byte count from the verified fd
   /// (used by `collect_shard_blob` large-file path in `executor.rs`).
   pub fn hash_confined_file_streaming(root_dir: &Path, rel_path: &Path) -> anyhow::Result<(String, u64)>;

   /// Resolves an arbitrary path `candidate` (either host path under `host_root` or canonical
   /// `/__many_rusts__/<subdir>/...`) into a safe relative path beneath `host_root`, returning `None`
   /// if it escapes or contains non-Normal components.
   pub fn resolve_rel_under_root(
       host_root: &Path,
       canonical_root: &str,
       candidate: &Path,
   ) -> Option<PathBuf>;
   ```
   - Implementation of `open_confined_regular_file` on Unix:
     - Validate `rel_path` has `>= 1` component and ALL components are `Component::Normal(os_str)` (reject empty, `.`, `..`, `RootDir`, `Prefix`, or NUL bytes).
     - Open `root_dir` with `O_RDONLY | O_DIRECTORY | O_CLOEXEC`.
     - For each intermediate directory component, `openat(dir_fd, c_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` wrapped in `OwnedFd`.
     - For final filename component, `openat(dir_fd, c_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`.
     - Call `libc::fstat(file_fd, &mut st)` and verify `(st.st_mode & libc::S_IFMT) == libc::S_IFREG` (rejecting FIFOs, devices, sockets, directories with `ErrorKind::InvalidInput` / `InvalidData`). Return `File::from(owned_fd)`.

**Steps:**
1. Create `src/coordinator/validate.rs` and export in `src/coordinator/mod.rs`.
2. Create `src/worker/safe_fs.rs` and export in `src/worker/mod.rs`.
3. Add thorough unit tests in both modules.

**Tests:**
- `coordinator::validate::tests::rejects_malicious_args_envs_and_accepts_legitimate_rustc_invocations`: tests rejection of `@/etc/passwd`, `--target=evil.json`, `-target_triple` starting with `-`, invalid `link_mode = 99`, POSIX short-option bundling (`-gC linker=/bin/sh`, `-OC linker=/bin/sh`, `-gZ codegen-backend=evil.so`, `-go/tmp/pwn`), `-l dylib:+verbatim=@evil.rsp`, `-l dylib:+verbatim=-specs=evil.spec`, `-C link-arg=evil.c`, `-C link-arg=-Wl,evil_script`, `-C link-arg=-Wl,--as-needed,evil_script`, `-C linker=/bin/sh`, `-C ar=sh`, `-C profile-generate=/tmp`, `-C llvm-args=-x`, `-C passes=foo`, `-C extra-filename=../ctl/x`, `-C link-arg=-Wl,--plugin,evil.so`, `-C link-arg=-script=evil.ld`, `-Z codegen-backend=evil.so`, `-o /tmp/pwn`, `--emit=link=/tmp/x`, `--emit=link,`, `--env-set FOO=bar`, positional `-` and `/etc/passwd`, `-L framework=/tmp`, `LD_PRELOAD`, `GCC_EXEC_PREFIX`, `CPATH`, `TMPDIR`, `many_rusts_auth_token`, newline in `remap_overrides`; tests acceptance of real `lib`, `proc-macro`, `bin`, omitted `--out-dir`, `--out-dir /__many_rusts__/emit`, `--remap-path-prefix /__many_rusts__/src=/client/src`, `-Z embed-metadata=yes`, `-l static:-bundle=foo`, `-C link-arg=-Wl,--as-needed`, `-C link-arg=-Wl,-z,relro`, and `-C link-arg=-Wl,-Bsymbolic`.
- `worker::safe_fs::tests::rejects_symlinks_intermediate_symlinks_traversal_and_fifos`: creates a real symlink to `/etc/passwd`, an intermediate symlinked dir, a `..` traversal, and a real `mkfifo` inside `TempDir`, asserting `open_confined_regular_file` rejects ALL four while reading regular files, bounded reads, and `hash_confined_file_streaming` cleanly!

**Done when:**
- `cargo test --lib coordinator::validate::tests` passes.
- `cargo test --lib worker::safe_fs::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9b1: add server-side request allowlist and no-symlink confined worker file reader`

---

## Phase 9b1.3 — `bwrap` `linux-ns` Worker Sandbox, Host-Boundary Reads & Startup Probe

**Goal:** Implement Linux `bwrap` per-job sandboxing (`src/worker/bwrap.rs`, cross-platform gated), add fd-based ELF helpers (`src/elf.rs`), wire `ctl_dir` + RO bind mounts + TOCTOU-free `safe_fs` host-boundary reads into `sandbox.rs`/`executor.rs`/`runner.rs`, disable shared `EpochJobserver` FIFO / nightly CGU plugin / bitcode sharding in `linux-ns` mode, and enforce fail-closed startup `bwrap` probing.

**Edit:**
- `src/worker/bwrap.rs` (new)
- `src/worker/mod.rs`
- `src/worker/sandbox.rs`
- `src/elf.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `tests/m6a1_tree_bundles_e2e.rs`

**Contracts:**

1. **`src/worker/bwrap.rs` (Linux impl gated with `#[cfg(target_os = "linux")]`, `#[cfg(not(target_os = "linux"))]` stubs returning `Err` so macOS compiles cleanly!):**
   ```rust
   #[derive(Debug, Clone, PartialEq, Eq)]
   pub enum WorkerSandboxMode {
       None,
       LinuxNs {
           bwrap_bin: PathBuf,
           max_job_fsize_bytes: u64,
       },
   }

   /// Resolves `bwrap` binary (explicit `bwrap_path` or `"bwrap"` on PATH) and runs a fail-closed
   /// self-test using the shared RO base-system mount helper + `--unshare-all --die-with-parent`
   /// executing `/usr/bin/true` (or `/bin/true` fallback).
   pub fn probe_bwrap_sandbox(bwrap_path: Option<&Path>) -> anyhow::Result<PathBuf>;

   pub struct BwrapMountSpec<'a> {
       pub bwrap_bin: &'a Path,
       pub job_dir: &'a Path,
       pub ctl_dir: &'a Path,
       pub rustc_bin: &'a Path,
       pub rustc_sysroot: &'a Path,
       pub lld_driver_host_exe: Option<&'a Path>, // mounted RO at `/__many_rusts__/bin/many-rusts-lld-driver`
       pub lld_bin_host: Option<&'a Path>,        // parent dir mounted RO if outside `/usr` & `rustc_sysroot`
       pub env_vars: &'a [(String, String)],
       pub in_sandbox_cwd: &'a str,               // "/__many_rusts__/src"
       pub in_sandbox_args: &'a [String],
       pub max_job_fsize_bytes: u64,
   }

   /// Constructs a `tokio::process::Command` running `rustc` inside `bwrap` aligned to `/__many_rusts__`.
   pub fn build_bwrap_rustc_command(spec: &BwrapMountSpec<'_>) -> anyhow::Result<tokio::process::Command>;
   ```
   - Shared helper `append_base_system_ro_mounts(args: &mut Vec<OsString>)` used by **BOTH** `probe_bwrap_sandbox` AND `build_bwrap_rustc_command`:
     - `--ro-bind /usr /usr`
     - For each of `/lib`, `/lib64`, `/bin`, `/sbin`: inspect `std::fs::symlink_metadata(p)` (ignoring `ErrorKind::NotFound`, e.g., `/lib64` on `aarch64` Linux); if symlink, read target and emit `--symlink <target> <p>`; else if dir, emit `--ro-bind <p> <p>`!
     - `--ro-bind-try /etc/ld.so.cache /etc/ld.so.cache`, `--ro-bind-try /etc/ld.so.conf /etc/ld.so.conf`, `--ro-bind-try /etc/ld.so.conf.d /etc/ld.so.conf.d`, `--ro-bind-try /etc/alternatives /etc/alternatives`.
   - `probe_bwrap_sandbox`: invokes `bwrap` with `--unshare-all --die-with-parent --new-session --clearenv` + `append_base_system_ro_mounts` + `--tmpfs /tmp --proc /proc --dev /dev --` + `/usr/bin/true` (falling back to `/bin/true` if `/usr/bin/true` is absent on host) so startup probing verifies the exact mount privileges (`--proc /proc`, `--dev /dev`, `--tmpfs /tmp`) required by `build_bwrap_rustc_command`! Returns `Ok(bwrap_bin)` iff exit status is 0.
   - `build_bwrap_rustc_command`:
     - `--unshare-all --die-with-parent --new-session --clearenv` + `append_base_system_ro_mounts`.
     - Emit `--dir /__many_rusts__` BEFORE mounting any path under `/__many_rusts__`!
     - Toolchain RO mounts (only when not already under `/usr`, deduplicated):
       - `--ro-bind <rustc_sysroot> <rustc_sysroot>`
       - `--ro-bind <rustc_bin_parent> <rustc_bin_parent>` (if outside `rustc_sysroot` and `/usr`)
       - If `lld_bin_host` is outside `/usr` and `rustc_sysroot`: `--ro-bind <lld_bin_parent> <lld_bin_parent>`.
       - If `lld_driver_host_exe` is `Some(exe)`: canonicalize `exe` and emit `--dir /__many_rusts__/bin` + `--ro-bind <canon_exe> /__many_rusts__/bin/many-rusts-lld-driver`.
     - Job directory mounts at `CANONICAL_PREFIX` (`/__many_rusts__`):
       - RO bind mounts for inputs (existing dirs only): `--ro-bind <job_dir>/src /__many_rusts__/src`, `--ro-bind <job_dir>/out /__many_rusts__/out`, and `--ro-bind-try` for `deps`, `native`, `sysroot`! *(Kernel `MS_RDONLY` prevents `chmod`/overwrite of hardlinked CAS inodes!)*
       - RW bind mounts ONLY for ephemeral job outputs/scratch: `--bind <job_dir>/emit /__many_rusts__/emit`, `--bind <job_dir>/tmp /__many_rusts__/tmp`, `--bind <ctl_dir> /__many_rusts__/ctl`.
       - `--tmpfs /tmp`, `--proc /proc`, `--dev /dev`, `--chdir /__many_rusts__/src`.
     - Env vars via `--setenv <k> <v>` (including `TMPDIR=/__many_rusts__/tmp`, `PATH=/usr/bin:/bin`, and validated `normalized_env` with values kept at `/__many_rusts__/...`).
     - `-- <rustc_bin> <in_sandbox_args...>`
     - `pre_exec` (Linux): when `max_job_fsize_bytes > 0`, call `libc::getrlimit(libc::RLIMIT_FSIZE, &mut cur)` first, then clamp `rlim_cur = cur.rlim_max.min(max_job_fsize_bytes)` and `rlim_max = cur.rlim_max.min(max_job_fsize_bytes)` before `libc::setrlimit` (prevents `EPERM` inside containers with lower hard limits!).
     - In `executor.rs`, configure `.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0)` on the returned `Command` (same as `None` mode).

2. **`src/elf.rs`:**
   - Add fd-based helpers (matching exact 1-argument `check_native_elf_dt_needed_file(path)` signature at `src/elf.rs:515`, and having all three `*_file(path)` functions delegate to `*_from_file(&file)`!):
     ```rust
     pub fn is_elf_from_file(file: &std::fs::File) -> Result<bool, ElfError>;
     pub fn parse_dt_needed_from_file(file: &std::fs::File) -> Result<Vec<String>, ElfError>;
     pub fn check_native_elf_dt_needed_from_file(file: &std::fs::File) -> Result<Vec<String>, ElfError>;
     ```
     (Use positional `read_exact_at` / `read_at` from offset `0` so the fd offset isn't mutated.)

3. **`src/worker/sandbox.rs`:**
   - Pre-create `ctl/` inside `job_dir` alongside `src/`, `out/`, `emit/`, `tmp/` and add `pub ctl_dir: PathBuf` to `MaterializedSandbox`.

4. **`src/worker/executor.rs` & `tests/m6a1_tree_bundles_e2e.rs`:**
   - Change `pub struct LocalProcessExecutor;` → `pub struct LocalProcessExecutor { sandbox_mode: WorkerSandboxMode }` with `LocalProcessExecutor::new() -> Self` (`WorkerSandboxMode::None`), `Default`, and `LocalProcessExecutor::with_sandbox_mode(mode: WorkerSandboxMode) -> Self`. Update unit tests in `executor.rs` and `tests/m6a1_tree_bundles_e2e.rs:593` (`LocalProcessExecutor::new()`). Do **NOT** add unnecessary fields to `ExecutionContext` — derive `rustc_sysroot` from `ctx.rustc_bin.parent().and_then(Path::parent)` (`L1294`) and canonicalize `&lld_cfg.driver_bin` when `ctx.sysroot_lld` is `Some(...)`.
   - Move `lld_fallback.txt` and `args.rsp` into `ctx.sandbox.ctl_dir` unconditionally for both `None` and `LinuxNs` modes:
     - `MANY_RUSTS_LLD_FALLBACK_FILE` points to `ctl_dir/lld_fallback.txt` in `None` mode and `/__many_rusts__/ctl/lld_fallback.txt` in `LinuxNs` mode.
     - When writing `args.rsp` (`> 128 KiB`), host writes `ctx.sandbox.ctl_dir.join("args.rsp")`; `spawn_args` passes `vec![format!("@{CANONICAL_PREFIX}/ctl/args.rsp")]` in `LinuxNs` mode and `vec![format!("@{}", rsp_path.display())]` in `None` mode!
   - When `WorkerSandboxMode::LinuxNs { .. }`:
     - Keep `final_args` and `normalized_env` using `CANONICAL_PREFIX` (`/__many_rusts__`) directly.
     - **Omit** `--remap-path-prefix <host_sandbox_root_str>=/__many_rusts__` (`executor.rs:1354–1355`) so the host worker's filesystem path is NEVER leaked into `/proc/self/cmdline` inside the sandbox!
     - Do **NOT** pass `CARGO_MAKEFLAGS` / `jobserver_fifo`.
     - For `ClientVirtualSysroot`: pass `-C linker=/__many_rusts__/bin/many-rusts-lld-driver`, `MANY_RUSTS_SYSROOT_DIR=/__many_rusts__/sysroot`, `MANY_RUSTS_LLD_FALLBACK_FILE=/__many_rusts__/ctl/lld_fallback.txt`, `MANY_RUSTS_LLD_BIN=<lld_bin>`, `MANY_RUSTS_RUSTC_SYSROOT=<rustc_sysroot>`.
     - Spawn via `build_bwrap_rustc_command(...)` (configuring `stdin(null)`, `stdout(piped)`, `stderr(piped)`, `process_group(0)`).
   - **Mandatory TOCTOU-free no-symlink host-boundary reads (applied unconditionally in BOTH `None` and `LinuxNs` modes!):**
     1. **`stderr_task` (`PipelinedMetadata` `L1596–1698`, runs while `rustc` is still alive!):**
        - Resolve `rel_path` via `safe_fs::resolve_rel_under_root(&emit_dir, "/__many_rusts__/emit", Path::new(artifact_str))`.
        - Never call `tokio::fs::metadata` or pass `OutputUploadPayload::File` by path while `rustc` is running!
        - Instead, inside `spawn_blocking`, open ONCE via `safe_fs::open_confined_regular_file(&emit_dir, &rel_path)` and read strictly from THAT verified fd via `safe_fs::read_opened_file_bounded(&mut file, MAX_PIPELINED_RMETA_BYTES)` (where `const MAX_PIPELINED_RMETA_BYTES: usize = 64 * 1024 * 1024;`; if larger or rejected as symlink/FIFO, skip pipelining safely and let post-exit collection handle/reject it!). Hash `data` in memory; if `<= MAX_INLINE_OUTPUT_FILE_BYTES`, inline it; else upload via `OutputUploadPayload::Bytes(data)`. Zero live TOCTOU!
     2. **Sentinel files (`lld_fallback.txt` in `ctl_dir`, `bc_lld_err.txt` in `ctl_dir`/`job_dir`, `cgu_plugin.sentinel`):**
        - Remove all `.exists()` calls (`L2256, 2263, 2295`) and remove the now-unused `read_plugin_sentinel` import at `src/worker/executor.rs:21`! Call `safe_fs::read_confined_string_capped(..., 64 * 1024)` directly: `Err(e) if e.kind() == ErrorKind::NotFound` means absent; any other error (e.g. `ELOOP` / non-regular symlink/FIFO!) immediately returns `ExecutionOutcome::ExecutionError`.
     3. **Shard manifest & shard blobs (`L2502`, `collect_shard_blob` `L498–570`, `collect_shard_env_dep_lines` `L445–496`):**
        - Replace raw `tokio::fs::read_to_string(&manifest_path)` (`L2502`) and `tokio::fs::metadata(&full_path)` (`L507`) with `safe_fs::read_confined_bytes` / `safe_fs::open_confined_regular_file` + `safe_fs::hash_confined_file_streaming`!
     4. **Post-exit output collection (`L2638–2896`, runs AFTER `child.wait()` has reaped `rustc` + its PID namespace!):**
        - In `WalkDir::new(&ctx.sandbox.emit_dir).follow_links(false)`: skip ONLY `entry.file_type().is_dir()`; for ANY non-regular entry (symlink, FIFO, device, socket), immediately return `ExecutionOutcome::ExecutionError(format!("non-regular output entry rejected in emit_dir: {}", rel_str))`!
        - For **BOTH** the small-file/`.d` depfile branch (`L2697–2706`) AND the large-file branch (`L2781–2895`), open each regular file ONCE via `safe_fs::open_confined_regular_file(&ctx.sandbox.emit_dir, rel)` → verified `file: std::fs::File`, reading `size_bytes` and `is_executable` from `file.metadata()` (never calling a separate path-based `entry.metadata()` or `tokio::fs::read(&full_path)`!).
        - For `.d` depfiles, read via `safe_fs::read_opened_file_bounded(&mut file, MAX_DEPFILE_BYTES)` (`const MAX_DEPFILE_BYTES: usize = 16 * 1024 * 1024;`, rejecting oversized `.d` files to prevent worker OOM!). For other small files (`<= MAX_INLINE_OUTPUT_FILE_BYTES`), read via `safe_fs::read_opened_file_bounded(&mut file, MAX_INLINE_OUTPUT_FILE_BYTES)`.
        - For large files, run ELF checks (`crate::elf::is_elf_from_file(&file)`, `check_native_elf_dt_needed_from_file(&file)`, `parse_dt_needed_from_file(&file)`) AND BLAKE3 streaming (`safe_fs::hash_opened_file_streaming(&mut file)`) on THAT SAME verified `File` fd!

5. **`src/worker/runner.rs`:**
   - On startup in `run_worker_with_shutdown_with_driver_exe`:
     - Normalize `sandbox_mode = normalize_and_validate_sandbox_mode(&config.worker.sandbox_mode)?`.
     - If `sandbox_mode == SANDBOX_MODE_LINUX_NS`: call `probe_bwrap_sandbox(config.worker.bwrap_path.as_deref())?` (fail closed!) and construct `WorkerSandboxMode::LinuxNs { bwrap_bin, max_job_fsize_bytes: config.worker.max_job_fsize_bytes }`.
     - Set `let is_linux_ns = matches!(resolved_sandbox_mode, WorkerSandboxMode::LinuxNs { .. });`
     - Set `let enable_cgu_sharding = config.worker.enable_cgu_sharding && !is_linux_ns;` (`L1775` — cleanly covers startup plugin hydration, warmup task, `InstallToolchain` plugin build `L2442`, and `InstallToolchain` bitcode zeroing `L2499`!).
     - When `is_linux_ns`: zero `bitcode_sharding_supported = false`, `llvm_targets.clear()`, `llvm_lib_path = None` (both at startup AND after `InstallToolchain`), pass `jobserver_fifo: None` to `ExecutionContext`, and pass `sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string()` in `WorkerRegister`.
   - **Worker defense-in-depth:**
     - Add `is_linux_ns: bool` parameter to `run_assigned_job` (`runner.rs:3544`) and update all 4 call sites (`runner.rs:2332, 7431, 7600, 7669`).
     - At the top of `run_assigned_job` (using the existing `remove_cancel(&active_cancels, &job_id); send_job_error(&out_tx, job_id, reason).await; return;` pattern from `runner.rs:3573–3580`):
       - Call `crate::coordinator::validate::validate_execute_request_args_and_env(&req)` (sending `send_job_error` if invalid).
       - If `is_linux_ns && (shard_spec.is_some() || bitcode_shard_spec.is_some())`, call `remove_cancel` + `send_job_error(&out_tx, job_id, "sharding disabled in linux-ns sandbox mode".to_string()).await; return;`.
       - If `let Some(spec) = &shard_spec`, validate `crate::coordinator::validate::validate_remap_overrides(&spec.remap_overrides)` (sending `send_job_error` if invalid)!
     - On inbound `Msg::BitcodeCguTask(task)` (`runner.rs:2566`): if `is_linux_ns`, spawn on `job_tasks` a task calling existing `send_bitcode_cgu_done_err(&out_tx, &task, "bitcode sharding disabled in linux-ns sandbox mode".to_string(), Instant::now()).await` (preserving `parent_job_id`/`cgu_id` and never blocking the inbound loop on a full `out_tx`!).

**Steps:**
1. Create `src/worker/bwrap.rs` and export in `src/worker/mod.rs`.
2. Add `*_from_file` helpers in `src/elf.rs`.
3. Update `src/worker/sandbox.rs`, `src/worker/executor.rs`, `src/worker/runner.rs`, and `tests/m6a1_tree_bundles_e2e.rs`.
4. Test on **`big-server-vm`** (which has working `bubblewrap 0.11.1`!).

**Tests:**
- `worker::bwrap::tests::bwrap_sandbox_compiles_real_rlib_blocks_network_blocks_ro_cas_write_and_blocks_host_symlink`: runs real `LocalProcessExecutor::with_sandbox_mode(LinuxNs)` on Linux with `bwrap` (verified actively executing on `big-server-vm`), checking: (a) `probe_bwrap_sandbox(None)` succeeds, (b) real `.rlib` compiles cleanly inside `bwrap`, (c) `include_bytes!("/etc/hostname")` fails inside `bwrap`, (d) symlink placed in `emit/` is rejected by `executor.rs` output collection (`ExecutionError`), (e) RO `src/` cannot be mutated.

**Done when:**
- `cargo test --lib worker::bwrap::tests` passes on `big-server-vm` (actively executing `bwrap`, NOT skipped!).
- `cargo test --lib worker::executor::tests` passes on `big-server-vm`.
- `cargo test --lib worker::runner::tests` passes on `big-server-vm`.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9b1: implement bwrap linux-ns worker sandbox, host-boundary safe_fs reads, and startup probe`

---

## Phase 9b1.4 — Coordinator Request Validation & Pool/Sandbox Enforcement Across All 5 Dispatch Paths

*(Runs on top of merged M9a-2 + Phase 9b1.3 so there are zero merge conflicts in `state.rs`/`service.rs`.)*

**Goal:** Enforce `validate_execute_request_args_and_env` / `validate_execute_shards_request` in `service.rs`, store `sandbox_mode` on `WorkerSessionEntry`, enforce `allowed_pools` + `require_sandboxed_workers` across all 5 Coordinator dispatch paths + `GetClusterStatus` + wait-queue reservation, and block `Tenant` principals from triggering `auto_install_toolchains`.

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `tests/m9a1_multitenant_auth_e2e.rs`
- `tests/m9a2_multitenant_storage_isolation_e2e.rs`

**Contracts:**

1. **`src/coordinator/state.rs`:**
   - Add `sandbox_mode: String` to `WorkerSessionEntry` (populated in `register_worker_for_principal`: normalize & validate via `normalize_and_validate_sandbox_mode(&reg.sandbox_mode)` returning `Status::invalid_argument` on unknown mode; set `sandbox_mode: SANDBOX_MODE_NONE.to_string()` in `make_worker`).
   - Add `#[derive(Debug, Clone)] pub struct DispatchAccess`:
     ```rust
     #[derive(Debug, Clone)]
     pub struct DispatchAccess {
         pub allowed_pools: Option<Vec<String>>,
         pub require_sandboxed: bool,
         pub allow_auto_install: bool,
     }

     impl CoordinatorState {
         pub fn dispatch_access_for_principal(&self, principal: &AuthPrincipal) -> DispatchAccess {
             let require_sandboxed = self.config.resolved_require_sandboxed_workers();
             match principal {
                 AuthPrincipal::Legacy => DispatchAccess {
                     allowed_pools: None,
                     require_sandboxed,
                     allow_auto_install: true,
                 },
                 AuthPrincipal::Tenant { allowed_pools, .. } => DispatchAccess {
                     allowed_pools: Some(allowed_pools.clone()),
                     require_sandboxed,
                     allow_auto_install: false, // Tenants NEVER trigger InstallToolchain!
                 },
                 AuthPrincipal::Prewarmer { allowed_pools, .. } => DispatchAccess {
                     allowed_pools: Some(allowed_pools.clone()),
                     require_sandboxed,
                     allow_auto_install: true,
                 },
                 AuthPrincipal::Worker { .. } | AuthPrincipal::Admin { .. } => DispatchAccess {
                     allowed_pools: Some(Vec::new()),
                     require_sandboxed: true,
                     allow_auto_install: false,
                 },
             }
         }
     }
     ```
   - Helper `worker_matches_access(w: &WorkerSessionEntry, access: &DispatchAccess) -> bool`:
     `(!access.require_sandboxed || w.sandbox_mode == SANDBOX_MODE_LINUX_NS) && access.allowed_pools.as_ref().is_none_or(|pools| pools.iter().any(|p| p == &w.tenant_pool))`.
   - Store `access: DispatchAccess` inside `QueuedWaiter` and enforce `worker_matches_access(w, &waiter.access)` in `waiter_matches_worker`.
   - Exact access-aware method signatures (all legacy methods keep their existing signatures and delegate with `DispatchAccess { allowed_pools: None, require_sandboxed: self.config.resolved_require_sandboxed_workers(), allow_auto_install: true }`):
     ```rust
     pub fn register_queue_waiter_with_access(
         self: &Arc<Self>,
         req: &ExecuteRequest,
         exclude_worker_id: Option<&str>,
         access: DispatchAccess,
     ) -> QueueWaiterGuard;

     pub fn try_assign_job_for_waiter_with_access(
         &self,
         req: &ExecuteRequest,
         exclude_worker_id: Option<&str>,
         waiter_guard: Option<&QueueWaiterGuard>,
         allow_parallel_frontend: bool,
         access: &DispatchAccess,
     ) -> AssignDecision;

     pub fn try_assign_sharded_job_with_access(
         &self,
         req: &ExecuteRequest,
         explicit_codegen_units: Option<u32>,
         access: &DispatchAccess,
     ) -> Option<ShardedAssignment>;

     pub fn try_assign_client_shards_with_access(
         &self,
         req: &ExecuteRequest,
         exclude_worker_id: Option<&str>,
         max_remote_shards: u32,
         explicit_codegen_units: Option<u32>,
         access: &DispatchAccess,
     ) -> Option<ClientShardsAssignment>;

     pub fn try_assign_bitcode_shard0_with_access(
         &self,
         req: &ExecuteRequest,
         access: &DispatchAccess,
     ) -> Option<AssignedJob>;

     pub fn try_assign_bitcode_cgu_task_with_access(
         &self,
         parent_job_id: &str,
         cgu_id: &str,
         shard0_worker_id: &str,
         exclude_worker_id: Option<&str>,
         commit_hash: &str,
         llvm_version: &str,
         target_arch: &str,
         access: &DispatchAccess,
     ) -> Option<AssignedBitcodeCguTask>;
     ```
   - Enforce `worker_matches_access` in ALL 5 dispatch paths + `auto_install_targets` (gated on `access.allow_auto_install && worker_matches_access(w, access)`) + `try_assign_bitcode_shard0_with_access` peer check (`worker_matches_access(other, access)`) + `cluster_status_for_principal` (filter Tenant/Prewarmer workers by `worker_matches_access(w, &self.dispatch_access_for_principal(principal))`).
   - Update existing M9a-1 mock worker registrations:
     - `src/coordinator/state.rs:4861` (`cluster_status_for_principal_anonymizes_and_caps_tenant_view`): set `sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string()`.
     - `src/coordinator/service.rs:14232`: set `sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string()`.
     - `tests/m9a1_multitenant_auth_e2e.rs` (`TestCoordinator::start_https_multitenant`) and `tests/m9a2_multitenant_storage_isolation_e2e.rs` (`TestCoordinator::start_https_multitenant_with_config`): set `require_sandboxed_workers: Some(false)` so M9a-1 and M9a-2's cross-platform auth/storage E2E suites continue testing unsandboxed workers while M9b-1 E2E tests `require_sandboxed_workers = true` with real `bwrap`!

2. **`src/coordinator/service.rs`:**
   - In `ExecutionServiceImpl::execute`: call `crate::coordinator::validate::validate_execute_request_args_and_env(&req).map_err(Status::invalid_argument)?;` right after `validate_input_manifest`.
   - In `ExecutionServiceImpl::execute_shards`: call `crate::coordinator::validate::validate_execute_shards_request(&req).map_err(Status::invalid_argument)?;` right after `validate_input_manifest`.
   - Compute `let access = self.state.dispatch_access_for_principal(&principal);` and pass into `run_execute_task`, `run_execute_shards_task`, and `run_bitcode_sharded_attempt` (do **NOT** pass unused `access` to `run_sharded_attempt`), calling the 6 `*_with_access` methods above.

**Steps:**
1. Update `src/coordinator/state.rs` with `sandbox_mode`, `DispatchAccess`, all 6 `*_with_access` methods, `cluster_status_for_principal` filtering, and M9a-1 unit-test mock registration updates.
2. Update `src/coordinator/service.rs` with request validation, `DispatchAccess` propagation, and M9a-1 unit-test mock registration update.
3. Update `tests/m9a1_multitenant_auth_e2e.rs` (`require_sandboxed_workers: Some(false)` in `start_https_multitenant`).
4. Add unit tests in `src/coordinator/state.rs` and `src/coordinator/service.rs`.

**Tests:**
- `coordinator::state::tests::dispatch_enforces_sandbox_mode_pools_and_blocks_tenant_auto_install_across_all_5_paths`: registers workers across `("default", "none")`, `("default", "linux-ns")`, `("enterprise", "linux-ns")`, and asserts every one of the 5 dispatch paths + `waiter_matches_worker` + `auto_install_targets` + `cluster_status_for_principal` strictly respects `allowed_pools`, `require_sandboxed`, and `allow_auto_install == false` for `Tenant` (while `Prewarmer` gets `allow_auto_install == true`).

**Done when:**
- `cargo test --lib coordinator::state::tests` passes.
- `cargo test --lib coordinator::service::tests` passes.
- `cargo test --test m9a1_multitenant_auth_e2e` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9b1: enforce request allowlist, pool/sandbox isolation across all 5 dispatch paths, and tenant auto-install block`

---

## Phase 9b1.5 — End-to-End Adversarial Sandbox, Symlink-Exfil, Network-Denial & Pool-Dispatch Tests

**Goal:** Prove end-to-end on a real Linux `bwrap` worker (`big-server-vm`) that legitimate multi-crate builds (including proc-macros, linked binaries, and non-linking custom-linker stripping) succeed inside `linux-ns` while adversarial proc-macro escape attempts (without local fallback!), host-symlink exfiltration, network egress, CAS inode tampering, malicious args/envs, and cross-pool/unsandboxed/auto-install dispatch are all blocked.

**Edit:**
- `tests/m9b1_worker_sandbox_and_validation_e2e.rs` (new)

**Steps:**
1. Create `tests/m9b1_worker_sandbox_and_validation_e2e.rs` gated with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` (skipping gracefully with diagnostic ONLY if `probe_bwrap_sandbox(None).is_err()`, and verified actively executing all 4 tests on `big-server-vm`!).
2. Implement **4 concrete E2E tests:**
   - **`m9b1_e2e_linux_ns_worker_builds_workspace_with_proc_macro_and_binary`:**
     - Part A: Full HTTPS multi-tenant `many-rusts --bwob cargo build` on a workspace with `lib`, `proc-macro`, and linked `bin` (no `-fuse-ld`) against a real `sandbox_mode = "linux-ns"` worker — asserts exit 0, `outcome == "remote_miss"` for all three crates on the `linux-ns` worker, and compiled binary runs with expected output.
     - Part B: Separate non-linking `many-rusts --bwob cargo check --lib` (and `cargo build --lib`) on a library crate with `.cargo/config.toml` setting `rustflags = ["-C", "linker=clang", "-C", "link-arg=-fuse-ld=mold"]` — asserts Phase 9b1.1 strips linker-only `-C` flags cleanly and produces `outcome == "remote_miss"` on the `linux-ns` worker!
   - **`m9b1_e2e_adversarial_proc_macro_blocked_from_network_host_fs_symlink_exfil_and_cas_tamper`:**
     - Create a host secret file `SECRET_TOKEN_9B1` and bind a host TCP canary listener on `127.0.0.1:0`.
     - Compile the adversarial `proc-macro` `.so` first (so we have its compiled dylib), then submit a **downstream consumer crate** that invokes that proc-macro **directly via gRPC `ExecutionService::Execute`** with `--error-format=json`, `--json=artifacts`, and `--emit=metadata,link` (so `should_pipeline_rmeta` is active and exercises the live `stderr_task` no-symlink path; NEVER via `many-rusts cargo build` so local unsandboxed fallback can NEVER run!). Include all 4 new `MANY_RUSTS_*` sandbox env vars in the harness `SANITIZED_ENV_VARS`.
     - The proc-macro attempts: (a) TCP connect to the canary listener, (b) `std::os::unix::fs::symlink(host_secret_path, "/__many_rusts__/emit/leak.rmeta")` + emitting a fake JSON `PipelinedMetadata` line on stderr, (c) opening/chmodding a file in `/__many_rusts__/src` for write, (d) reading the host secret file directly.
     - Assert: canary listener received **0** connections, worker rejects the symlink/job cleanly (zero secret bytes in any event, stderr, output, or CAS blob!), host/worker CAS file is untouched with `0o444` mode, and a subsequent clean remote compile on the same `linux-ns` worker succeeds!
   - **`m9b1_e2e_server_rejects_malicious_args_and_envs_before_dispatch`:**
     - Sends direct gRPC `Execute` and `ExecuteShards` requests with `LD_PRELOAD`, `GCC_EXEC_PREFIX`, `CPATH`, `--target=/__many_rusts__/src/evil.json`, `@/etc/passwd`, `-C linker=/bin/sh`, `-C extra-filename=../ctl/x`, `-Z codegen-backend=evil.so`, `--env-set FOO=bar`, positional `-` — asserts `Code::InvalidArgument` with zero worker executions!
   - **`m9b1_e2e_require_sandboxed_workers_pool_isolation_and_no_tenant_auto_install`:**
     - Starts multi-tenant Coordinator (`require_sandboxed_workers` default `true`) with 3 workers: (1) `"default"` + `"none"`, (2) `"enterprise"` + `"linux-ns"`, and (3) `"default"` + `"linux-ns"` with `auto_install_toolchains = true` hosting a *different* toolchain commit.
     - Asserts `"default"` Tenant sees only the `"default"` `"linux-ns"` worker in `GetClusterStatus` (neither the `"none"` nor `"enterprise"` worker), cannot dispatch to the `"none"` or `"enterprise"` workers, and submitting an `Execute` for an uninstalled toolchain triggers **zero** `InstallToolchain` messages on the `"default"` `"linux-ns"` worker (while a `Prewarmer` in `"default"` *does* trigger `InstallToolchain`!).

**Tests:**
- All 4 tests in `tests/m9b1_worker_sandbox_and_validation_e2e.rs`.

**Done when:**
- `cargo test --test m9b1_worker_sandbox_and_validation_e2e` passes (4/4, actively running `bwrap` — NOT skipped!) on `big-server-vm`.
- `cargo test --lib` and full M8 + M9a-1 + M9a-2 + M9b-1 E2E regression suite pass with `cargo clippy --all-targets -- -D warnings`.

**Commit:** `m9b1: add E2E tests for bwrap linux-ns sandbox, adversarial proc-macros, validation, and pool dispatch`
