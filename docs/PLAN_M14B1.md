# Plan M14b-1: Behavior-Preserving Extraction of Shared Client Remote-Execution Helpers

**Summary:** Implements Milestone **M14b-1** of [`docs/DESIGN_M14_CLIPPY_AND_RUSTDOC.md`](DESIGN_M14_CLIPPY_AND_RUSTDOC.md): extracts ~3,100 LOC of shared client remote-execution plumbing out of `src/client/wrap.rs` into three cohesive, strictly acyclic `pub(crate)` modules (`src/client/wrap_common.rs`, `src/client/remote_link.rs`, and `src/client/remote_exec.rs`) with **zero behavioral change**, zero dead code (every extracted helper has a live non-test caller in the same phase), zero public API breakage, and full compiler + existing test verification — establishing the clean refactor boundary required before drafting and implementing **M14b-3** (`shardc-rustdoc`).

## Prerequisites
- Base commit: `dd1c7cb` (`main` after M14a merge + M11e/M11f).
- Build/test host: `sebastien@big-server-vm` under local + remote `flock` (`rsync -rlpDc --delete --exclude "/.git" --exclude "/target*" --exclude "/.claude" --exclude "/m11*" --exclude "/release-main"`). **Never** run `cargo`/`rustc` locally on `ragnarok`.

## Read First
- `docs/DESIGN_M14_CLIPPY_AND_RUSTDOC.md` — §2, §3.3, §6 (`M14b-1` & `M14b-3`).
- `src/client/mod.rs` — existing module list.
- `src/client/wrap.rs` — lines `1–150`, `232–415`, `571–1130`, `1414–1450`, `1802–1905`, `2135–2155`, `2481–2625`, `2785–2800`, `3816–3870`, `4346–4485`, `4566–4605`, `5113–5666`, `6265–6545`, `6690–6725`, `7727–9546`.
- `src/client/hydrate.rs` — L293, L304, L353, L2100, L2115 (external `crate::client::wrap::*` callers that must stay unbroken).

## What It Is, and What It Is Not
- **What works when done:**
  1. Three new strictly acyclic internal modules exist under `src/client/`:
     - `src/client/wrap_common.rs`: driver probing (`ProbedToolchain`, `resolve_driver_path`, `resolve_local_program`, `verify_driver_and_probe`, `probe_driver_with_daemon_or_local`), output/error primitives (`WrapOutput`, `error_wrap_output`, `missing_stub_wrap_output`, `MaterializeError`, `exit_code_from_status`, `stderr_indicates_crate_svh_mismatch`), output staging/codesigning (`validate_output_rel_path`, `codesign_macho_file_with_runner`, `maybe_codesign_staged_macho`, `copy_staged_to_dest_atomic`), and trace/span lifecycle (`start_trace_session_for_invocation`, `build_crate_span_wire`, `finish_trace_and_upload_span`).
     - `src/client/remote_link.rs`: remote-link policy & sysroot plumbing (`should_allow_cgu_sharding`, `should_set_no_cache_for_remote_link`, `should_prefer_remote_queue`, `is_split_debuginfo_remote_supported`, `collect_crates_io_hints`, `SysrootManifestDigests`, `is_remote_link_target_eligible`, `should_prepare_base_sysroot*`, `select_remote_link_mode*`, `build_proactive_external_lib_requests`, `compute_needs_external_sysroot`, `has_non_portable_local_so_dep`, `missing_lib_token_to_request`, `merge_reactive_lib_requests`, `upsert_sysroot_manifest_entries`, `insert_sysroot_bundle_blobs`, `build_augmented_sysroot_direct`, `DaemonSysrootRequest`, `PreparedDaemonSysroot`, `prepare_daemon_remote_link_sysroot`, `try_reactive_daemon_sysroot_upgrade`) plus transitive dep/mapping helpers (`resolve_transitive_deps`, `rewrite_direct_extern_args`, `build_extra_dep_args`, `collect_mapping_dep_dirs`).
     - `src/client/remote_exec.rs`: Coordinator channel connection (`connect_coordinator_channel`), CAS blob upload/download (`upload_missing_blobs`, `download_verified_blob`, `find_missing_stubs_direct`), pipelined metadata & materialization (`record_emitted_rmeta_pairs`, `EmittedPipelinedMetadata`, `strip_emitted_metadata_json_line`, `handle_pipelined_metadata`, `materialize_remote_outputs`, `finalize_remote_success`, `FinalizeRemoteOutcome`, `try_finalize_remote`), canonical layout/arg finalization (`workspace_relative_subdir`, `canonical_manifest_dir_for_ws_rel`, `portable_canonical_remap_args`, `finalize_remote_normalized_args`), and direct remote execution (`RemoteExecuteOutcome`, `DirectManifestEnvCtx`, private `apply_direct_layout_and_env`, `try_remote_execute`).
  2. `src/client/wrap.rs` re-exports `pub use crate::client::wrap_common::WrapOutput;` and `pub(crate) use crate::client::wrap_common::resolve_local_program;` so ZERO callers in `src/main.rs`, `src/client/hydrate.rs`, or `tests/*` change.
  3. All existing unit tests, clippy (`--all-targets -- -D warnings`), and E2E tests pass with zero warnings and zero dead code.
- **Out of scope:**
  - Any `rustdoc --test` behavior, `rustdoc` arg classification, doc-comment `env!()` scanning, or new proto fields (`M14b-2`, `M14b-3`).
  - Moving `rustc`-only logic (`is_fast_probe`, speculative hedging, client-assembler CGU sharding, `run_local_with_dag`, `run_status`).
  - Adding unused helpers for `M14b-3` that have no live non-test caller in `wrap.rs`.

## Decisions This Plan Relies On
| ID | Summary |
|---|---|
| **Design M14 §6 (`M14b-1`)** | Pure behavior-preserving extraction of shared client remote-execution helpers from `src/client/wrap.rs` before drafting `M14b-3` from the compiled API. |
| **Hard Refactor Boundary** | End `M14b-1` right after the behavior-preserving refactor so compiler and tests verify the real API; `M14b-3` is drafted from the compiled code. |

## Acyclic Module Dependency DAG
```
               src/client/wrap.rs  (and future M14b-3 rustdoc wrapper)
              /         |         \
             v          v          v
  remote_exec.rs   remote_link.rs   wrap_common.rs
     /      \             |               |
    v        v            v               v
remote_link  wrap_common   [existing client modules: daemon, dag, sysroot, collect, cache, env, rewrite, shadow, hydrate, trace]
```
- `src/client/trace.rs` remains a leaf module (imported by `daemon.rs`); `build_crate_span_wire` lives in `wrap_common.rs` (NOT `trace.rs`) to avoid any `trace <-> daemon` cycle.
- `wrap_common.rs` imports neither `wrap`, `remote_link`, nor `remote_exec`.
- `remote_link.rs` imports neither `wrap`, `wrap_common`, nor `remote_exec`.
- `remote_exec.rs` imports only `wrap_common`, `remote_link`, and existing lower-layer modules (zero imports from `wrap`).

## Versions
No new Cargo crates or external dependencies.

## Phase Dependency Graph
All 4 phases edit `src/client/wrap.rs` and run **sequentially**:
```
[14b1.1: wrap_common.rs] → [14b1.2: remote_link.rs] → [14b1.3: remote_exec.rs (CAS/materialize/finalize)] → [14b1.4: remote_exec.rs (layout/direct execute) + final checks]
```

---

## Phase `14b1.1`: Extract `src/client/wrap_common.rs`

- **Goal:** Extract driver probing, `WrapOutput`/error primitives, output staging/codesigning, and trace/span lifecycle helpers from `src/client/wrap.rs` into `src/client/wrap_common.rs` with zero behavioral change.
- **Edit:**
  - `src/client/mod.rs`
  - `src/client/wrap_common.rs` (new file)
  - `src/client/wrap.rs`

### Contracts & Verbatim Signatures (`src/client/wrap_common.rs`)
```rust
#[derive(Debug)]
pub struct WrapOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub(crate) fn error_wrap_output(msg: String, stream_stdio: bool) -> WrapOutput;

pub(crate) fn missing_stub_wrap_output(
    missing_stubs: &[(String, PathBuf)],
    dag_store: &DagStore,
    stream_stdio: bool,
) -> WrapOutput;

pub(crate) enum MaterializeError {
    NotFound(String),
    EnvDepMismatch(EnvDepMismatch),
    ManifestEnvDep(&'static str),
    CanonicalOutPathLeak,
    CanonicalSrcPathLeak,
    Other(anyhow::Error),
}
impl From<anyhow::Error> for MaterializeError { /* verbatim wrap.rs:143-147 */ }

pub(crate) fn exit_code_from_status(status: std::process::ExitStatus) -> i32;
pub(crate) fn stderr_indicates_crate_svh_mismatch(stderr: &[u8]) -> bool;

pub(crate) struct ProbedToolchain {
    pub(crate) release: String,
    pub(crate) commit_hash: String,
    pub(crate) commit_date: String,
    pub(crate) host_triple: String,
    pub(crate) llvm_version: String,
    pub(crate) sysroot_rustc: Option<PathBuf>,
}

pub(crate) fn resolve_driver_path(
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> Option<PathBuf>;

pub(crate) fn resolve_local_program(
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> PathBuf;

pub(crate) async fn verify_driver_and_probe(
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> Option<ProbedToolchain>;

/// Extracted verbatim from `wrap.rs:1802-1903`: probes `rustc_path` via `daemon` when connected
/// (returning `Some(glibc)` as the second tuple element on daemon probe hit, or falling back to
/// `verify_driver_and_probe` on daemon RPC error), or via `verify_driver_and_probe` when daemon is
/// `None`. On failure, returns `Err("probe_driver_unsupported")` (daemon returned `Ok((None, _))`)
/// or `Err("probe_driver_failed")` (local probe returned `None`).
pub(crate) async fn probe_driver_with_daemon_or_local(
    daemon: Option<&DaemonClient>,
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> Result<(ProbedToolchain, Option<Option<GlibcVersion>>), &'static str>;

pub(crate) fn validate_output_rel_path(rel_path: &str) -> anyhow::Result<PathBuf>;

#[cfg(any(target_os = "macos", test))]
pub(crate) fn codesign_macho_file_with_runner<F>(
    path: &Path,
    is_executable: bool,
    run_codesign: F,
) -> anyhow::Result<bool>
where
    F: FnOnce(&Path) -> anyhow::Result<()>;

pub(crate) fn maybe_codesign_staged_macho(path: &Path, is_executable: bool) -> anyhow::Result<()>;

pub(crate) fn copy_staged_to_dest_atomic(
    staged_path: &Path,
    dest: &Path,
    is_executable: bool,
    unlink_staged: bool,
) -> anyhow::Result<()>;

/// Generalized from `wrap.rs:232-252` by taking `is_probe: bool`.
pub(crate) fn start_trace_session_for_invocation(
    config: &Config,
    args: &[String],
    daemon: Option<&DaemonClient>,
    is_probe: bool,
) -> Option<TraceSession>;

pub(crate) fn build_crate_span_wire(
    trace: &TraceSession,
    out: &WrapOutput,
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> CrateSpanWire;

/// Extracted verbatim from `wrap.rs:1414-1445`.
pub(crate) async fn finish_trace_and_upload_span(
    trace: Option<TraceSession>,
    out: &WrapOutput,
    config: &Config,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    daemon: Option<&DaemonClient>,
    is_probe: bool,
);
```

### Steps
1. Add `pub(crate) mod wrap_common;` to `src/client/mod.rs`.
2. Create `src/client/wrap_common.rs` and move verbatim from `src/client/wrap.rs`:
   - `WrapOutput` (`L92–97`), `error_wrap_output` (`L99–120`), `missing_stub_wrap_output` (`L122–132`), `MaterializeError` + `From<anyhow::Error>` (`L134–147`).
   - `exit_code_from_status` (`L4566–4570`), `stderr_indicates_crate_svh_mismatch` (`L5332–5340`).
   - `ProbedToolchain` (`L6265–6272`, all 6 fields `pub(crate)`), private `has_path_separator` (`L7727–7730`), private `is_executable_file` (`L7732–7736`), `resolve_driver_path` (`L7738–7769`), `resolve_local_program` (`L4582–4601`), `verify_driver_and_probe` (`L7771–7849`).
   - Extract `probe_driver_with_daemon_or_local` from `wrap.rs:1802–1903` preserving exact daemon/local probe flow and `"probe_driver_unsupported"` / `"probe_driver_failed"` error strings.
   - `validate_output_rel_path` (`L8963–8982`), `codesign_macho_file_with_runner` (`L8986–9022`, keeping `#[cfg(any(target_os = "macos", test))]`), `maybe_codesign_staged_macho` (`L9029–9069`, gating `#[cfg(target_os = "macos")] use anyhow::Context;` inside the macOS block or top-level with `#[cfg(target_os = "macos")]` so Linux `-D warnings` has zero `unused_imports`!), `copy_staged_to_dest_atomic` (`L9071–9094`).
   - Extract `start_trace_session_for_invocation` from `start_trace_session` (`L232–252`), move `build_crate_span_wire` (`L301–411`), and extract `finish_trace_and_upload_span` from `run_wrap_inner` (`L1414–1445`).
3. Update `src/client/wrap.rs`:
   - Re-export `pub use crate::client::wrap_common::WrapOutput;` and `pub(crate) use crate::client::wrap_common::resolve_local_program;`.
   - Import from `crate::client::wrap_common` ONLY the items still called directly in `wrap.rs` (`MaterializeError`, `ProbedToolchain`, `copy_staged_to_dest_atomic`, `error_wrap_output`, `exit_code_from_status`, `finish_trace_and_upload_span`, `maybe_codesign_staged_macho`, `missing_stub_wrap_output`, `probe_driver_with_daemon_or_local`, `start_trace_session_for_invocation`, `stderr_indicates_crate_svh_mismatch`, `validate_output_rel_path` — do **NOT** import `resolve_driver_path` or `verify_driver_and_probe` in `wrap.rs`).
   - Keep `fn start_trace_session(config: &Config, args: &[String], daemon: Option<&DaemonClient>) -> Option<TraceSession>` as a 1-line delegate to `start_trace_session_for_invocation(config, args, daemon, is_fast_probe(args))`.
   - Call `probe_driver_with_daemon_or_local` in `run_wrap_traced` (handling `Err(reason)` by calling `trace.set_fallback(reason)` + `run_shardable_or_local_fallback(..., Some(reason), ...)`) and `finish_trace_and_upload_span` in `run_wrap_inner`.
   - Import `codesign_macho_file_with_runner`, `build_crate_span_wire`, `CrateKindProto`, and `CrateOutcomeProto` inside `#[cfg(test)] mod tests` ONLY, and remove unused top-level imports (`EnvDepMismatch`, `parse_rustc_vv`, `CrateSpanWire`, `BuildSourceProto`, `CrateKindProto`, `CrateOutcomeProto`).

### Tests
- Existing `client::wrap::tests` (including `build_crate_span_wire_*`, `codesign_macho_*`, `stderr_indicates_crate_svh_mismatch_*`) compile and pass unchanged.

### Done When
- On `big-server-vm` under local + remote `flock`:
  - `cargo test --lib -- client::wrap::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` — 0 warnings.
- **Commit:** `refactor(m14b1): extract shared driver probe, staging, and trace helpers into client::wrap_common`

---

## Phase `14b1.2`: Extract `src/client/remote_link.rs`

- **Goal:** Extract remote-link policy, virtual sysroot preparation/reactive upgrade, and transitive dep/extern-arg mapping helpers from `src/client/wrap.rs` into `src/client/remote_link.rs` with zero behavioral change.
- **Edit:**
  - `src/client/mod.rs`
  - `src/client/remote_link.rs` (new file)
  - `src/client/wrap.rs`

### Contracts & Verbatim Signatures (`src/client/remote_link.rs`)
```rust
pub(crate) fn should_allow_cgu_sharding(client_cgu_sharding: bool, is_metadata_only: bool) -> bool;

pub(crate) fn should_set_no_cache_for_remote_link(
    is_remote_link: bool,
    is_proc_macro_crate: bool,
    selected_link_mode: Option<LinkMode>,
    client_no_cache: bool,
    cache_linked_binaries: bool,
) -> bool;

pub(crate) fn should_prefer_remote_queue(
    bwob_enabled: bool,
    bwob_local_overflow: bool,
    stub_bytes_to_hydrate: u64,
    bwob_max_local_hydrate_bytes: u64,
) -> bool;

pub(crate) fn is_split_debuginfo_remote_supported(
    mode: Option<&str>,
    target_triple: &str,
    is_metadata_only: bool,
) -> bool;

pub(crate) fn collect_crates_io_hints(
    manifest_dir: Option<&Path>,
    input_manifest: &[InputFile],
    client_env: &HashMap<String, String>,
    max_source_bytes: u64,
    enabled: bool,
) -> Vec<CratesIoHint>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SysrootManifestDigests {
    pub(crate) primary: String,
    pub(crate) metadata: Option<String>,
    pub(crate) ext: Option<String>,
}
impl SysrootManifestDigests {
    pub(crate) fn from_cached_meta(meta: &CachedBaseSysrootMeta) -> Self;
    pub(crate) fn from_bundle(bundle: &crate::client::sysroot::BaseSysrootBundle) -> Self;
}

pub(crate) fn is_remote_link_target_eligible(
    host_triple: &str,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    is_proc_macro_crate: bool,
    debuginfo_enabled: bool,
    split_debuginfo: Option<&str>,
    has_darwin_dsymutil_worker: bool,
) -> Result<(), &'static str>;

pub(crate) fn should_prepare_base_sysroot(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: ClusterCapabilities,
    requires_virtual_sysroot: bool,
) -> bool;

pub(crate) fn select_remote_link_mode(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: ClusterCapabilities,
    has_base_sysroot: bool,
    requires_virtual_sysroot: bool,
) -> Option<LinkMode>;

pub(crate) fn should_prepare_base_sysroot_opt(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: Option<ClusterCapabilities>,
    requires_virtual_sysroot: bool,
) -> bool;

pub(crate) fn select_remote_link_mode_opt(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: Option<ClusterCapabilities>,
    has_base_sysroot: bool,
    requires_virtual_sysroot: bool,
) -> Option<LinkMode>;

pub(crate) fn build_proactive_external_lib_requests(
    cli_libs: &[NativeLibSpec],
    dag_libs: &[NativeLibSpec],
) -> Vec<ExternalLibRequest>;

pub(crate) fn compute_needs_external_sysroot(
    classified: &ClassifiedRemote,
    proactive_libs: &[ExternalLibRequest],
    target_triple: &str,
) -> (bool, bool);

pub(crate) fn has_non_portable_local_so_dep(files: &[crate::client::dag::ResolvedDepFile]) -> bool;

pub(crate) fn missing_lib_token_to_request(token: &str) -> ExternalLibRequest;

pub(crate) fn merge_reactive_lib_requests(
    effective_libs: &mut Vec<ExternalLibRequest>,
    missing_tokens: &[String],
) -> bool;

pub(crate) fn upsert_sysroot_manifest_entries(
    input_manifest: &mut Vec<InputFile>,
    digests: &SysrootManifestDigests,
);

pub(crate) fn insert_sysroot_bundle_blobs(
    blobs: &mut HashMap<String, Vec<u8>>,
    bundle: crate::client::sysroot::BaseSysrootBundle,
);

#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_augmented_sysroot_direct(
    base_data: &Arc<BaseSysrootCacheData>,
    external_search_dirs: &[PathBuf],
    external_framework_search_dirs: &[PathBuf],
    in_target_native_dirs: &[PathBuf],
    libs: &[ExternalLibRequest],
    allow_external_dylibs: bool,
    max_external_static_bytes: u64,
    min_macos_version: Option<&str>,
    stub_cache: &mut ElfStubCache,
) -> anyhow::Result<
    Result<
        crate::client::sysroot::BaseSysrootBundle,
        crate::client::sysroot::ExternalSysrootError,
    >,
>;

/// Parameter bundle for daemon-assisted remote-link sysroot preparation and reactive upgrade
/// (keeps helper arity <= 5 under `clippy::too_many_arguments`).
pub(crate) struct DaemonSysrootRequest<'a> {
    pub(crate) daemon: &'a DaemonClient,
    pub(crate) caps: Option<ClusterCapabilities>,
    pub(crate) client_glibc: Option<GlibcVersion>,
    pub(crate) is_proc_macro_crate: bool,
    pub(crate) target_triple: &'a str,
    pub(crate) external_native_search_dirs: &'a [PathBuf],
    pub(crate) external_framework_search_dirs: &'a [PathBuf],
    pub(crate) in_target_native_dirs: &'a [PathBuf],
    pub(crate) needs_external_sysroot: bool,
    pub(crate) proactive_libs: &'a [ExternalLibRequest],
    pub(crate) max_external_static_bytes: u64,
    pub(crate) min_macos_version_override: Option<&'a str>,
}

pub(crate) struct PreparedDaemonSysroot {
    pub(crate) base_sysroot_meta: Option<CachedBaseSysrootMeta>,
    pub(crate) link_mode: LinkMode,
}

/// Extracted verbatim from `wrap.rs:2484-2574`: returns `None` when no compatible remote link
/// worker exists (caller falls back locally with `"no_compatible_link_worker"`).
pub(crate) async fn prepare_daemon_remote_link_sysroot(
    req: &DaemonSysrootRequest<'_>,
) -> Option<PreparedDaemonSysroot>;

/// Extracted verbatim from `wrap.rs:3816-3866`: returns `true` iff a new augmented sysroot digest
/// was upserted into `input_manifest` and `current_sysroot_digests` (caller continues `'reactive`).
pub(crate) async fn try_reactive_daemon_sysroot_upgrade(
    req: &DaemonSysrootRequest<'_>,
    effective_libs: &mut Vec<ExternalLibRequest>,
    missing_native_libs: &[String],
    input_manifest: &mut Vec<InputFile>,
    current_sysroot_digests: &mut Option<SysrootManifestDigests>,
) -> bool;

/// Extracted verbatim from `wrap.rs:2135-2151` (and deduplicates `wrap.rs:6638-6644`).
pub(crate) async fn resolve_transitive_deps(
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
    direct_externs: &[DirectExtern],
    dep_search_dirs: &[SearchDir],
    prefer_rmeta: bool,
) -> Option<ResolvedDeps>;

/// Extracted verbatim from `wrap.rs:2579-2612` & `wrap.rs:6690-6700`.
/// Returns `false` if any `DirectExtern` path is missing from `direct_extern_canonical`.
pub(crate) fn rewrite_direct_extern_args(
    args: &mut [String],
    direct_externs: &[DirectExtern],
    direct_extern_canonical: &HashMap<PathBuf, String>,
) -> bool;

/// Extracted verbatim from `wrap.rs:2614-2623` & `wrap.rs:6701-6710`.
pub(crate) fn build_extra_dep_args(extra_dep_dirs: &[SearchDir]) -> Vec<String>;

/// Extracted verbatim from `wrap.rs:2785-2795` & `wrap.rs:6712-6723`.
pub(crate) fn collect_mapping_dep_dirs(
    dep_search_dirs: &[SearchDir],
    extra_dep_dirs: &[SearchDir],
) -> Vec<(usize, PathBuf)>;
```

### Steps
1. Add `pub(crate) mod remote_link;` to `src/client/mod.rs`.
2. Create `src/client/remote_link.rs` and move verbatim from `src/client/wrap.rs`:
   - `should_allow_cgu_sharding` (`L571–573`), `should_set_no_cache_for_remote_link` (`L578–594`), `should_prefer_remote_queue` (`L598–605`), `is_split_debuginfo_remote_supported` (`L696–706`), `collect_crates_io_hints` (`L708–731`), `SysrootManifestDigests` (`L734–760`), `is_remote_link_target_eligible` (`L766–796`), private `is_native_worker_glibc_compatible` (`L798–808`), `should_prepare_base_sysroot` (`L810–833`), `select_remote_link_mode` (`L835–873`), `should_prepare_base_sysroot_opt` (`L875–898`), `select_remote_link_mode_opt` (`L900–928`), `build_proactive_external_lib_requests` (`L930–952`), `compute_needs_external_sysroot` (`L954–990`), `has_non_portable_local_so_dep` (`L997–1029`), `missing_lib_token_to_request` (`L1031–1051`), `merge_reactive_lib_requests` (`L1053–1066`), `upsert_sysroot_manifest_entries` (`L1072–1116`), `insert_sysroot_bundle_blobs` (`L1118–1129`), `build_augmented_sysroot_direct` (`L7879–7922`, keeping `#[allow(clippy::too_many_arguments)]`).
   - Extract `prepare_daemon_remote_link_sysroot` from `wrap.rs:2484–2574` and `try_reactive_daemon_sysroot_upgrade` from `wrap.rs:3816–3866` using `DaemonSysrootRequest<'_>`.
   - Extract `resolve_transitive_deps` (`L2135–2151` with `prefer_rmeta = !is_remote_link`, and `L6638–6644` with `daemon = Some(dc), prefer_rmeta = false`), `rewrite_direct_extern_args` (`L2579–2612` + `L6690–6700`), `build_extra_dep_args` (`L2614–2623` + `L6701–6710`), and `collect_mapping_dep_dirs` (`L2785–2795` + `L6712–6723`), calling all 4 in both `run_wrap_traced` and `try_client_assembler_sharding`.
3. Update `src/client/wrap.rs` imports:
   - Import the items still called directly by `wrap.rs` (including `should_prepare_base_sysroot`, `select_remote_link_mode`, `merge_reactive_lib_requests`, `insert_sysroot_bundle_blobs`, `build_augmented_sysroot_direct` which `try_remote_execute` still calls until Phase `14b1.4`).
   - **KEEP** `ExternalLibRequest`, `SearchDir`, `SysrootFlavor`, `BaseSysrootCacheData`, `ElfStubCache`, and `build_client_base_sysroot_with_data` in top-level `wrap.rs` until Phase `14b1.4` (`try_remote_execute` still uses them!).
   - Move `should_prepare_base_sysroot_opt`, `select_remote_link_mode_opt`, `missing_lib_token_to_request`, `ExternalLibKind`, `NativeLibKind`, `CachedBaseSysrootMeta` into `#[cfg(test)] mod tests` (as needed by `wrap::tests`), and remove unused top-level imports (`detect_crates_io_hint`, `CratesIoHint`, `is_standard_os_runtime_lib_for_target`, `AugmentedSysrootRequest`, `build_augmented_sysroot`).

### Tests
- Existing `client::wrap::tests` compile and pass unchanged.

### Done When
- On `big-server-vm` under local + remote `flock`:
  - `cargo test --lib -- client::wrap::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` — 0 warnings.
- **Commit:** `refactor(m14b1): extract remote-link sysroot and dep-mapping helpers into client::remote_link`

---

## Phase `14b1.3`: Extract Coordinator Channel, CAS Transfer & Output Materialization into `src/client/remote_exec.rs`

- **Goal:** Create `src/client/remote_exec.rs` with the Coordinator channel helper, CAS blob upload/download, pipelined metadata handling, output materialization, and remote finalization moved out of `src/client/wrap.rs` with zero behavioral change.
- **Edit:**
  - `src/client/mod.rs`
  - `src/client/remote_exec.rs` (new file)
  - `src/client/wrap.rs`

### Contracts & Verbatim Signatures (`src/client/remote_exec.rs`)
```rust
/// Connects a Coordinator gRPC channel using `config` transport settings.
/// Preserves exact timeout behavior from `wrap.rs:4347-4359` & `8036-8048`:
/// HTTPS URLs (`crate::transport::is_https_url(&config.client.coordinator_url)`) always use
/// `Duration::from_secs(10)`, while HTTP URLs use `http_connect_timeout`
/// (`5s` in `run_status`, `2s` in `try_remote_execute`).
pub(crate) async fn connect_coordinator_channel(
    config: &Config,
    http_connect_timeout: Duration,
) -> anyhow::Result<CoordinatorChannel>;

pub(crate) async fn upload_missing_blobs(
    cas_client: &mut CasServiceClient<CoordinatorChannel>,
    blobs: &HashMap<String, Vec<u8>>,
    missing_digests: &[String],
) -> anyhow::Result<()>;

pub(crate) async fn download_verified_blob(
    cas_client: &CasServiceClient<CoordinatorChannel>,
    digest: &str,
    expected_size: u64,
) -> Result<Vec<u8>, MaterializeError>;

pub(crate) fn find_missing_stubs_direct(
    missing: &[String],
    blobs: &HashMap<String, Vec<u8>>,
    stub_input_paths: &HashMap<String, PathBuf>,
) -> Vec<(String, PathBuf)>;

pub(crate) fn record_emitted_rmeta_pairs(
    dag_store: &DagStore,
    emitted: &[(PathBuf, ArtifactKind, String)],
);

#[derive(Debug, Clone)]
pub(crate) struct EmittedPipelinedMetadata {
    pub(crate) rel_path: PathBuf,
    pub(crate) digest: String,
    pub(crate) rewritten_artifact_path: String,
}

pub(crate) fn strip_emitted_metadata_json_line(
    stderr: &[u8],
    emitted_artifact_path: &str,
) -> Vec<u8>;

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_pipelined_metadata(
    delivery: PipelinedMetadataDelivery,
    mapping: &PathMapping,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
    stream_stdio: bool,
) -> Option<EmittedPipelinedMetadata>;

#[allow(clippy::too_many_arguments)]
pub(crate) fn materialize_remote_outputs(
    result: &ActionResult,
    output_blobs: &HashMap<String, Vec<u8>>,
    staged_output_files: &HashMap<String, PathBuf>,
    mapping: &PathMapping,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    pipelined_emitted: Option<&EmittedPipelinedMetadata>,
    stream_stdio: bool,
    emit_stubs: bool,
    is_proc_macro_crate: bool,
    reject_manifest_path_env_dep: bool,
    reject_canonical_src_path_leak: bool,
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
) -> Result<WrapOutput, MaterializeError>;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_remote_success(
    cas_client: &CasServiceClient<CoordinatorChannel>,
    result: &ActionResult,
    inline_blobs: &[InlineBlob],
    mapping: &PathMapping,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    omit_stub_eligible: bool,
    is_proc_macro_crate: bool,
    reject_manifest_path_env_dep: bool,
    reject_canonical_src_path_leak: bool,
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
) -> Result<WrapOutput, MaterializeError>;

pub(crate) enum FinalizeRemoteOutcome {
    Completed(WrapOutput),
    RetryWithoutTreeBundles,
    Fallback {
        missing_native_libs: Vec<String>,
        missing_env_keys: Vec<String>,
        manifest_env_key: Option<&'static str>,
        disable_shardable_fallback: bool,
        canonical_src_path_leak: bool,
        reason: Option<String>,
        user_notice: Option<String>,
    },
}

// Synchronous `fn` (verbatim wrap.rs:5343-5665 — NOT async!)
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_finalize_remote(
    remote_res: anyhow::Result<RemoteDaemonOutcome>,
    mapping: &PathMapping,
    manifest_dir: Option<&Path>,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    dag_native_libs: &[NativeLibSpec],
    pipelined_emitted: Option<&EmittedPipelinedMetadata>,
    stream_stdio: bool,
    emit_stubs: bool,
    is_proc_macro_crate: bool,
    is_test_crate: bool,
    reject_manifest_path_env_dep: bool,
    reject_canonical_src_path_leak: bool,
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
    has_shadow_tainted_inputs: bool,
    shadow_so_to_macos: &HashMap<String, String>,
    shadow_worker_host: Option<&str>,
    trace: Option<&mut TraceSession>,
) -> FinalizeRemoteOutcome;
```

### Steps
1. Add `pub(crate) mod remote_exec;` to `src/client/mod.rs`.
2. Create `src/client/remote_exec.rs` and move verbatim from `src/client/wrap.rs`:
   - Deduplicate `connect_coordinator_channel` from `run_status` (`L4347–4359`) and `try_remote_execute` (`L8036–8048`).
   - `upload_missing_blobs` (`L8773–8833`), `download_verified_blob` (`L8835–8961`), `find_missing_stubs_direct` (`L7860–7877`), `record_emitted_rmeta_pairs` (`L4440–4483`), `EmittedPipelinedMetadata` (`L5113–5118`), `strip_emitted_metadata_json_line` (`L5120–5135`), `handle_pipelined_metadata` (`L5160–5259`), `materialize_remote_outputs` (`L9096–9468`), `finalize_remote_success` (`L9470–9545`), `FinalizeRemoteOutcome` (`L5318–5330`), `try_finalize_remote` (`L5342–5665`).
3. Update `src/client/wrap.rs`:
   - Call `connect_coordinator_channel(config, Duration::from_secs(5))` in `run_status` and `connect_coordinator_channel(config, Duration::from_secs(2))` in `try_remote_execute`.
   - Import from `crate::client::remote_exec` ONLY the items still called directly in `wrap.rs` (`EmittedPipelinedMetadata`, `FinalizeRemoteOutcome`, `connect_coordinator_channel`, `finalize_remote_success`, `find_missing_stubs_direct`, `handle_pipelined_metadata`, `record_emitted_rmeta_pairs`, `try_finalize_remote`, `upload_missing_blobs` — do **NOT** import `download_verified_blob` in `wrap.rs`).
   - Remove from top-level `wrap.rs` (zero remaining non-test uses in `wrap.rs`):
     - From `wrap_common`: `validate_output_rel_path`, `maybe_codesign_staged_macho`, `copy_staged_to_dest_atomic`.
     - Zero-test-use imports: `BlobChunk`, `Code`, `CasStore`, `decode_inline_blob`, `decompress_chunk`, `encode_blob_chunks`, `PipelinedMetadataDelivery`, `find_manifest_path_env_dep`, `InlineBlob`, `MAX_INLINE_OUTPUT_TOTAL_BYTES`, `is_stub_eligible_output`, `CoordinatorChannel`, `CoordinatorClientTransport`.
     - Move to `#[cfg(test)] mod tests`: `materialize_remote_outputs`, `strip_emitted_metadata_json_line`, `HTTP2_CONN_WINDOW_BYTES`, `HTTP2_STREAM_WINDOW_BYTES`, `ActionResult`, `DownloadBlobRequest`, `RemoteDaemonOutcome`, `StubArtifactKind`, `StubMetadata`, `rewrite_dep_info_and_verify_env`, `write_stub_atomic`.
   - Keep `MaterializeError`, `stderr_indicates_crate_svh_mismatch`, `CasServiceClient`, `FindMissingBlobsRequest`, `GetActionResultRequest`, `execute_event`, `upload_missing_blobs`, `find_missing_stubs_direct`, `finalize_remote_success` in top-level `wrap.rs` until Phase `14b1.4`.

### Tests
- Existing `client::wrap::tests` compile and pass unchanged.

### Done When
- On `big-server-vm` under local + remote `flock`:
  - `cargo test --lib -- client::wrap::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` — 0 warnings.
- **Commit:** `refactor(m14b1): extract Coordinator channel, CAS transfer, and output materialization into client::remote_exec`

---

## Phase `14b1.4`: Move Canonical Layout, Arg Finalization & Direct `try_remote_execute` into `src/client/remote_exec.rs` + Full Verification

- **Goal:** Complete `src/client/remote_exec.rs` by moving canonical workspace layout, arg finalization, and the direct-mode `try_remote_execute` implementation out of `src/client/wrap.rs`, cleaning up all remaining imports, and verifying the full workspace test suite.
- **Edit:**
  - `src/client/remote_exec.rs`
  - `src/client/wrap.rs`

### Contracts & Verbatim Signatures (`src/client/remote_exec.rs`)
```rust
pub(crate) fn workspace_relative_subdir(
    manifest_dir: Option<&Path>,
    input_rs_is_relative: bool,
    client_src_root: &Path,
    cwd: &Path,
) -> Option<String>;

pub(crate) fn canonical_manifest_dir_for_ws_rel(ws_rel: Option<&str>) -> Option<String>;

pub(crate) fn portable_canonical_remap_args(
    manifest_dir: Option<&Path>,
    input_rs_is_relative: bool,
    is_workspace_crate: bool,
    client_src_root: &Path,
    cwd: &Path,
    use_ws_layout: bool,
    has_canonical_out_dir: bool,
) -> Vec<String>;

pub(crate) fn finalize_remote_normalized_args(
    mut normalized_args: Vec<String>,
    input_rs_arg_idx: usize,
    rel_rs_canonical: &str,
    ws_layout_rel: Option<&str>,
    remap_args: &[String],
    extra_dep_args: &[String],
    force_darwin_packed_split_debuginfo: bool,
) -> Vec<String>;

pub(crate) enum RemoteExecuteOutcome {
    Completed(WrapOutput),
    MissingStubs(Vec<(String, PathBuf)>),
    Fallback {
        disable_shardable_fallback: bool,
        reason: Option<String>,
    },
}

pub(crate) struct DirectManifestEnvCtx<'a> {
    pub(crate) real_manifest_mount_eligible: bool,
    pub(crate) real_manifest_mount_any_crate_eligible: bool,
    pub(crate) proactive_manifest_env_key: Option<&'static str>,
    pub(crate) out_dir_env: Option<&'a Path>,
    pub(crate) input_rs_abs: &'a Path,
    pub(crate) direct_extern_crates: &'a [&'a str],
    pub(crate) base_normalized_args: &'a [String],
    pub(crate) input_rs_arg_idx: usize,
    pub(crate) rel_rs_canonical: &'a str,
    pub(crate) extra_dep_args: &'a [String],
    pub(crate) input_rs_is_relative: bool,
    pub(crate) is_workspace_crate: bool,
    pub(crate) has_user_src_remap: bool,
    pub(crate) force_darwin_packed_split_debuginfo: bool,
    pub(crate) clippy_env_options: Option<ClippyEnvOptions<'a>>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn try_remote_execute(
    config: &Config,
    mut req: ExecuteRequest,
    blobs: &mut HashMap<String, Vec<u8>>,
    stub_input_paths: &HashMap<String, PathBuf>,
    emit_stubs: bool,
    is_remote_link: bool,
    is_proc_macro_crate: bool,
    is_test_crate: bool,
    debuginfo_enabled: bool,
    manifest_env_ctx: &DirectManifestEnvCtx<'_>,
    external_search_dirs: &[PathBuf],
    external_framework_search_dirs: &[PathBuf],
    in_target_native_dirs: &[SearchDir],
    proactive_libs: &[ExternalLibRequest],
    needs_external_sysroot: bool,
    min_macos_version: Option<&str>,
    dag_native_libs: &[NativeLibSpec],
    mapping: &mut PathMapping,
    manifest_dir: Option<&Path>,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
    has_shadow_tainted_inputs: bool,
) -> anyhow::Result<RemoteExecuteOutcome>;
```

### Steps
1. Move verbatim from `src/client/wrap.rs` into `src/client/remote_exec.rs`:
   - `workspace_relative_subdir` (`L6340–6379`), `canonical_manifest_dir_for_ws_rel` (`L6381–6387`), `portable_canonical_remap_args` (`L6406–6455`), private `is_split_debuginfo_codegen_kv` (`L6457–6463`), private `ensure_darwin_packed_split_debuginfo` (`L6465–6501`), `finalize_remote_normalized_args` (`L6512–6540`).
   - `RemoteExecuteOutcome` (`L7851–7858`), `DirectManifestEnvCtx<'a>` (`L7924–7940`, all 15 fields `pub(crate)`), private `apply_direct_layout_and_env` (`L7942–8005`, keeping `#[allow(clippy::too_many_arguments)]`), and `try_remote_execute` (`L8007–8771`).
2. Clean up `src/client/wrap.rs` imports:
   - Import `workspace_relative_subdir`, `canonical_manifest_dir_for_ws_rel`, `portable_canonical_remap_args`, `finalize_remote_normalized_args`, `RemoteExecuteOutcome`, `DirectManifestEnvCtx`, and `try_remote_execute` from `crate::client::remote_exec`.
   - Remove from top-level `wrap.rs` (zero remaining non-test uses): `MaterializeError`, `stderr_indicates_crate_svh_mismatch`, `should_prepare_base_sysroot`, `select_remote_link_mode`, `merge_reactive_lib_requests`, `insert_sysroot_bundle_blobs`, `build_augmented_sysroot_direct`, `upload_missing_blobs`, `find_missing_stubs_direct`, `finalize_remote_success`, `compute_action_key`, `append_in_target_native_so_stubs_sync`, `BaseSysrootCacheData`, `ElfStubCache`, `SysrootFlavor`, `build_client_base_sysroot_with_data`, `CasServiceClient`, `FindMissingBlobsRequest`, `GetActionResultRequest`, `execute_event`, `SearchDir`, `ExternalLibRequest`.
   - Import inside `#[cfg(test)] mod tests` the removed items still needed by `wrap::tests`: `MaterializeError`, `stderr_indicates_crate_svh_mismatch`, `should_prepare_base_sysroot`, `select_remote_link_mode`, `merge_reactive_lib_requests`, `upload_missing_blobs`, `finalize_remote_success`, `SearchDir`, `ExternalLibRequest`, `SysrootFlavor`, `CasServiceClient`, `FindMissingBlobsRequest`, `GetActionResultRequest`, `execute_event`.
   - **KEEP** in top-level `wrap.rs`: `extract_missing_compile_env_keys`, `should_fallback_on_compile_error`, `rewrite_stderr`, `verify_env_dep_lines`, `find_manifest_path_env_dep_in_lines`, `read_stub_file`, `Component`, `Stdio`, and trait imports (`AsyncBufReadExt`, `AsyncReadExt`, `Context`, `ExitStatusExt`, `IsTerminal`, `PermissionsExt`, `Write`) — all still live in `try_client_assembler_sharding` / `run_wrap_traced`.
3. Verify zero circular imports, zero dead code warnings, and zero behavioral regressions across the full `--lib` suite and representative E2E suites.

### Tests
- All existing `client::wrap::tests` + full `--lib` suite + `m14a_remote_clippy_e2e` + `m13b2_darwin_macho_linking_e2e` + `m13d_macos_polish_and_dsym_e2e` pass unchanged.

### Done When
- On `big-server-vm` under local + remote `flock`:
  - `cargo test --lib -- --test-threads=8 --skip codegen_plugin_builds_embedded_source_on_local_nightly_if_present` — all passed.
  - `cargo test --test m14a_remote_clippy_e2e --test m13b2_darwin_macho_linking_e2e --test m13d_macos_polish_and_dsym_e2e` — all passed.
  - `cargo clippy --all-targets -- -D warnings` — 0 warnings.
- **Commit:** `refactor(m14b1): move canonical layout and direct try_remote_execute into client::remote_exec`
