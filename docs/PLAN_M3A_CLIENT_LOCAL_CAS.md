# Plan: Milestone 3a — Shared Client Local CAS, Daemon Singleflight & CoW Reflink Materialization

This plan implements Milestone 3a of `docs/DESIGN_THIN_TARGET_AND_COMPAT.md`: adding a single-owner persistent LRU `CasStore` (`CasKeyMode::DigestAndExec`, `10 GiB` default) inside the client daemon keyed by resolved daemon socket identity (`cas-<16hex>` / `overlays-<16hex>` on the same filesystem), wiring singleflight download deduplication (`Arc<PinGuard>` watch broadcast, `Duration::ZERO` grace) and UDS connection-scoped `PinGuard` leases (`EnsureCasBlobs`, `HydrateStubs`, `ExecuteRemote`, and `DaemonInfo`), and upgrading output/stub materialization to CoW reflink (`FICLONE` on Linux, `clonefile` on macOS) with streaming copy fallback and strict macOS `chmod` → `codesign` → `set_times` → atomic `rename` ordering without ever mutating, renaming, or unlinking pinned CAS blobs.

## Prerequisites

- Base branch: `main` at `c76725a` or later (Milestones 1 & 2 merged).
- Toolchain: stable `rustc` / `cargo` on Linux x86_64 (and compiles cleanly on macOS via `#[cfg(target_os = "macos")]`).
- Work in a git worktree under `.claude/worktrees/<name>` on a dedicated branch; never edit the primary checkout directly.

## Read first

- `docs/DESIGN_THIN_TARGET_AND_COMPAT.md` §2.2D, §3 (M3a row), §5 (Milestone 3a).
- `src/cas.rs` lines 15–100, 157–271, 273–470, 708–799, 915–1030 (`CasKeyMode`, `CasBlobKey`, `PinGuard`, `CasWriter`, `CasStore::open`, `pin_with_size`, `begin_write`, `evict_to_bytes_locked`).
- `src/config.rs` lines 85–190, 825–850, 1525–1545, 1650–1835 (`ClientConfig`, `SHARDC_CLIENT_LOCAL_AC_MAX_BYTES`, `resolved_data_dir`, `daemon_socket_path_readonly_with_env`, `resolved_daemon_socket`).
- `src/client/wrap_common.rs` lines 385–500 (`maybe_codesign_staged_macho`, `copy_staged_to_dest_atomic`).
- `src/stub.rs` lines 85–100, 250–398 (`normalized_parent`, `copy_staged_file_to_stub`, `hydrate_stub_from_file`).
- `src/client/remote_exec.rs` lines 468–745, 844–1085 (`materialize_remote_outputs`, `finalize_remote_success`, `try_finalize_remote`).
- `src/client/daemon.rs` lines 425–640 (`DaemonRequest`), 715–970 (`RemoteDaemonOutcomeWire`, `DaemonResponse`, `DaemonInfo`), 1070–1105 (`RemoteDaemonOutcome`), 2230–2295 (`SharedStagedTracker`, `StagedFilesGuard`), 4880–5135 (`run_daemon_with_shutdown`), 5535–5895 (`ExecuteRemote` & `HydrateStubs` handlers), 6495–6575 (`GetInfo`), 7580–7605 (`RemotePipelineOutcome`), 7905–7950 (`download_outputs_with_transport_retry`), 8040–8175, 8420–8540, 9505–9585, 11515–12050 (`decode_presigned_zstd_stream`, `stream_presigned_zstd_response_to_blocking`, `download_outputs_for_pipeline`, `download_action_outputs_staged`, `hydrate_targets_from_staged_file`, `hydrate_targets_via_cas`), 12590–12700 (`connect_or_spawn`), 13115–13165 (`execute_remote_streaming`), 15211, 15337, 15537, 16642 (test `DaemonState` constructors).
- `src/client/daemon_cli.rs` lines 215–250, `src/client/doctor/fix.rs` lines 830–865.
- `tests/m7c1_streaming_cas_e2e.rs` lines 880–978, 1250–1360; `tests/m7c2_live_upload_relay_e2e.rs` lines 1170–1365; `tests/m7c3_direct_lan_fetch_e2e.rs` lines 1308–1580.

## What it is, and what it is not

- **What works when done:**
  - Each client daemon owns a persistent `CasStore` at `<resolved_data_dir>/client/cas-<16hex>` (`10 GiB` default, configurable via `client.local_cas_max_bytes` / `SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES`, `0` disables) using `CasKeyMode::DigestAndExec` (`0o444`/`0o555`), shared across all worktrees using the default account socket and strictly 1:1 isolated for explicit custom sockets.
  - `DaemonInfo` reports the daemon's active `client_cas_key`, `client_cas_dir`, `overlays_dir`, `client_cas_blobs`, and `client_cas_bytes` (preventing `SHARDC_AUTH_TOKEN`-stripping key drift in child processes).
  - `DaemonRequest::EnsureCasBlobs` / `DaemonClient::ensure_cas_blobs` downloads & pins arbitrary `(digest, size_bytes, is_executable)` blobs into the daemon's `CasStore` with singleflight deduplication and UDS connection-scoped `PinGuard` leases (`UdsClaimGuard`), serving 100% local CAS hits without connecting to the coordinator, ready for M3b overlays and M4 thin-binary exec-stubs.
  - `HydrateStubs` and `ExecuteRemote` check and populate the daemon's `CasStore` before hitting coordinator/presigned/direct CAS, deduplicate concurrent in-flight downloads per `(coordinator_url, digest, is_executable)`, and never mutate, rename, track in `SharedStagedTracker`, or unlink pinned CAS blobs.
  - Materializing outputs and hydrating stubs from pinned CAS blobs uses CoW reflink (`FICLONE` on Linux, `clonefile` on macOS) with streaming copy fallback onto private temp files, always applying `chmod` → `maybe_codesign_staged_macho` → optional `set_times` → atomic `rename`.
  - Non-daemon paths (`--no-daemon`, `hydrate_stubs_direct`) never call `CasStore::open()`.
- **What is out of scope:**
  - Generalized `LocalInvocationOverlay` for local `rustc`/`clippy`/`rustdoc`/`build.rs` (Milestone 3b, built on M3a's compiled `EnsureCasBlobs` + `overlays_dir`).
  - Lazy thin-binary stubs (`SHARDC_EXEC_STUB_V1` / `shardc-exec-stub`) (Milestone 4).
  - C/C++ `GetCObject` / `ExecuteCRemote` CAS caching (left on existing ephemeral staging so `cc_wrap.rs` is untouched).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| D1 | Client CAS directory is `<resolved_data_dir>/client/cas-<16hex>` and sibling overlays directory is `<resolved_data_dir>/client/overlays-<16hex>` (same filesystem as CAS, never `/tmp`, created at daemon startup via `create_dir_all`). Inside the daemon, compare `lexical_normalize(actual_socket)` against `lexical_normalize(default_daemon_socket_for_transport(&transport))`: if equal -> `key = &transport.fingerprint()[..16]`; if custom -> `key = &blake3::hash(normalized_socket.as_os_str().as_bytes()).to_hex()[..16]`. |
| D2 | Default `client.local_cas_max_bytes = 10 GiB` (`10 * 1024 * 1024 * 1024`), overridden by `SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES`, forwarded across `DaemonClient::connect_or_spawn`. `0` disables client CAS (`local_cas = None`, `client_cas_dir = None`). |
| D3 | Never pass an existing CAS `.r` blob path into `CasStore::put_verified_file` to create `.x` (because `put_verified_file` hardlinks `nlink == 1` and `chmod`s it, mutating `.r`!). Always stream cross-exec copies through `CasStore::begin_write` + `commit_and_pin` (separate inode, verified BLAKE3). |
| D4 | Use `CLIENT_CAS_PIN_GRACE = Duration::ZERO` on all client CAS `pin_with_size` / `commit_and_pin` calls so LRU eviction responds immediately once `PinGuard` drops (no 30s grace masking broken pins or inflating disk usage). Eliminate any singleflight handover TOCTOU window by broadcasting `Result<Arc<PinGuard>, SingleflightDownloadErr>` over the `watch` channel so the blob remains actively pinned (`pin_count >= 1`) until all woken followers acquire their own `PinGuard` and drop the receiver. |
| D5 | Keep `staged_output_files: HashMap<String, PathBuf>` in `RemoteDaemonOutcomeWire::Completed` / `RemoteDaemonOutcome::Completed` and add `#[serde(default)] cas_pinned_digests: HashSet<String>` (plus `Vec<PinGuard>` on `RemotePipelineOutcome::Completed` held on the UDS connection until `wait_for_uds_eof`). Pinned CAS paths NEVER enter `SharedStagedTracker`, NEVER enter the in-place `chmod`/`codesign`/`rename` branch, and are NEVER unlinked; they always materialize via `reflink_or_copy_to_dest_atomic`. |
| D6 | CoW reflink materialization (`src/client/materialize.rs`) uses Linux `FICLONE` (`0x4004_9409`) and macOS `clonefile(src, dst, CLONE_NOFOLLOW = 0x0001)` (where `dst` must not pre-exist), normalizing empty `dest.parent()` to `"."`, and falling back cleanly to `NamedTempFile` + `io::copy`. Always apply `set_permissions(0o755 / 0o644)` BEFORE `maybe_codesign_staged_macho` (because `clonefile` inherits CAS `0o555`) and `set_times` AFTER `maybe_codesign_staged_macho`, then atomic `rename`/`persist`. |
| D7 | Singleflight download map in `DaemonState` is keyed by `(coordinator_url, digest, is_executable)` and spawns the network fetch into a detached `tokio::spawn` task (immune to leader UDS disconnect cancellation). `SingleflightDownloadErr` preserves `tonic::Status` (`Status { code, message }`) so `maybe_emit_trial_notice` / `parse_trial_limit_notice` downcasting continues to work. Presigned HTTP downloads reuse `stream_presigned_zstd_response_to_blocking` + `decode_presigned_zstd_stream` via a thin `CasIoWriter(CasWriter)` adapter. |

## Versions

No new crate dependencies are added (`libc = "0.2.191"`, `tempfile`, `uuid`, and `zstd` are already direct dependencies).

## Phase dependency graph

```
Phase 1 (Config + CasStore PinGuard helpers + CoW reflink materializer)
   │
   ▼
Phase 2 (Daemon CasStore + singleflight + EnsureCasBlobs + HydrateStubs + DaemonInfo)
   │
   ▼
Phase 3 (ExecuteRemote CAS pinning + materialize_remote_outputs + E2E tests)
```

- All 3 phases run strictly sequentially because Phase 2 builds on Phase 1's config/reflink/PinGuard APIs and Phase 3 builds on Phase 2's daemon `local_cas` + singleflight download engine.

---

## Phase 1: Config, `PinGuard` path helpers, and CoW reflink materializer

**Goal:** Add `client.local_cas_max_bytes` config/path/key helpers, `PinGuard::key()`/`path()`, and the safe non-mutating CoW reflink materializer (`FICLONE`/`clonefile` + `chmod` → `codesign` → `set_times` → atomic rename) wired into `wrap_common.rs` and `stub.rs`.

**Edit:**
- `src/cas.rs`
- `src/config.rs`
- `src/client/mod.rs`
- `src/client/materialize.rs` *(new file)*
- `src/client/wrap_common.rs`
- `src/stub.rs`

**Contracts:**

In `src/cas.rs` (`impl PinGuard`):
```rust
impl PinGuard {
    pub fn key(&self) -> &CasBlobKey {
        &self.key
    }

    pub fn path(&self) -> Result<PathBuf, CasError> {
        self.store.blob_path(&self.key)
    }
}
```

In `src/config.rs`:
```rust
pub const DEFAULT_CLIENT_LOCAL_CAS_MAX_BYTES: u64 = 10 * 1024 * 1024 * 1024; // 10 GiB
```
Add `pub local_cas_max_bytes: u64` to `ClientConfig` (defaulting to `DEFAULT_CLIENT_LOCAL_CAS_MAX_BYTES`; parsed from `SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES` via `parse_env_int::<u64>`).
Add path/key helpers on `impl Config`:
```rust
pub fn default_daemon_socket_for_transport_with_env(
    transport: &crate::transport::CoordinatorClientTransport,
    xdg_runtime_dir: Option<&Path>,
    tmp_base: &Path,
) -> PathBuf;

pub fn default_daemon_socket_for_transport(
    transport: &crate::transport::CoordinatorClientTransport,
) -> PathBuf {
    let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    Self::default_daemon_socket_for_transport_with_env(
        transport,
        xdg_runtime_dir.as_deref(),
        Path::new("/tmp"),
    )
}

/// Returns the 16-hex CAS/overlay scope key for a daemon listening at `actual_socket`:
/// - If `lexical_normalize(actual_socket) == lexical_normalize(default_daemon_socket_for_transport(transport))`:
///   returns `&transport.fingerprint()[..16]` (shared across all worktrees of this account/transport).
/// - Otherwise (explicit custom socket):
///   returns the first 16 hex chars of BLAKE3 over `lexical_normalize(actual_socket)` raw Unix OS bytes
///   (`std::os::unix::ffi::OsStrExt::as_bytes()`, strict 1:1 daemon <-> CasStore isolation).
pub fn resolved_client_cas_key(
    actual_socket: &Path,
    transport: &crate::transport::CoordinatorClientTransport,
) -> String;

pub fn client_cas_dir_for_key(&self, key: &str) -> PathBuf {
    self.resolved_data_dir()
        .join("client")
        .join(format!("cas-{key}"))
}

pub fn client_overlays_dir_for_key(&self, key: &str) -> PathBuf {
    self.resolved_data_dir()
        .join("client")
        .join(format!("overlays-{key}"))
}
```
Refactor `Config::daemon_socket_path_readonly_with_env` (`src/config.rs:1753–1782`) so its default-socket path calculation delegates directly to `Config::default_daemon_socket_for_transport_with_env(&transport, xdg_runtime_dir, tmp_base)` (preserving `daemon_socket_path_readonly_does_not_create_dirs` and guaranteeing zero drift between socket resolution and CAS key calculation!). Use `crate::client::classify::lexical_normalize` inside `resolved_client_cas_key`.

In `src/client/materialize.rs` (exported via `pub(crate) mod materialize;` in `src/client/mod.rs`):
```rust
/// Materializes `src_path` to `dest` atomically WITHOUT ever mutating, renaming,
/// `chmod`ing, `codesign`ing, or unlinking `src_path` (safe for read-only `0o444`/`0o555`
/// daemon-pinned CAS blobs).
///
/// Order of operations on the private temp copy in normalized `dest.parent()` (using `"."`
/// when `dest.parent()` is empty, e.g. bare relative filenames):
/// 1. CoW reflink (`FICLONE` on Linux, `clonefile(..., CLONE_NOFOLLOW)` on macOS)
///    with transparent fallback to `NamedTempFile` + `std::io::copy`.
/// 2. `set_permissions(0o755 if is_executable else 0o644)` BEFORE `codesign`
///    (required on macOS because `clonefile` copies `0o555` read-only CAS permissions).
/// 3. `crate::client::wrap_common::maybe_codesign_staged_macho(&tmp_path, is_executable)?`.
/// 4. Optional `set_times(FileTimes::new().set_modified(mtime))` AFTER `codesign`.
/// 5. Atomic `rename`/`persist` to `dest`.
///
/// Returns `Ok(true)` if CoW reflink succeeded, `Ok(false)` if streaming copy fallback was used.
pub(crate) fn reflink_or_copy_to_dest_atomic(
    src_path: &Path,
    dest: &Path,
    is_executable: bool,
    preserve_mtime: Option<std::time::SystemTime>,
) -> anyhow::Result<bool>;
```

**Delicate logic (`src/client/materialize.rs`):**
1. **Normalized parent directory:**
   `let dest_parent = dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));`
   (matching `src/stub.rs:89–93`, so bare relative paths like `Path::new("foo.rlib")` work cleanly).
2. **Linux (`#[cfg(target_os = "linux")]`):**
   - `const FICLONE: libc::Ioctl = 0x4004_9409u32 as libc::Ioctl;`
   - Open `let mut src = fs::File::open(src_path)?;`, create `let mut tmp = tempfile::NamedTempFile::new_in(dest_parent)?;`.
   - Call `let rc = unsafe { libc::ioctl(tmp.as_file().as_raw_fd(), FICLONE, src.as_raw_fd()) };`.
   - If `rc == 0`, `used_reflink = true`.
   - Else check `let err = io::Error::last_os_error();`: if `matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EXDEV | libc::EINVAL | libc::ENOTTY | libc::ENOSYS | libc::ETXTBSY | libc::EPERM | libc::EACCES))`, fall back to `std::io::copy(&mut src, &mut tmp)?; tmp.as_file().flush()?; used_reflink = false;` — otherwise return `Err(err.into())`.
   - Set permissions (`0o755`/`0o644`) on `tmp.as_file()`, convert `let tmp_path = tmp.into_temp_path();`, call `maybe_codesign_staged_macho(&tmp_path, is_executable)?`, if `let Some(mtime) = preserve_mtime` open `&tmp_path` (`fs::OpenOptions::new().write(true).open(&tmp_path)?`) and call `set_times(fs::FileTimes::new().set_modified(mtime))?`, then `tmp_path.persist(dest).map_err(|e| e.error)?`. Return `Ok(used_reflink)`.
3. **macOS (`#[cfg(target_os = "macos")]`):**
   - Declare `unsafe extern "C" { fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int; }` and `const CLONE_NOFOLLOW: u32 = 0x0001;`.
   - Generate a unique non-existent sibling temp path in `dest_parent`: `dest_parent.join(format!(".shardc-reflink-{}-{}", std::process::id(), uuid::Uuid::new_v4().simple()))`.
   - Convert `src_path` and `tmp_path` to `CString` via `OsStrExt::as_bytes()`; call `clonefile(src_c.as_ptr(), tmp_c.as_ptr(), CLONE_NOFOLLOW)`.
   - If `rc == 0`:
     - Immediately arm a `#[cfg(target_os = "macos")]`-scoped RAII `UnlinkOnDrop(Some(tmp_path.clone()))` (only AFTER `clonefile` created `tmp_path`, so `EEXIST` can never unlink a pre-existing file, and scoping under `#[cfg(target_os = "macos")]` avoids Linux `dead_code` warnings!).
     - `fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?` (MUST precede `codesign`!).
     - `maybe_codesign_staged_macho(&tmp_path, is_executable)?`.
     - If `let Some(mtime) = preserve_mtime`, `fs::OpenOptions::new().write(true).open(&tmp_path)?.set_times(fs::FileTimes::new().set_modified(mtime))?`.
     - `fs::rename(&tmp_path, dest)?`, disarm `UnlinkOnDrop`, return `Ok(true)`.
   - If `rc != 0`:
     - `let err = io::Error::last_os_error();`
     - If `matches!(err.raw_os_error(), Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::EXDEV | libc::ENOSYS | libc::EINVAL | libc::EPERM | libc::EACCES | libc::EEXIST))`, fall through to `streaming_copy_to_dest_atomic(src_path, dest, dest_parent, is_executable, preserve_mtime)` and return `Ok(false)`.
     - Else return `Err(err.into())` (propagating `ENOENT`, `ENOSPC`, etc.).
4. **Shared streaming fallback helper (`#[cfg(not(target_os = "linux"))] fn streaming_copy_to_dest_atomic(...)`):** gated with `#[cfg(not(target_os = "linux"))]` so Linux builds emit zero `dead_code` warnings.

**Steps:**
1. In `src/cas.rs`: add `PinGuard::key(&self)` and `PinGuard::path(&self)` and unit test `cas_pin_guard_exposes_key_and_path` verifying `pin.path()` matches `store.blob_path(pin.key())`.
2. In `src/config.rs`:
   - Add `DEFAULT_CLIENT_LOCAL_CAS_MAX_BYTES`, `ClientConfig.local_cas_max_bytes`, `SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES` env parsing, `default_daemon_socket_for_transport_with_env`, `default_daemon_socket_for_transport`, `resolved_client_cas_key`, `client_cas_dir_for_key`, `client_overlays_dir_for_key`, and refactor `daemon_socket_path_readonly_with_env` to call `default_daemon_socket_for_transport_with_env`.
   - Add unit tests in `src/config.rs`:
     - `client_local_cas_defaults_toml_and_env_overrides` (default 10 GiB, TOML override, `SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES=0` disabling, non-zero env override).
     - `resolved_client_cas_key_shares_default_socket_and_isolates_custom_sockets` (verifies default socket -> `transport.fingerprint()[..16]`, different auth token -> different key, explicit custom sockets -> distinct 16-hex hashes distinct from default).
3. Create `src/client/materialize.rs` and declare `pub(crate) mod materialize;` in `src/client/mod.rs`.
   - Add unit tests in `src/client/materialize.rs`:
     - `reflink_or_copy_preserves_readonly_source_inode_and_sets_dest_mode_and_mtime` (source file is `0o444` or `0o555`; after materializing, source permissions/mtime/inode/contents are untouched, dest has `0o644`/`0o755` and exact preserved `mtime` and distinct inode from source!).
     - `reflink_or_copy_overwrites_existing_dest_atomically` (replaces existing file atomically with no leftover temp files in `dest_parent`).
4. In `src/client/wrap_common.rs`: delegate `copy_staged_to_dest_atomic` to `crate::client::materialize::reflink_or_copy_to_dest_atomic(staged_path, dest, is_executable, None)?;` (still keeping `if unlink_staged { let _ = fs::remove_file(staged_path); }` afterwards for non-CAS callers).
5. In `src/stub.rs`:
   - Update `copy_staged_file_to_stub(staged_path, stub_path, is_executable: bool, orig_mtime)` to call `crate::client::materialize::reflink_or_copy_to_dest_atomic(staged_path, stub_path, is_executable, Some(orig_mtime))?;` (which ensures `chmod` -> `maybe_codesign_staged_macho` -> `set_times` -> atomic `rename` without touching `staged_path`, and update `hydrate_stub_from_file` lines 386 & 392 to pass `expected.is_executable` instead of `mode`).

**Tests:**
- `cas::tests::cas_pin_guard_exposes_key_and_path`
- `config::tests::client_local_cas_defaults_toml_and_env_overrides`
- `config::tests::resolved_client_cas_key_shares_default_socket_and_isolates_custom_sockets`
- `client::materialize::tests::reflink_or_copy_preserves_readonly_source_inode_and_sets_dest_mode_and_mtime`
- `client::materialize::tests::reflink_or_copy_overwrites_existing_dest_atomically`
- Existing `stub::tests::*` and `config::tests::daemon_socket_path_readonly_does_not_create_dirs`

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- --test-threads=8 cas::tests config::tests client::materialize::tests stub::tests` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo check --all-targets` passes.

**Commit:** `feat(client-cas): add local CAS config/keys, PinGuard path, and CoW reflink materializer`

---

## Phase 2: Daemon single-owner `CasStore`, singleflight downloads, `EnsureCasBlobs`, `HydrateStubs` & `DaemonInfo`

**Goal:** Own a single persistent `CasStore` (`CasKeyMode::DigestAndExec`) inside `DaemonState` with zero-grace `Arc<PinGuard>` singleflight download deduplication, expose `EnsureCasBlobs` + `DaemonInfo` CAS/overlays metadata, forward `SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES` on daemon spawn, and wire `HydrateStubs` through the client CAS without unlinking CAS blobs.

**Edit:**
- `src/client/daemon.rs`
- `src/client/daemon_cli.rs`
- `src/client/doctor/fix.rs`
- `tests/m7c1_streaming_cas_e2e.rs` *(set `local_cas_max_bytes: 0` at `L884` so `BatchDownloadBlobs` fallback test stays green in Phase 2)*

**Contracts:**

In `src/client/daemon.rs`:
```rust
const CLIENT_CAS_PIN_GRACE: Duration = Duration::ZERO;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CasBlobRequest {
    pub digest: String,
    pub size_bytes: u64,
    pub is_executable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PinnedCasBlob {
    pub digest: String,
    pub is_executable: bool,
    pub path: PathBuf,
    pub size_bytes: u64,
}

#[derive(Debug)]
pub struct EnsureCasBlobsOutcome {
    pub pinned: Vec<PinnedCasBlob>,
    pub missing_digests: Vec<String>,
    pub overlays_dir: PathBuf,
    pub cas_enabled: bool,
    pub uds_claim_guard: Option<UdsClaimGuard>,
}
```
Add variants:
- `DaemonRequest::EnsureCasBlobs { coordinator_url: String, blobs: Vec<CasBlobRequest> }`
- `DaemonResponse::EnsureCasBlobsResult { pinned: Vec<PinnedCasBlob>, missing_digests: Vec<String>, overlays_dir: PathBuf, cas_enabled: bool }`

Add `#[serde(default)]` fields to `DaemonInfo`:
```rust
    #[serde(default)]
    pub client_cas_key: String,
    #[serde(default)]
    pub client_cas_dir: Option<PathBuf>,
    #[serde(default)]
    pub overlays_dir: PathBuf,
    #[serde(default)]
    pub client_cas_blobs: u64,
    #[serde(default)]
    pub client_cas_bytes: u64,
```
And on `DaemonClient`:
```rust
    pub async fn ensure_cas_blobs(
        &self,
        coordinator_url: &str,
        blobs: Vec<CasBlobRequest>,
    ) -> anyhow::Result<EnsureCasBlobsOutcome>;
```
And internal `'static`-friendly singleflight fetch contract in `src/client/daemon.rs` (consumed by Phase 2's `EnsureCasBlobs`/`HydrateStubs` with `direct_attempt: None` AND by Phase 3's `download_action_outputs_staged` `JoinSet::spawn` with cloned `cas_pool.next_client()` / `cas_pool.http_client.clone()` / `direct_attempt`):
```rust
struct LocalCasFetchResult {
    pin: PinGuard,
    path: PathBuf,
    fetched_from_network: bool,
}

#[allow(clippy::too_many_arguments)]
async fn fetch_or_pin_local_cas_blob(
    cas: Arc<CasStore>,
    in_flight: InFlightDownloadMap,
    cas_client: CasServiceClient<CoordinatorChannel>,
    http_client: reqwest::Client,
    coordinator_url: String,
    digest: String,
    expected_size: u64,
    is_executable: bool,
    presigned_url: Option<String>,
    direct_attempt: Option<(DirectCasPool, (String, String))>,
    preferred_zstd_level: u32,
) -> Result<LocalCasFetchResult, OutputDownloadError>;
```
*(Note: Unlike `hydrate_stubs`, `ensure_cas_blobs` MUST still send `DaemonRequest::EnsureCasBlobs` even when `blobs.is_empty()` so callers such as M3b can obtain `overlays_dir` and `cas_enabled` directly from the daemon; when `blobs.is_empty()`, the daemon skips `get_or_connect_cas_pool` and replies immediately with empty `pinned`/`missing_digests`.)*

**Delicate logic:**
1. **Single-owner `CasStore` startup in `run_daemon_with_shutdown` (`src/client/daemon.rs:5015–5095`):**
   - Compute `let client_cas_key = Config::resolved_client_cas_key(&socket_path, &transport);`.
   - Compute `let overlays_dir = config.client_overlays_dir_for_key(&client_cas_key);` and best-effort `let _ = std::fs::create_dir_all(&overlays_dir);` inside `spawn_blocking`.
   - If `config.client.local_cas_max_bytes > 0`:
     - `let cas_dir = config.client_cas_dir_for_key(&client_cas_key);`
     - Open via `CasStore::open(cas_dir.clone(), CasKeyMode::DigestAndExec, config.client.local_cas_max_bytes)` inside `spawn_blocking`. On `Ok(store)` set `(Some(store), Some(cas_dir))`; on `Err(err)` log `tracing::warn!` and set `(None, None)` (so `client_cas_dir` is `None` whenever `local_cas` is `None`!).
   - Else set `(None, None)`.
   - Store `local_cas: Option<Arc<CasStore>>`, `client_cas_key: String`, `client_cas_dir: Option<PathBuf>`, `overlays_dir: PathBuf`, and `in_flight_downloads: InFlightDownloadMap` on `DaemonState`.
   - In the 4 existing unit-test `DaemonState` constructors (`src/client/daemon.rs:15211, 15337, 15537, 16642`), initialize `local_cas: None`, `client_cas_key: "test".to_string()`, `client_cas_dir: None`, `overlays_dir: PathBuf::from("/tmp/shardc-test-overlays")`, `in_flight_downloads: Arc::new(std::sync::Mutex::new(HashMap::new()))`.
2. **Offline local-CAS fast-path helper (`try_pin_local_cas_blob_or_copy_exec`):**
   - Given `(cas: &Arc<CasStore>, digest: &str, expected_size: u64, is_executable: bool) -> Result<Option<(PinGuard, PathBuf)>, OutputDownloadError>`:
     - Fast path 1: `key = CasBlobKey::new(digest, is_executable)`. If `let Ok((guard, sz)) = cas.pin_with_size(&key, CLIENT_CAS_PIN_GRACE)`:
       - If `sz != expected_size`, return `Err(OutputDownloadError::Other(anyhow::anyhow!(...)))` (never attempt overwrite; verified immutable blob size mismatch is a hard error).
       - Return `Ok(Some((guard, guard.path()?)))`.
     - Fast path 2 (opposite exec bit already cached — D3): `other_key = CasBlobKey::new(digest, !is_executable)`. If `let Ok((other_guard, sz)) = cas.pin_with_size(&other_key, CLIENT_CAS_PIN_GRACE)`:
       - If `sz != expected_size`, return `Err(OutputDownloadError::Other(anyhow::anyhow!(...)))`.
       - Inside `spawn_blocking`: open `other_guard.path()?`, stream bytes into `cas.begin_write(digest.to_string(), is_executable)?` -> `writer.commit_and_pin(CLIENT_CAS_PIN_GRACE)` (NEVER calling `put_verified_file`, guaranteeing distinct inodes and `0o444`/`0o555` permissions!), drop `other_guard`, return `Ok(Some((guard, path)))`.
     - Else return `Ok(None)`.
3. **Singleflight download deduplication (`InFlightDownloadMap`) & `SingleflightDownloadErr`:**
   - Error enum (preserves `tonic::Status` for `maybe_emit_trial_notice` / `parse_trial_limit_notice`):
     ```rust
     #[derive(Debug, Clone)]
     enum SingleflightDownloadErr {
         NotFound(String),
         Transport { code: tonic::Code, message: String },
         Status { code: tonic::Code, message: String },
         Other(String),
     }
     ```
     Convert `OutputDownloadError` → `SingleflightDownloadErr` preserving `Transport(status)` and downcasting `Other(err)` via `err.chain().find_map(|c| c.downcast_ref::<tonic::Status>())` into `Status { code, message }`; convert back to `OutputDownloadError` reconstructing `tonic::Status::new(code, message)`.
   - Payload type: `watch::Receiver<Option<Result<Arc<PinGuard>, SingleflightDownloadErr>>>`.
   - Map key: `(String /* coordinator_url */, String /* digest */, bool /* is_executable */)`.
   - **Zero-TOCTOU detached singleflight flow:**
     1. Call `try_pin_local_cas_blob_or_copy_exec(&cas, &digest, expected_size, is_executable).await?` -> if `Some((pin, path))`, return `Ok(LocalCasFetchResult { pin, path, fetched_from_network: false })`.
     2. Lock `in_flight`:
        - If existing `rx` found: clone `rx`, drop lock, wait for `rx.changed()` until `rx.borrow().is_some()`.
          - If `Ok(arc_pin)`: while holding `arc_pin` (guaranteeing `pin_count >= 1`!), call `cas.pin_with_size(&key, CLIENT_CAS_PIN_GRACE)` to obtain our own `PinGuard`, verify size == `expected_size`, drop `arc_pin` and `rx`, return `Ok(LocalCasFetchResult { pin, path, fetched_from_network: false })`!
          - If `Err(e)`: convert to `OutputDownloadError` and return `Err(...)`.
        - If no existing entry: create `let (tx, rx) = watch::channel(None);`, insert `rx.clone()` into `in_flight`, move `tx` into a **detached `tokio::spawn`** task owning an RAII `InFlightDownloadGuard` (whose `Drop` removes the key from `in_flight` and broadcasts `Err(Other("download task aborted"))` if dropped before sending), and keep `rx` for the leader to await. Inside the spawned task:
          - Re-check `try_pin_local_cas_blob_or_copy_exec` (in case another task committed right before lock acquisition), else call `download_verified_blob_to_local_cas(...)` returning `PinGuard`.
          - Wrap in `Arc::new(pin_guard)`, remove key from `in_flight` under lock, broadcast `Ok(Arc::clone(&arc_pin))` on `tx`, and drop the task's copy (each awaiting caller's `rx` holds `Arc<PinGuard>` until it pins its own `PinGuard`!).
        - Leader awaits its own `rx` identically to followers (setting `fetched_from_network = true` when the leader initiated the download; log `fetched_from_network` via `tracing::debug!` in Phase 2's callers so `--lib` emits zero `dead_code` warnings!).
4. **Streaming directly into `CasWriter` (`download_verified_blob_to_local_cas`):**
   - Helper `struct CasIoWriter { writer: CasWriter, written: u64, expected_size: u64 }` implementing `std::io::Write` (enforcing `written <= expected_size` and delegating to `self.writer.write_chunk(buf)`).
   - **Presigned HTTP URL (when `Some(url)`):** reuse existing `stream_presigned_zstd_response_to_blocking` + `decode_presigned_zstd_stream` (NOT raw uncompressed chunks!) writing into `CasIoWriter`, verify `written == expected_size`, and commit via `writer.commit_and_pin(CLIENT_CAS_PIN_GRACE)`. On HTTP/decode error, log debug and fall back to direct/gRPC CAS.
   - **Direct LAN worker fetch / Coordinator gRPC CAS:** mirror `download_verified_blob_to_file_with_options` / `fetch_with_direct_fallback`, streaming zstd-decoded `BlobChunk`s through a bounded channel into a `spawn_blocking` task holding `CasWriter`, verifying `written == expected_size`, and committing via `writer.commit_and_pin(CLIENT_CAS_PIN_GRACE)`.
5. **Wiring `EnsureCasBlobs` & `HydrateStubs` (offline-capable local-CAS-first pass):**
   - **`DaemonRequest::EnsureCasBlobs { coordinator_url, blobs }`:**
     - Validate every digest via `CasStore::validate_digest` and reject conflicting `size_bytes` for duplicate digests in `blobs` (returning `DaemonResponse::Error { message }`).
     - If `state.local_cas.is_none()`, return `EnsureCasBlobsResult { pinned: vec![], missing_digests: vec![], overlays_dir: state.overlays_dir.clone(), cas_enabled: false }` immediately.
     - If `blobs.is_empty()`, return `EnsureCasBlobsResult { pinned: vec![], missing_digests: vec![], overlays_dir: state.overlays_dir.clone(), cas_enabled: true }` immediately (zero coordinator network connect!).
     - Deduplicate unique `(digest, is_executable)` pairs.
     - Run the entire fetch phase inside `tokio::select! { biased; () = wait_for_uds_eof(&mut read_half) => return Ok(()), res = ensure_fut => ... }`:
       1. **Pass 1 (offline local CAS):** call `try_pin_local_cas_blob_or_copy_exec` for each unique request. Any hit goes straight into `pinned` + `pin_guards` without connecting to the coordinator!
       2. **Pass 2 (only if misses exist):** connect `cas_pool = state.get_or_connect_cas_pool(&coordinator_url).await?`, call `cas_pool.fetch_presigned_download_urls(&miss_digests).await`, and fetch up to `MAX_CONCURRENT_CAS_TRANSFERS` concurrently via `fetch_or_pin_local_cas_blob`. Collect every `OutputDownloadError::NotFound(d)` into sorted/deduped `missing_digests` (still keeping all successfully pinned blobs!), call `state.invalidate_stale_digests(&coordinator_url, &missing_digests)` if non-empty, and on `OutputDownloadError::Transport(status)` call `state.evict_cas_pool(&coordinator_url, cas_pool.channel_gen).await` and return `DaemonResponse::Error`.
     - Write `DaemonResponse::EnsureCasBlobsResult { pinned, missing_digests, overlays_dir: state.overlays_dir.clone(), cas_enabled: true }`.
     - If `!pin_guards.is_empty()`, await `wait_for_uds_eof(&mut read_half).await` BEFORE returning and dropping `pin_guards`!
   - **`DaemonRequest::HydrateStubs { coordinator_url, targets }` (when `state.local_cas.is_some()`):**
     - Group targets by `digest` (validating digest and `size_bytes` consistency).
     - **Pass 1 (offline local CAS):** for each digest group, call `try_pin_local_cas_blob_or_copy_exec` (using `group[0].stub.is_executable`). On hit, hydrate all targets in the group via `hydrate_targets_from_pinned_file` (calling `hydrate_stub_from_file(..., consume_staged = false)` — NEVER unlinking `cas_path`!), then drop `PinGuard` and remove from `remaining`. If `remaining.is_empty()`, return `HydrateOutcome::Ok` WITHOUT even calling `get_or_connect_cas_pool`!
     - **Pass 2 (only if `remaining` is non-empty):** connect `cas_pool = state.get_or_connect_cas_pool(&coordinator_url).await?`, batch-fetch `presigned_urls` ONLY for remaining miss digests, fetch up to `MAX_CONCURRENT_CAS_TRANSFERS` concurrently via `fetch_or_pin_local_cas_blob`, hydrate each completed group via `hydrate_targets_from_pinned_file` (dropping `PinGuard` after group finishes), collect all `OutputDownloadError::NotFound(d)` into sorted/deduped `missing_digests` (continuing to hydrate all other groups!), invalidate stale digests, evict `cas_pool` on `Transport`, and return `HydrateOutcome::MissingBlobs { missing_digests }` if `!missing_digests.is_empty()` else `HydrateOutcome::Ok`.
     - Keep the existing `hydrate_targets_via_cas` path (`BatchDownloadBlobs` + `hydrate_targets_from_staged_file`) untouched when `state.local_cas.is_none()`.

**Steps:**
1. In `src/client/daemon.rs`:
   - Add `SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES` extraction & forwarding in `DaemonClient::connect_or_spawn` (`L12609, 12681`).
   - Add `CLIENT_CAS_PIN_GRACE = Duration::ZERO`, `CasBlobRequest`, `PinnedCasBlob`, `EnsureCasBlobsOutcome`, `DaemonRequest::EnsureCasBlobs`, `DaemonResponse::EnsureCasBlobsResult`, and the 5 `#[serde(default)]` fields on `DaemonInfo` (populated in `DaemonRequest::GetInfo` handler at `L6546` using `cas.stats()`).
   - Add `local_cas`, `client_cas_key`, `client_cas_dir`, `overlays_dir`, and `in_flight_downloads` to `DaemonState` (initializing in `run_daemon_with_shutdown` and the 4 test helpers at `L15211, 15337, 15537, 16642`).
   - Implement `try_pin_local_cas_blob_or_copy_exec`, `download_verified_blob_to_local_cas` (reusing `stream_presigned_zstd_response_to_blocking` + `decode_presigned_zstd_stream` with `CasIoWriter`), and `fetch_or_pin_local_cas_blob` (detached singleflight broadcasting `Arc<PinGuard>` + `SingleflightDownloadErr` preserving `tonic::Status`).
   - Implement `DaemonRequest::EnsureCasBlobs` handler (with `wait_for_uds_eof` cancellation + pin holding), `DaemonClient::ensure_cas_blobs`, and CAS-backed `DaemonRequest::HydrateStubs` (offline local-CAS-first + `hydrate_targets_from_pinned_file`).
   - Add unit tests in `src/client/daemon.rs`:
     - `local_cas_singleflight_deduplicates_concurrent_downloads_and_separates_exec_inodes` (fires 8 concurrent `fetch_or_pin_local_cas_blob` calls for the same digest -> verifies mock CAS `download_blob` called **1** time; then requests same digest with `is_executable = true` -> verifies **0** extra remote downloads AND distinct inode with `0o555` vs `0o444`!).
     - `local_cas_hydrate_stubs_reuses_cached_blob_without_unlinking_cas_file` (hydrates 2 stubs via `local_cas`, verifies CAS blob still exists with `0o444` untouched and second stub hydration makes **0** remote CAS calls even when coordinator is unreachable!).
2. In `src/client/daemon_cli.rs` (`L229–243`), `src/client/doctor/fix.rs` (`L837`), and `tests/m7c1_streaming_cas_e2e.rs` (`L884`):
   - Print `local cas:` summary line in `daemon status` text output when `info.client_cas_dir.is_some()`.
   - Add default values for the 5 new `DaemonInfo` fields in `src/client/doctor/fix.rs:837`.
   - In `tests/m7c1_streaming_cas_e2e.rs:884` (`m7c1_e2e_legacy_coordinator_download_blob_fallback_hydrates_large_stub`), set `daemon_cfg.client.local_cas_max_bytes = 0;` so Phase 2 keeps `m7c1_streaming_cas_e2e` green while testing legacy `BatchDownloadBlobs` fallback.

**Tests:**
- Unit (`src/client/daemon.rs`):
  - `local_cas_singleflight_deduplicates_concurrent_downloads_and_separates_exec_inodes`
  - `local_cas_hydrate_stubs_reuses_cached_blob_without_unlinking_cas_file`
  - Existing `hydrate_stubs_*` and `hydrate_targets_via_cas_*` unit tests.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- --test-threads=8 client::daemon::tests::local_cas client::daemon::tests::hydrate` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test m7c1_streaming_cas_e2e -- --test-threads=4` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo check --all-targets` passes.

**Commit:** `feat(daemon): add single-owner client CasStore, singleflight downloads, EnsureCasBlobs, and CAS-backed HydrateStubs`

---

## Phase 3: Wire `ExecuteRemote` CAS pinning, non-mutating output materialization & E2E suite

**Goal:** Store `ExecuteRemote` downloaded outputs in the daemon's `CasStore` with connection-scoped `PinGuard` leases, materialize pinned CAS outputs via CoW reflink without mutating CAS files, and verify cross-worktree sharing, singleflight, pin eviction protection, and socket isolation end-to-end.

**Edit:**
- `src/client/daemon.rs`
- `src/client/remote_exec.rs`
- `src/client/wrap.rs`
- `tests/m7c1_streaming_cas_e2e.rs`
- `tests/m7c2_live_upload_relay_e2e.rs`
- `tests/m7c3_direct_lan_fetch_e2e.rs`
- `tests/m3a_client_local_cas_e2e.rs` *(new E2E test file)*

**Contracts:**

In `src/client/daemon.rs`:
- Add `#[serde(default)] pub cas_pinned_digests: HashSet<String>` to `RemoteDaemonOutcomeWire::Completed` (`L727`) and `cas_pinned_digests: HashSet<String>` to `RemoteDaemonOutcome::Completed` (`L1080`).
- Add `cas_pin_guards: Vec<PinGuard>` and `cas_pinned_digests: HashSet<String>` to `DownloadedActionOutputs` (`L11722`) and `RemotePipelineOutcome::Completed` (`L7586`).
- Update `download_outputs_for_pipeline` (`L11729`) and `download_action_outputs_staged` (`L11771`) to accept `local_cas_ctx: Option<(&DaemonState, &str)>` (passed from `download_outputs_with_transport_retry` at `L7919`; unit tests at `L32806, 32875` pass `None`).

In `src/client/remote_exec.rs`:
- Add `materialize_remote_outputs_with_cas_pins` matching the exact 17-parameter live signature of `materialize_remote_outputs` (`src/client/remote_exec.rs:469–487`) plus `cas_pinned_digests: &HashSet<String>` (keeping `materialize_remote_outputs` delegating to it with `&HashSet::new()`, so all 15 existing `wrap.rs` unit test calls remain untouched!):
  ```rust
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn materialize_remote_outputs_with_cas_pins(
      result: &ActionResult,
      output_blobs: &HashMap<String, Vec<u8>>,
      staged_output_files: &HashMap<String, PathBuf>,
      cas_pinned_digests: &HashSet<String>,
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
      reject_canonical_out_path_leak: bool,
      dag_native_libs: &[NativeLibSpec],
      host_build_recipe: Option<&BuildRecipe>,
      shadow_taint_record: Option<&ShadowTaintRecord>,
  ) -> Result<WrapOutput, MaterializeError>;
  ```

**Delicate logic:**
1. **`download_action_outputs_staged` (`src/client/daemon.rs:11771–11936`) with `local_cas_ctx: Option<(&DaemonState, &str)>`:**
   - **CRITICAL `SharedStagedTracker` invariant:** Pinned CAS blob paths MUST NEVER be registered with `tracker: &SharedStagedTracker`, otherwise `StagedFilesGuard::drop` (`L2280–2291`) will unlink CAS blobs on UDS disconnect!
   - Track `digest_is_exec: HashMap<String, bool>` across `result.outputs`: when a duplicate `output.digest` hits the existing size-check branch (`L11793–11803`), OR `output.is_executable` into `digest_is_exec` before `continue;`.
   - When `let Some((state, coordinator_url)) = local_cas_ctx` and `let Some(cas) = state.local_cas.as_ref()`:
     - Keep `preloaded` accounting at `L11829` unchanged (`bytes_downloaded += expected_size` for inline/local-AC preloaded blobs so existing `m18b2_local_ac_e2e.rs` and `daemon.rs:36776` assertions stay green).
     - For `pending_outputs`:
       - **Pass 1 (local CAS hits):** try `try_pin_local_cas_blob_or_copy_exec(cas, &digest, expected_size, is_exec).await?`. On `Some((pin, path))`: insert `(digest, path)` into `staged_output_files`, insert `digest` into `cas_pinned_digests`, push `pin` into `cas_pin_guards` — do **NOT** add `expected_size` to `bytes_downloaded` (0 network bytes!).
       - **Pass 2 (only for CAS misses):** call `cas_pool.fetch_presigned_download_urls(&miss_digests).await`, then download misses up to `MAX_CONCURRENT_CAS_TRANSFERS` concurrently via `JoinSet::spawn` calling `fetch_or_pin_local_cas_blob(...)` (cloning `Arc::clone(cas)`, `Arc::clone(&state.in_flight_downloads)`, `cas_pool.next_client()`, `cas_pool.http_client.clone()`, `coordinator_url.to_string()`, `presigned_url`, `direct_attempt`, `preferred_zstd_level` before `join_set.spawn`). On completion: insert `(d, res.path)` into `staged_output_files`, insert `d` into `cas_pinned_digests`, push `res.pin` into `cas_pin_guards`, and add `sz` to `bytes_downloaded` iff `res.fetched_from_network`.
   - When `local_cas_ctx` is `None` or `state.local_cas.is_none()`: keep exact existing ephemeral staging behavior (`cas_pinned_digests` empty, `cas_pin_guards` empty).
   - Update all 3 prod + 3 test `DownloadedActionOutputs` constructions (`L8426, 11761, 11930, 36885, 36967, 37041`) and all 4 `RemotePipelineOutcome::Completed` constructions (`L8137, 8528, 9509, 9573`) in `src/client/daemon.rs`.
2. **UDS connection lifetime (`src/client/daemon.rs:5655–5699` and `13118–13143`):**
   - In `handle_connection_with_guard`, destructure `cas_pin_guards` and `cas_pinned_digests` from `RemotePipelineOutcome::Completed`.
   - Hold `cas_pin_guards` alive across `write_json_frame`, `write_binary_blobs`, AND `if has_staged_files || !cas_pin_guards.is_empty() { wait_for_uds_eof(&mut read_half).await; }`. Drop `cas_pin_guards` only after `wait_for_uds_eof` returns!
   - In `DaemonClient::execute_remote_streaming`, keep `uds_claim_guard = (!staged_output_files.is_empty() || !cas_pinned_digests.is_empty()).then_some(UdsClaimGuard { _stream: stream })`.
3. **Non-mutating materialization in `src/client/remote_exec.rs` (`L702–732`, `L986–1025`):**
   - In `materialize_remote_outputs_with_cas_pins`, inside `StagedContent::StagedFile { path, is_executable }`:
     ```rust
     let is_cas_pinned = cas_pinned_digests.contains(entry.digest);
     if is_cas_pinned {
         crate::client::materialize::reflink_or_copy_to_dest_atomic(
             path,
             &dest,
             *is_executable,
             None,
         )
         .map_err(MaterializeError::Other)?;
     } else if *rem > 1 {
         *rem -= 1;
         copy_staged_to_dest_atomic(path, &dest, *is_executable, false)
             .map_err(MaterializeError::Other)?;
     } else {
         // Existing ephemeral staging rename fast path (never entered for CAS blobs!)
         ...
     }
     ```
   - In `try_finalize_remote` (`L986–1025`): destructure `cas_pinned_digests` from `RemoteDaemonOutcome::Completed` and call `materialize_remote_outputs_with_cas_pins(..., &cas_pinned_digests, ...)`. (`finalize_remote_success` at `L911` continues calling `materialize_remote_outputs` since direct mode has no daemon CAS pins.)
4. **Existing E2E tests expecting ephemeral staging / repeated network fetches:**
   - `tests/m7c1_streaming_cas_e2e.rs:1255` (`m7c1_e2e_uds_disconnect_unlinks_unclaimed_staged_files_immediately`): set `local_cas_max_bytes: 0` on the daemon `Config` (`L884` was already updated in Phase 2).
   - `tests/m7c2_live_upload_relay_e2e.rs:1176` (`m7c2_e2e_mid_stream_live_upload_abort_returns_data_loss_and_preserves_client_cas_pool`): set `local_cas_max_bytes: 0` on the daemon `Config`.
   - `tests/m7c3_direct_lan_fetch_e2e.rs:1311` (`m7c3_e2e_tampered_or_expired_direct_hint_rejected_and_falls_back_to_coordinator`) and `L1470` (`m7c3_e2e_unreachable_direct_worker_times_out_fast_and_preserves_coord_cas_pool`): set `daemon_cfg.client.local_cas_max_bytes = 0;`.

**Steps:**
1. Update `src/client/daemon.rs` per contracts and delicate logic above (including `L8137, 8426, 8528, 9509, 9573, 11761, 11930, 32806, 32875, 36885, 36967, 37041` and any non-`..` test patterns).
2. Update `src/client/remote_exec.rs` (`materialize_remote_outputs_with_cas_pins`, `try_finalize_remote`) and `src/client/wrap.rs` (add `cas_pinned_digests: HashSet::new()` to all 10 explicit `RemoteDaemonOutcome::Completed` test constructions at `L12510, 12578, 12710, 12766, 13117, 13167, 15240, 15446, 15537, 15642`, plus add unit test `materialize_remote_outputs_preserves_cas_pinned_file_without_renaming_or_chmod`).
3. Update `tests/m7c1_streaming_cas_e2e.rs:1255`, `tests/m7c2_live_upload_relay_e2e.rs:1176`, and `tests/m7c3_direct_lan_fetch_e2e.rs:1311,1470` (`local_cas_max_bytes = 0`).
4. Create `tests/m3a_client_local_cas_e2e.rs` with 4 deterministic E2E tests:
   - `m3a_e2e_shared_client_cas_serves_second_worktree_with_zero_remote_cas_downloads`: builds a binary crate (with a `> 300 KiB` embedded static payload so the executable exceeds `MAX_INLINE_OUTPUT_FILE_BYTES = 256 KiB` and goes through CAS) via `shardc` in worktree 1 against a counting coordinator CAS proxy, then builds the identical crate in worktree 2 (fresh `./target`, sharing the same daemon) -> asserts **0** coordinator `download_blob` / `batch_download_blobs` RPCs on worktree 2, CAS blob intact (`0o555`), and worktree 2's executable runs cleanly!
   - `m3a_e2e_ensure_cas_blobs_singleflight_and_pin_guard_blocks_eviction_until_disconnect`: spawns daemon with `local_cas_max_bytes = 150 KiB` (1.5× of a 100 KiB blob), fires 4 concurrent `ensure_cas_blobs` requests for blob A (100 KiB) -> asserts mock CAS `download_blob` called **1** time; while holding all 4 blob-A `UdsClaimGuard`s, requests blob B (100 KiB) -> asserts blob A stays on disk while pinned; then drops all 4 blob-A `UdsClaimGuard`s (and blob B's guard if desired), polls `get_info()` until `info.active_conns` drops to the exact expected count (`1` if `guard_b` held, or `0` if dropped) so the daemon is guaranteed to have dropped `pin_guards`, and THEN calls `ensure_cas_blobs` for blob C (100 KiB) -> asserts blob A is deterministically evicted from disk!
   - `m3a_e2e_explicit_custom_sockets_isolate_cas_dirs_and_daemon_info_reports_overlays_dir`: spawns 2 daemons on distinct explicit sockets sharing the same `data_dir` -> asserts `get_info()` returns 2 distinct `client_cas_key` / `client_cas_dir` / `overlays_dir` paths under `<data_dir>/client/`, both with `overlays_dir.parent() == client_cas_dir.parent()` and identical `st_dev`.
   - `m3a_e2e_local_cas_disabled_when_max_bytes_zero_and_env_forwarded_on_spawn`: writes a `shardc.toml` with `data_dir = "<tmp_data>"`, `[client] daemon_socket = "<tmp_sock>"`, and `local_cas_max_bytes = 0` (sub-case 1: TOML with `.env_remove("SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES")`; sub-case 2: default TOML with `.env("SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES", "0")`), invokes `env!("CARGO_BIN_EXE_shardc")` with `["--config", cfg_path, "daemon", "restart"]` (which calls `DaemonClient::connect_or_spawn`, exercising env forwarding to the spawned `--config /dev/null daemon --socket <sock>` process!), queries `DaemonClient::for_socket(&socket_path).get_info(Duration::from_secs(2))` -> asserts `info.client_cas_dir.is_none()`, and shuts the daemon down cleanly via `shutdown().await`!

**Tests:**
- Unit (`src/client/wrap.rs`): `materialize_remote_outputs_preserves_cas_pinned_file_without_renaming_or_chmod`.
- E2E (`tests/m3a_client_local_cas_e2e.rs`): all 4 tests above.
- Regression E2E: `tests/m7c1_streaming_cas_e2e.rs`, `tests/m7c2_live_upload_relay_e2e.rs`, `tests/m7c3_direct_lan_fetch_e2e.rs`, `tests/m18b2_local_ac_e2e.rs`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- --test-threads=8 client::wrap::tests::materialize_remote_outputs` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test m3a_client_local_cas_e2e --test m7c1_streaming_cas_e2e --test m7c2_live_upload_relay_e2e --test m7c3_direct_lan_fetch_e2e --test m18b2_local_ac_e2e -- --test-threads=4` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo check --all-targets` passes.

**Commit:** `feat(client-cas): pin ExecuteRemote outputs in daemon CasStore with non-mutating CoW materialization`
