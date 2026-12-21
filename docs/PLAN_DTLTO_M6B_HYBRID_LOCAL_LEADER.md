# Plan: Milestone 6b — Hybrid Local Leader + Remote Cloud DTLTO (Lever 5)

## Summary

Milestone 6b implements **Hybrid Local Leader + Remote Cloud DTLTO** (`--thinlto-leader <remote|local|auto>`, default `remote`) on Linux hosts with explicit `-C linker-plugin-lto`, matching cluster LLVM major version (`>= 22`), and materialized local `.rlib` inputs. The final `rust-lld` link runs locally on the developer workstation (eliminating the multi-GiB binary download on warm incremental relinks) inside an unprivileged `bwrap --tmpfs / ... --ro-bind <stage_dir> /__shardc__/dtlto` mount namespace so every bitcode module path is canonical `/__shardc__/dtlto/<blake3>.bc` (preserving 100% byte-identical Cloud ThinLTO Object Cache sharing with remote workers and CI). Missed ThinLTO backend compiles fan out across the remote worker fleet via a dedicated client-authenticated `ClientDtltoService/RunClientDtltoBatch` gRPC stream backed by Milestone 6a's `DtltoLeaderKind` / `DtltoLeaderSink` / `DtltoLeaderOutputLease` abstractions and Milestone 2's S3 presigned data plane with two-step exact-`Content-Length`-signed PUT URLs.

**Prerequisites:**
- Milestones 1–6a merged on `main` (`7c1368b`, including `DtltoLeaderKind`, `DtltoLeaderSink`, `DtltoLeaderOutputLease`, M2 S3 presigned data plane + `dtlto_pack`, and M5 `RlibUnpackCache`).
- Live probe verified on Ubuntu 24.04 (AppArmor) and local Linux: `bwrap --tmpfs / ... --dir /__shardc__ --ro-bind <dir> /__shardc__/dtlto` works unprivileged, and `-C linker=<shim_dir>/shardc-local-dtlto-cc` prepending `-B<shim_dir>` + appending `-fuse-ld=lld` intercepts `ld.lld` under both `gcc` (`cc`) and `clang` with `rustc -C linker-plugin-lto`.

**Read first:**
- Design doc: `DESIGN_DTLTO_SCALE_AND_SPEED.md` (§2, §3.7, §4 D1–D8, §6 M6a/M6b)
- `proto/shardc.proto` (`ClusterStatus`, `DtltoService`, `ThinLto*` messages)
- `src/s3_cas.rs` (`presign_s3_url`, `presign_put_key`, `dtlto_transient_s3_key`)
- `src/coordinator/state.rs` (`DispatchAccess`, `dispatch_access_for_principal`, `DtltoLeaderKind`, `DtltoLeaderSink`, `DtltoLeaderOutputLease`, `submit_dtlto_batch`, `begin_verify_dtlto_s3_inputs`, `finish_verify_dtlto_s3_inputs_and_start`, `complete_dtlto_backend_task`, `cancel_dtlto_batch_locked`, `mark_dtlto_job_finished_locked`, `cluster_status`, `cluster_status_for_principal`)
- `src/coordinator/service.rs` (`DtltoServiceImpl`, `require_roles`, `require_not_suspended`, `require_trial_within_limits`, `require_min_client_version`, `register_principal_cas_quota`, `serve_coordinator_on_listener_with_shutdown`)
- `src/worker/rlib_unpack.rs` (`RlibUnpackCache`, `stage_dtlto_inputs_with_cache`, `hardlink_or_copy_readonly`)
- `src/worker/safe_fs.rs` (`write_confined_regular_file_atomic_from_reader`, `unlink_confined_file`)
- `src/worker/lld_driver.rs` (`LldDtltoIpcRequest`, `LldDtltoIpcResponse`, `run_dtlto_distributor_from_args`, `parse_gnu_response_file`, `DTLTO_REMOTE_COMPILER_MARKER`)
- `src/worker/executor.rs` (`parse_single_dtlto_job_args`, `parse_and_validate_dist_file`)
- `src/client/wrap.rs` (`run_wrap`, `run_local_with_dag`, `resolve_rustc_sysroot_from_probed_or_local`, `hydrate_for_local_invocation_isolated`)
- `src/client/trace.rs` (`DtltoTelemetry`, `RemoteTraceStats`, `TraceSession::merge_remote_stats`, `set_link_mode`, `set_outcome`)
- `src/client/remote_link.rs` (`select_request_thinlto_mode`, `is_remote_link_target_eligible`)
- `src/client/daemon.rs` (`ClusterCapabilities`, `DaemonResponse::TreeBundleWorker`, `HasTreeBundleWorker`, `cluster_capabilities`)
- `src/config.rs`, `src/cli.rs`, `src/client/cargo_cmd.rs`, `src/main.rs` (`ThinLtoScope` CLI/env/config pattern)

---

## What It Is, and What It Is Not

**What works when done:**
- Top-level `shardc --thinlto-leader <remote|local|auto> cargo <args...>` (default `remote`), `SHARDC_THINLTO_LEADER`, and `config.toml` `[client] thinlto_leader`.
- Coordinator `ClientDtltoService/RunClientDtltoBatch` bidi stream authenticated for `Legacy | Tenant` principals (rejecting `Worker | Prewarmer | Admin` tokens, matching `ExecutionService/ExecuteC`), with server-generated `batch_id` (`cdtlto-<uuid>`), per-tenant active-stream cap (`max_client_dtlto_streams_per_tenant`, default `4`), two-step exact-`Content-Length`-signed S3 PUT URLs (`content-length;host`), bounded Zstd size validation, S3 `HEAD` exact-length verification, per-tenant fair-share/pool/microvm/concurrency/trial enforcement via `dispatch_access_for_principal`, inline delivery for small/local-CAS `.o` outputs, batch-scoped presigned GET URLs for S3 `.o` outputs, and RAII cleanup on stream close/drop.
- Local Linux client driver (`src/client/local_dtlto.rs`) running an authenticated host UDS IPC bridge inside `wrap.rs` (zero auth token exposure to `rustc`/proc-macros/`cc`/`rust-lld`), cross-process `flock`-serialized persistent client `RlibUnpackCache` under `<cache_dir>/shardc/client`, same-filesystem `stage_tmp` (zero `EXDEV` copies), `bwrap --tmpfs / ... --ro-bind <stage_dir> /__shardc__/dtlto` canonical bitcode mounting, `shardc-local-dtlto-cc` and `ld.lld` symlinks for `gcc`/`clang` interception (reusing `INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND`), constant-memory streaming `.o` fetch + BLAKE3 + ELF `ET_REL` header verification + atomic writes via `safe_fs::write_confined_regular_file_atomic_from_reader`, local `clang` fallback for `compile_locally`, and whole-link local `rust-lld` fallback on distributor error.
- Thin-target stub safety: `auto` mode skips local leader when `resolved_deps.has_stub_inputs()` is true (routing cleanly to remote-leader DTLTO); `local` mode hydrates stubs via `run_local_with_dag`'s `hydrate_for_local_invocation_isolated` before linking (never silently linking a stub).
- Mock-S3 E2E test proving **byte-identical Cloud ThinLTO Object Cache sharing** between a remote-worker leader and a local-client leader.

**Out of scope (deferred):**
- Transparent `-C lto=thin` local-leader wrapping (in-process inside `librustc_driver`).
- Cross-OS local-leader linking (macOS / Windows remain `remote` only).
- FastCDC chunked delta download for large remote ELFs (M7).

---

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D1 / D2 / D3 / D4** | Standard S3 presigned data plane with `MRDP0001` packing, strict `(tenant_namespace, batch_id, ...)` transient keys, ≤32 KiB `.o` inline threshold, and concurrent `HEAD` verification. |
| **D7** | Canonical `/__shardc__/dtlto/<blake3>.bc` single-root `--ro-bind` paths so peer imports and Cloud ThinLTO Object Cache digests match identically across workers and clients. |
| **D8** | Build directly on M6a's compiled `DtltoLeaderKind` / `DtltoLeaderSink` / `DtltoLeaderOutputLease` abstractions. |
| **Pre-plan probe** | Unprivileged `bwrap --tmpfs /` with host root binds + `--ro-bind <stage_dir> /__shardc__/dtlto` works on Ubuntu 24.04 AppArmor; `-C linker=<shim_dir>/shardc-local-dtlto-cc` prepending `-B<shim_dir>` and appending `-fuse-ld=lld` intercepts `ld.lld` under both `gcc` and `clang`. |

---

## Versions

No new crates or external dependencies. All functionality uses existing workspace crates (`tonic`, `prost`, `reqwest`, `zstd`, `blake3`, `serde`, `serde_json`, `tempfile`, `uuid`, `tokio`, `libc`).

---

## Phase Dependency Graph

```text
Phase 1 (Config/CLI/Proto + Signed-Length S3 Presign)
   ├──► Phase 2 (Coordinator ClientDtltoService + DtltoLeaderKind::Client)  [parallel]
   └──► Phase 3 (Client local_dtlto UDS bridge, bwrap & cc/ld.lld shims)    [parallel]
              │
              ▼
        Phase 4 (wrap.rs Eligibility/Hydration Routing + Mock-S3 E2E Tests)
```

| Phase | Edit List | Runs After |
|---|---|---|
| **1** | `proto/shardc.proto`, `src/config.rs`, `src/cli.rs`, `src/s3_cas.rs`, `src/client/daemon.rs`, `src/client/cargo_cmd.rs`, `src/client/wrap.rs` (test `ClusterStatus` / `ClusterCapabilities` literals only), `src/coordinator/state.rs` (`ClusterStatus` literals only), `src/main.rs` | Base commit |
| **2** | `src/coordinator/state.rs`, `src/coordinator/client_dtlto_service.rs`, `src/coordinator/service.rs`, `src/coordinator/mod.rs` | Phase 1 |
| **3** | `src/worker/rlib_unpack.rs`, `src/worker/lld_driver.rs` (`pub(crate)` GNU rsp helper only), `src/worker/executor.rs` (`pub(crate)` `parse_single_dtlto_job_args` only), `src/client/local_dtlto.rs`, `src/client/mod.rs`, `src/cli.rs`, `src/main.rs` | Phase 1 |
| **4** | `src/client/remote_link.rs`, `src/client/wrap.rs`, `tests/m6b_hybrid_local_leader_e2e.rs` | Phase 2 & Phase 3 |

*Phases 2 and 3 have completely disjoint **Edit** lists and run in parallel in separate git worktrees.*

---

## Phase 1: Config/CLI/Proto Contracts & Signed-Length S3 Presigning

**Goal:** Add `ThinLtoLeaderMode` config/CLI/env plumbing, `ClientDtltoService` protobuf schema + `ClusterStatus.supports_client_dtlto` (propagated through `ClusterCapabilities` and `DaemonResponse::TreeBundleWorker`), and SigV4 exact-`Content-Length` presigned PUT support.

**Edit:**
- `proto/shardc.proto`
- `src/config.rs`
- `src/cli.rs`
- `src/s3_cas.rs`
- `src/client/daemon.rs`
- `src/client/cargo_cmd.rs`
- `src/client/wrap.rs` *(test `ClusterStatus` & `ClusterCapabilities` literals only)*
- `src/coordinator/state.rs` *(`ClusterStatus` struct literals only)*
- `src/main.rs`

### Contracts

#### 1. `proto/shardc.proto`
Add `bool supports_client_dtlto = 19;` to `message ClusterStatus`.

Append after `service DtltoService`:
```protobuf
// --- Client-Led Hybrid DTLTO Service (M6b) ---

message ClientDtltoSubmit {
  uint32 llvm_major = 1;
  string target_triple = 2;
  // Validated backend flags only (NO compiler binary, NO -c, NO input/index/output paths).
  repeated string common_backend_args = 3;
  repeated ThinLtoJobSpec jobs = 4;
  repeated DtltoInputSize input_sizes = 5;
}

message ClientDtltoPlannedUploadItem {
  string item_id = 1;                  // "p0", "p1", ... for packs; "<digest>" for standalone
  bool is_pack = 2;
  repeated string member_digests = 3;  // exact ordered member digests (len 1 if !is_pack)
  uint64 total_raw_bytes = 4;          // sum of planned raw input bytes
}

message ClientDtltoBatchPlan {
  string batch_id = 1;                 // server-generated opaque batch ID ("cdtlto-<uuid>")
  string rejected_reason = 2;          // non-empty iff rejected
  repeated ClientDtltoPlannedUploadItem upload_items = 3;
  uint32 cache_hit_count = 4;
  uint32 miss_job_count = 5;
}

message ClientDtltoUploadSize {
  string item_id = 1;
  uint64 compressed_bytes = 2;         // exact Zstd-1 byte length signed into Content-Length
}

message ClientDtltoRequestUploadUrls {
  string batch_id = 1;
  repeated ClientDtltoUploadSize items = 2;
}

message ClientDtltoSignedUploadUrl {
  string item_id = 1;
  string presigned_put_url = 2;        // SigV4 URL signing exact `content-length;host`
  uint64 compressed_bytes = 3;
  uint64 expires_at_unix_secs = 4;
}

message ClientDtltoUploadUrls {
  string batch_id = 1;
  repeated ClientDtltoSignedUploadUrl urls = 2;
  string rejected_reason = 3;
}

message ClientDtltoInputsReady {
  string batch_id = 1;
}

message ClientDtltoCancel {
  string batch_id = 1;
  string reason = 2;
}

message ClientDtltoJobResult {
  string batch_id = 1;
  uint32 job_index = 2;
  bool compile_locally = 3;
  string obj_digest = 4;
  uint64 obj_raw_size = 5;
  bytes obj_zstd_inline = 6;           // populated for small or local-only CAS .o outputs
  string obj_presigned_get_url = 7;    // populated for S3-resident (persistent or transient) .o outputs
  string error = 8;
  bool from_cache = 9;
}

message ClientDtltoToCoordinator {
  oneof msg {
    ClientDtltoSubmit submit = 1;
    ClientDtltoRequestUploadUrls request_upload_urls = 2;
    ClientDtltoInputsReady inputs_ready = 3;
    ClientDtltoCancel cancel = 4;
  }
}

message CoordinatorToClientDtlto {
  oneof msg {
    ClientDtltoBatchPlan batch_plan = 1;
    ClientDtltoUploadUrls upload_urls = 2;
    ClientDtltoJobResult job_result = 3;
  }
}

service ClientDtltoService {
  rpc RunClientDtltoBatch(stream ClientDtltoToCoordinator) returns (stream CoordinatorToClientDtlto);
}
```

#### 2. `src/config.rs`
```rust
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum ThinLtoLeaderMode {
    #[default]
    Remote,
    Local,
    Auto,
}

impl ThinLtoLeaderMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Remote => "remote",
            Self::Local => "local",
            Self::Auto => "auto",
        }
    }
}

impl std::str::FromStr for ThinLtoLeaderMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "remote" => Ok(Self::Remote),
            "local" => Ok(Self::Local),
            "auto" => Ok(Self::Auto),
            other => Err(format!(
                "invalid thinlto_leader {other:?}: expected \"remote\", \"local\", or \"auto\""
            )),
        }
    }
}
```
- Add `pub thinlto_leader: ThinLtoLeaderMode` to `ClientConfig` (default `ThinLtoLeaderMode::Remote`).
- Parse `SHARDC_THINLTO_LEADER` in `apply_env_overrides` (mirroring `SHARDC_THINLTO_SCOPE`: ignore empty/whitespace, return error on invalid value).
- Add `pub const DEFAULT_MAX_CLIENT_DTLTO_STREAMS_PER_TENANT: usize = 4;` and `pub max_client_dtlto_streams_per_tenant: usize` on `CoordinatorConfig` (default `DEFAULT_MAX_CLIENT_DTLTO_STREAMS_PER_TENANT`).

#### 3. `src/s3_cas.rs`
```rust
pub fn presign_s3_url_with_content_length(
    cfg: &S3CasConfig,
    method: &str,
    object_key: &str,
    ttl_secs: u64,
    now_unix_secs: u64,
    content_length: Option<u64>,
) -> anyhow::Result<PresignedUrl>
```
Exact SigV4 signing rules:
- When `content_length == Some(0)`: `anyhow::bail!("S3 pre-sign content_length must be > 0")`.
- When `content_length == None`: identical to `presign_s3_url` (`X-Amz-SignedHeaders=host`, `canonical_headers = format!("host:{host_header}\n")`). `presign_s3_url(...)` delegates directly to `presign_s3_url_with_content_length(..., None)`.
- When `content_length == Some(len)` (`len > 0`):
  - `signed_headers = "content-length;host"`
  - `X-Amz-SignedHeaders` query param value = `uri_encode(signed_headers, true)` (`"content-length%3Bhost"`)
  - `canonical_headers = format!("content-length:{len}\nhost:{host_header}\n")` (sorted alphabetically: `content-length` < `host`)
- On `S3CasStore`:
```rust
pub fn presign_put_key_with_content_length(
    &self,
    key: &str,
    content_length: u64,
) -> anyhow::Result<PresignedUrl>
```
Validates `!key.trim_matches('/').is_empty()` and calls `presign_s3_url_with_content_length(&self.config, "PUT", key, self.config.presign_ttl_secs, current_unix_secs(), Some(content_length))`.

### Steps
1. Update `proto/shardc.proto` with `ClusterStatus.supports_client_dtlto = 19` and `ClientDtltoService` messages/RPC.
2. Add `ThinLtoLeaderMode`, `ClientConfig.thinlto_leader`, `SHARDC_THINLTO_LEADER`, and `CoordinatorConfig.max_client_dtlto_streams_per_tenant` in `src/config.rs`.
3. Add `#[arg(long, value_enum, global = false)] pub thinlto_leader: Option<crate::config::ThinLtoLeaderMode>` on `Cli` in `src/cli.rs` (placed before `cargo`, right beside `thinlto_scope`).
4. Wire `if let Some(leader) = cli.thinlto_leader { config.client.thinlto_leader = leader; }` in `src/main.rs` right beside `cli.thinlto_scope`.
5. Propagate `cmd.env("SHARDC_THINLTO_LEADER", config.client.thinlto_leader.as_str());` in `src/client/cargo_cmd.rs` right beside `SHARDC_THINLTO_SCOPE`.
6. Implement `presign_s3_url_with_content_length` and `S3CasStore::presign_put_key_with_content_length` in `src/s3_cas.rs`.
7. In `src/client/daemon.rs`:
   - Add `#[serde(default)] pub supports_client_dtlto: bool` to `ClusterCapabilities` (`:1756`) and populate it from `status.supports_client_dtlto` in `ClusterCapabilities::from_status`.
   - Add `#[serde(default)] supports_client_dtlto: bool` to `DaemonResponse::TreeBundleWorker` (`:1067`), populate it in the `DaemonRequest::HasTreeBundleWorker` handler (`:7619`), and unpack it into `ClusterCapabilities` in `DaemonClient::cluster_capabilities()` (`:18344`).
   - Update all `ClusterStatus`, `ClusterCapabilities`, and `DaemonResponse::TreeBundleWorker` literals in `src/client/daemon.rs` and `src/client/wrap.rs` (and `ClusterStatus` literals in `src/client/cargo_cmd.rs`).
8. Update both coordinator `ClusterStatus` builders in `src/coordinator/state.rs` (`cluster_status` at `:8028` and `cluster_status_for_principal` at `:8541`) to set:
   ```rust
   supports_client_dtlto: cfg!(unix)
       && self.s3_cas.is_some()
       && self.config.max_client_dtlto_streams_per_tenant > 0,
   ```

### Tests
- `config::tests::thinlto_leader_defaults_toml_and_env`: verifies default `Remote`, TOML parsing (`local`, `auto`, `remote`), `SHARDC_THINLTO_LEADER` override & invalid value error, and `CoordinatorConfig.max_client_dtlto_streams_per_tenant` default (`4`).
- `cli::tests::cli_parses_thinlto_leader_before_cargo_preserving_passthrough`: verifies `shardc --thinlto-leader auto cargo build -- --release` parses `Some(Auto)` and preserves verbatim cargo args.
- `s3_cas::tests::presign_put_with_content_length_signs_sorted_headers`: calls `presign_s3_url_with_content_length` directly; verifies `X-Amz-SignedHeaders=content-length%3Bhost`, rejects `Some(0)`, produces a deterministic signature different from `None`, and differs when `content_length` changes by 1 byte.
- `client::daemon::tests::cluster_capabilities_tracks_supports_client_dtlto`: verifies both `ClusterCapabilities::from_status` and `DaemonResponse::TreeBundleWorker` serde round-trip preserve `supports_client_dtlto`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --lib s3_cas::tests::presign`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --lib config::tests::thinlto_leader`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --lib cli::tests::cli_parses_thinlto_leader`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --lib client::daemon::tests::cluster_capabilities_tracks_supports_client_dtlto`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets`

**Commit:** `feat(m6b): add thinlto-leader config/CLI, ClientDtltoService proto, and signed-length S3 presign`

---

## Phase 2: Coordinator `ClientDtltoService` & `DtltoLeaderKind::Client`

**Goal:** Implement `DtltoLeaderKind::Client` / `DtltoLeaderSink::Client` / `ClientDtltoSession` in `CoordinatorState` and wire the client-authenticated `ClientDtltoService/RunClientDtltoBatch` gRPC service with two-step exact-`Content-Length` S3 verification, inline + presigned `.o` delivery, and RAII cleanup.

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/client_dtlto_service.rs` *(new)*
- `src/coordinator/service.rs`
- `src/coordinator/mod.rs`

### Contracts

#### 1. `src/coordinator/state.rs`
Extend M6a enums and add `ClientDtltoSession`:
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DtltoBatchPhase {
    AwaitingUploadSizes, // Client-led S3 batches before RequestUploadUrls
    AwaitingBlobs,
    VerifyingS3Inputs,
    Running,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DtltoLeaderKind {
    Worker {
        parent_job_id: String,
        worker_id: String,
        session_id: u64,
        token_id: Option<String>,
    },
    Client {
        client_session_id: String,
    },
}

#[derive(Debug, Clone)]
pub(crate) enum DtltoLeaderSink {
    Worker {
        worker_id: String,
        session_id: u64,
    },
    Client {
        tx: tokio::sync::mpsc::UnboundedSender<ThinLtoJobResult>,
    },
}

#[derive(Debug)]
struct ClientDtltoSession {
    namespace: String,
    active_batch_id: Option<String>,
    reserved_transient_bytes: u64,
    dtlto_lease: DtltoLeaderOutputLease,
}
```
Constants in `src/coordinator/state.rs` (`pub(crate)`):
```rust
pub(crate) const MAX_CLIENT_DTLTO_BATCH_RAW_BYTES: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB
pub(crate) const MAX_CLIENT_DTLTO_BATCH_COMPRESSED_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
pub(crate) const MAX_CLIENT_DTLTO_TENANT_INFLIGHT_BYTES: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB

/// Safe upper bound on Zstd-1 compressed bytes for a planned DTLTO item.
pub(crate) fn max_client_dtlto_zstd_bound(
    planned_raw_bytes: u64,
    is_pack: bool,
    member_count: usize,
) -> u64 {
    let header_overhead = if is_pack {
        12u64.saturating_add((member_count as u64).saturating_mul(40))
    } else {
        0
    };
    let uncompressed = planned_raw_bytes.saturating_add(header_overhead);
    uncompressed
        .saturating_add(uncompressed >> 8)
        .saturating_add(64 * 1024)
}
```
- Add `expected_compressed_bytes: Option<u64>` to `BatchS3TransientItem` (`None` for worker-led batches; `Some(len)` once `request_client_dtlto_upload_urls` validates & signs).
- Add `client_dtlto_sessions: HashMap<String, ClientDtltoSession>` to `RegistryInner`.
- Reuse existing `DispatchAccess` returned by `CoordinatorState::dispatch_access_for_principal(&self, principal: &AuthPrincipal)` (do NOT duplicate it into a new struct).

Methods on `CoordinatorState` (`pub(crate)`):
```rust
impl CoordinatorState {
    /// Fails fast if `self.s3_cas.is_none()` or `self.config.max_client_dtlto_streams_per_tenant == 0`.
    /// Registers a client DTLTO stream session if active `client_dtlto_sessions` for `namespace`
    /// < `self.config.max_client_dtlto_streams_per_tenant`.
    /// Returns generated `client_session_id` (`"csess-<uuid>"`) or error reason.
    pub(crate) fn open_client_dtlto_session(
        &self,
        namespace: &str,
    ) -> Result<String, String>;

    /// Cancels any active batch owned by `client_session_id`, drains its `DtltoLeaderOutputLease`
    /// into `DtltoCleanupWork` (dropping local CAS pins, releasing S3 pins, eagerly deleting
    /// transient S3 output keys), removes the session, credits any active compile ms, and pumps
    /// the DTLTO scheduler if work remains.
    pub(crate) fn close_client_dtlto_session(&self, client_session_id: &str);

    /// Validates `ClientDtltoSubmit` and executes cache lookup + S3 planning.
    /// Lock ordering (strictly matching `src/coordinator/state.rs:1743`):
    ///   1. Check `self.s3_cas.is_some()` and `!self.is_tenant_suspended(&access.namespace)`.
    ///   2. Explicitly reject empty `submit.input_sizes` (client-led DTLTO requires S3 sizes).
    ///   3. Generate server-owned `batch_id = format!("cdtlto-{}", Uuid::new_v4())` and validate
    ///      via `validate_dtlto_batch_submit` with `parent_job_id = client_session_id`.
    ///   4. Acquire `self.inner.lock()` briefly to verify session exists & has `active_batch_id.is_none()`,
    ///      then DROP `inner` BEFORE acquiring `self.pin_evict_gate.read()` for `dtlto_object_cache`
    ///      lookup (NEVER hold `self.inner` while acquiring `pin_evict_gate`).
    ///   5. Lookup hits with `leader_token_id = None` (pinning local CAS or S3 pins).
    ///   6. For miss unique digests, sum raw sizes and enforce `<= MAX_CLIENT_DTLTO_BATCH_RAW_BYTES`,
    ///      then run `plan_dtlto_s3_items(&miss_sizes)` and build `s3_transient_items` (with
    ///      `expected_compressed_bytes: None` and `s3_input_cleanup_keys` populated).
    ///   7. Re-acquire `self.inner.lock()`; verify session still active and `active_batch_id.is_none()`
    ///      (rolling back hit pins on race!). Attach hits to `session.dtlto_lease`.
    ///      - If `miss_jobs.is_empty()` (100% cache hit): do NOT insert a `DtltoBatchState` (leave
    ///        `session.dtlto_lease` alive until `close_client_dtlto_session`), return empty `upload_items`.
    ///      - If `!miss_jobs.is_empty()`: insert `DtltoBatchState` with
    ///        `leader: DtltoLeaderKind::Client { client_session_id }`,
    ///        `leader_sink: DtltoLeaderSink::Client { tx: result_tx }`,
    ///        `phase: DtltoBatchPhase::AwaitingUploadSizes`,
    ///        `leader_supports_s3_dtlto: true`,
    ///        `s3_transient_mode: true`,
    ///        and set `session.active_batch_id = Some(batch_id)`.
    pub(crate) fn submit_client_dtlto_batch(
        &self,
        client_session_id: &str,
        access: DispatchAccess,
        result_tx: tokio::sync::mpsc::UnboundedSender<ThinLtoJobResult>,
        submit: crate::proto::ClientDtltoSubmit,
    ) -> (crate::proto::ClientDtltoBatchPlan, Vec<ThinLtoJobResult>);

    /// Validates `ClientDtltoRequestUploadUrls` against the session's `AwaitingUploadSizes` batch:
    /// exact 1:1 `item_id` set match (no missing/extra/duplicate),
    /// `1 <= compressed_bytes <= max_client_dtlto_zstd_bound(item.raw_size, item.is_pack, item.member_digests.len())`,
    /// batch sum <= `MAX_CLIENT_DTLTO_BATCH_COMPRESSED_BYTES`, and tenant in-flight sum across
    /// `client_dtlto_sessions` (same `namespace`) <= `MAX_CLIENT_DTLTO_TENANT_INFLIGHT_BYTES`.
    /// Signs each item via `s3.presign_put_key_with_content_length(&s3_key, compressed_bytes)`,
    /// records `expected_compressed_bytes = Some(compressed_bytes)`, transitions phase to
    /// `AwaitingBlobs`, sets `session.reserved_transient_bytes = batch_compressed_sum`,
    /// and returns `ClientDtltoUploadUrls`.
    pub(crate) fn request_client_dtlto_upload_urls(
        &self,
        client_session_id: &str,
        req: crate::proto::ClientDtltoRequestUploadUrls,
    ) -> crate::proto::ClientDtltoUploadUrls;

    /// Transitions client batch from `AwaitingBlobs` -> `VerifyingS3Inputs` and returns
    /// `Vec<(item_id, s3_key, expected_compressed_bytes)>` for concurrent S3 `HEAD` verification.
    pub(crate) fn begin_verify_client_dtlto_s3_inputs(
        &self,
        client_session_id: &str,
        batch_id: &str,
    ) -> Result<Vec<(String, String, u64)>, String>;

    /// Transitions client batch from `VerifyingS3Inputs` -> `Running`, installs `presigned_gets`,
    /// LPT-sorts `jobs` by `(Reverse(primary_bc_raw_size), job_index)`, enqueues onto
    /// `dtlto_task_queue` (with `parent_job_id = client_session_id`), and calls `pump_dtlto_scheduler()`.
    pub(crate) fn finish_verify_client_dtlto_s3_inputs_and_start(
        &self,
        client_session_id: &str,
        batch_id: &str,
        presigned_gets: Vec<(String, String, u64)>,
    ) -> Result<(), String>;

    /// Cancels a client-owned batch (used by `ClientDtltoCancel` or S3 `HEAD` verification failure).
    pub(crate) fn cancel_client_dtlto_batch(
        &self,
        client_session_id: &str,
        batch_id: &str,
        reason: &str,
    );
}
```

#### 2. `src/coordinator/client_dtlto_service.rs`
- `pub(crate) struct ClientDtltoServiceImpl { pub(crate) state: Arc<CoordinatorState> }`
- Implements `crate::proto::client_dtlto_service_server::ClientDtltoService`:
  - `RunClientDtltoBatch`:
    1. Exact auth & policy checks (matching `ExecutionService/ExecuteC`):
       - `let principal = extract_principal(&request)?;`
       - `require_roles(&principal, &[AuthRole::Legacy, AuthRole::Tenant], "ClientDtltoService/RunClientDtltoBatch")?;`
       - `require_not_suspended(&principal)?;`
       - `require_trial_within_limits(&self.state, &principal)?;`
       - `require_min_client_version(&self.state, &principal, request.metadata())?;`
       - `register_principal_cas_quota(&self.state, &principal);`
    2. Compute `let access = self.state.dispatch_access_for_principal(&principal);`.
    3. Open session via `self.state.open_client_dtlto_session(&access.namespace)` -> on `Err(msg)` return `Err(Status::resource_exhausted(msg))` (or `Status::unimplemented(msg)` when `self.state.s3_cas.is_none()`).
    4. Wrap `client_session_id` in an RAII drop guard (`struct ClientDtltoSessionGuard`) owned by the spawned stream driver task so `close_client_dtlto_session` ALWAYS executes on normal completion, error, cancel, or client disconnect.
    5. Async driver task manages BOTH inbound `ClientDtltoToCoordinator` stream and outbound `result_rx: mpsc::UnboundedReceiver<ThinLtoJobResult>` with **zero head-of-line deadlock** and **no premature lease drop**:
       - Hold `result_tx: Option<UnboundedSender<ThinLtoJobResult>>` (taking and dropping it inside `Submit` right after pushing `hit_results` so `result_rx` closes once all peer/hit results finish), `pending_result: Option<CoordinatorToClientDtlto>`, `inbound_closed = false`, and `results_closed = false`.
       - Run `tokio::select! { biased; ... }` in this exact priority order:
         1. `inbound_msg = inbound.next(), if !inbound_closed`:
            - `Submit`: allowed at most once per stream (second `Submit` sends `ClientDtltoBatchPlan { rejected_reason: "stream already submitted a batch", .. }`). Calls `submit_client_dtlto_batch` via `spawn_blocking`, sends `ClientDtltoBatchPlan`, pushes every `hit_result` into `result_tx`, and drops `result_tx` (only `DtltoBatchState.leader_sink` retains a sender while misses are active).
            - `RequestUploadUrls`: calls `request_client_dtlto_upload_urls` via `spawn_blocking`, sends `ClientDtltoUploadUrls`.
            - `InputsReady`: calls `begin_verify_client_dtlto_s3_inputs`, runs bounded concurrent (32) S3 `HEAD` verification wrapped in `tokio::select! { _ = out_tx.closed() => { cancel_client_dtlto_batch(...); break; }, res = verify_fut => res }` checking `Ok(Some(actual_len)) if actual_len == expected_compressed_bytes`. On any missing/mismatched/error item, calls `cancel_client_dtlto_batch`, sends `Err(Status::failed_precondition(reason))` on `out_tx`, and exits. Otherwise presigns GET URLs (`s3.presign_get_key`) and calls `finish_verify_client_dtlto_s3_inputs_and_start`.
            - `Cancel`: calls `cancel_client_dtlto_batch` and breaks cleanly.
            - `None` (client sent EOF): drop `result_tx.take();` (so a stream closed before `Submit` releases `ClientDtltoSession` immediately instead of waiting on `result_rx`) and set `inbound_closed = true`.
         2. `_ = out_tx.closed()` -> client disconnected; break cleanly (triggers RAII `ClientDtltoSessionGuard` cleanup).
         3. `Ok(permit) = out_tx.reserve(), if pending_result.is_some()` -> `permit.send(Ok(pending_result.take().unwrap()))` (never blocks the `select!` loop when `out_tx` is full!).
         4. `maybe_res = result_rx.recv(), if !results_closed && pending_result.is_none()` -> on `Some(res)`, convert via `convert_dtlto_result_for_client(&state, res)` into `pending_result = Some(...)`; on `None`, set `results_closed = true`.
       - Break cleanly ONLY when `inbound_closed && results_closed && pending_result.is_none()` — this keeps `ClientDtltoSessionGuard` (and its `DtltoLeaderOutputLease` pins & transient `.o` keys) alive until the client finishes downloading every `.o` and closes its outbound stream (EOF) or disconnects!
       - `convert_dtlto_result_for_client(&state, res)`:
         1. If `res.compile_locally` -> forward with `compile_locally: true, error: res.error`.
         2. If `!res.obj_zstd_inline.is_empty()` -> forward `obj_zstd_inline` directly.
         3. If `!res.transient_obj_presigned_get_url.is_empty()` -> forward `obj_presigned_get_url = res.transient_obj_presigned_get_url`.
         4. Else (pinned persistent CAS `.o`):
            - If `state.s3_cas` has `get_meta(&res.obj_digest).is_some()` and `s3.presign_get(&res.obj_digest)` succeeds -> forward `obj_presigned_get_url = presigned.url`.
            - Else read raw bytes via `state.cas.read_bytes(&CasBlobKey::new(&res.obj_digest, false))` inside `spawn_blocking`, Zstd-1 compress, check compressed size `<= MAX_GRPC_MESSAGE_BYTES - 1024 * 1024`, and forward `obj_zstd_inline`.
            - On any error or oversize -> convert to `compile_locally: true` with diagnostic `error`.

### Steps
1. Update `src/coordinator/state.rs`:
   - Add `DtltoBatchPhase::AwaitingUploadSizes`, `DtltoLeaderKind::Client`, `DtltoLeaderSink::Client`, `ClientDtltoSession`, `BatchS3TransientItem.expected_compressed_bytes`, `RegistryInner.client_dtlto_sessions`, and `max_client_dtlto_zstd_bound`.
   - Update `DtltoLeaderKind` methods (`token_id` -> `None`, `matches_worker_session` -> `false`, `matches_parent_job` -> `false`, add `matches_client_session`), `leader_is_active_locked`, `leader_lease_mut_locked`, and `send_dtlto_result_to_leader_locked`.
   - Implement `open_client_dtlto_session`, `close_client_dtlto_session`, `submit_client_dtlto_batch`, `request_client_dtlto_upload_urls`, `begin_verify_client_dtlto_s3_inputs`, `finish_verify_client_dtlto_s3_inputs_and_start`, `cancel_client_dtlto_batch`. Both `cancel_client_dtlto_batch` and `close_client_dtlto_session` mirror `cancel_dtlto_batch` (`state.rs:6851-6870`): credit all `credits` via `self.credit_active_compile_ms(&ns, ms)`, call `drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job)` and `wake_eligible_waiters_locked(&mut inner)` before dropping `inner`, execute `self.execute_dtlto_cleanup(cleanup)`, and pump `self.pump_dtlto_scheduler()` when `!inner.dtlto_task_queue.is_empty()`.
   - In `mark_dtlto_job_finished_locked` and `cancel_dtlto_batch_locked`, when `batch.leader` is `DtltoLeaderKind::Client { client_session_id }`, zero `session.reserved_transient_bytes` and clear `session.active_batch_id` (keeping `session.dtlto_lease` alive until `close_client_dtlto_session`).
2. Create `src/coordinator/client_dtlto_service.rs` implementing `ClientDtltoServiceImpl` and `convert_dtlto_result_for_client`.
3. Declare `#[cfg(unix)] pub(crate) mod client_dtlto_service;` in `src/coordinator/mod.rs`.
4. Register `ClientDtltoServiceServer` with `MAX_GRPC_MESSAGE_BYTES` and `transport.auth_interceptor.clone()` in `src/coordinator/service.rs` (`serve_coordinator_on_listener_with_shutdown`).

### Tests
- `coordinator::state::tests::client_dtlto_two_step_handshake_and_bounds`: verifies server-generated `cdtlto-*` batch ID, empty `input_sizes` rejection, `AwaitingUploadSizes -> AwaitingBlobs -> VerifyingS3Inputs -> Running`, `leader_supports_s3_dtlto == true` & `s3_transient_mode == true`, rejection of unknown/missing/duplicate `item_id`, rejection of `compressed_bytes == 0` or `> max_client_dtlto_zstd_bound`, per-tenant concurrent stream cap (`max_client_dtlto_streams_per_tenant`), and `close_client_dtlto_session` draining active peer tasks + output lease + transient S3 keys.
- `coordinator::state::tests::client_dtlto_all_cache_hits_delivers_immediately`: verifies 100%-hit client batch inserts no `DtltoBatchState`, returns empty `upload_items`, delivers all hit results, and keeps output pins alive until `close_client_dtlto_session`.
- `coordinator::client_dtlto_service::tests::rejects_worker_and_admin_tokens_and_enforces_exact_head_length`: spins up `ClientDtltoServiceImpl` against a mock S3 server; verifies `Worker` and `Admin` roles get `PermissionDenied`, `Tenant` role succeeds, mismatched S3 `HEAD` length cancels batch with `FailedPrecondition`, local-only CAS `.o` hits deliver via `obj_zstd_inline` (even >512 KiB), S3 `.o` hits deliver via `obj_presigned_get_url`, and thousands of cache hits do not deadlock `RequestUploadUrls`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --lib coordinator::state::tests::client_dtlto`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --lib coordinator::client_dtlto_service::tests`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --lib dtlto`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets`

**Commit:** `feat(m6b): add coordinator ClientDtltoService with signed-length S3 handshake and session leases`

---

## Phase 3: Client `local_dtlto` Driver, `bwrap` Canonical Mount & `cc`/`ld.lld` Shims

**Goal:** Build the Linux local-leader DTLTO runtime (`src/client/local_dtlto.rs`) with cross-process-safe host `RlibUnpackCache` staging, `bwrap --tmpfs / ... --ro-bind <stage_dir> /__shardc__/dtlto`, `shardc-local-dtlto-cc` + `ld.lld` shims, and the authenticated host UDS bridge talking to `ClientDtltoService` with constant-memory streaming `.o` materialization.

**Edit:**
- `src/worker/rlib_unpack.rs`
- `src/worker/lld_driver.rs` *(make GNU response-file expansion helper `pub(crate)` — zero behavioral change)*
- `src/worker/executor.rs` *(make `parse_single_dtlto_job_args` `pub(crate)` — zero behavioral change)*
- `src/client/local_dtlto.rs` *(new, `#[cfg(unix)]`)*
- `src/client/mod.rs`
- `src/cli.rs`
- `src/main.rs`

### Contracts

#### 1. `src/worker/rlib_unpack.rs`
Add host-path staging companion reusing `RlibUnpackCache`, `LldLinkFlagState`, `is_excluded_builtins_rlib`, and `hardlink_or_copy_readonly` (extracting any shared bitcode/native member staging body from `stage_dtlto_inputs_with_cache` into an internal helper so both call it):
```rust
#[allow(clippy::too_many_arguments)]
pub fn stage_local_dtlto_inputs_with_cache(
    lld_args: &[String],
    host_cwd: &Path,
    dtlto_host_dir: &Path,
    canonical_dtlto_dir: &str,
    max_staged_bytes: u64,
    precomputed_rlib_digests: &HashMap<PathBuf, String>,
    cache: &Arc<RlibUnpackCache>,
    cancel: &AtomicBool,
) -> Result<HostStageOutcome, UnpackRlibsError>
```
Behavior:
- Resolves each non-flag `.rlib` / `.o` / `.rcgu.o` path relative to `host_cwd` (canonicalizing when looking up `precomputed_rlib_digests`).
- For `.rlib`: uses `precomputed_rlib_digests` hit if present, else `cache.resolve_immutable_rlib_digest(&abs_path, true, cancel)` -> `cache.get_or_unpack_and_pin(&abs_path, &key, max_staged_bytes, cancel)` with `extract_embedded_llvmbc: false`.
  - If `manifest.pure_native`: leaves original arg untouched.
  - Else: hardlinks cached bitcode/native members into `dtlto_host_dir` via `hardlink_or_copy_readonly` and rewrites args to `/__shardc__/dtlto/<blake3>.bc` (and native members to `/__shardc__/dtlto/native/...`), respecting `--whole-archive` / `--start-lib` identically to `stage_dtlto_inputs_with_cache`.
- For raw bitcode `.o` / `.rcgu.o` inputs (the binary crate's own CGUs): detects LLVM bitcode magic (`BC\xc0\xde` or bitcode wrapper `\xde\xc0\x17\x0b`), hashes & stages into `dtlto_host_dir/<blake3>.bc`, and rewrites arg to `/__shardc__/dtlto/<blake3>.bc`. Non-bitcode native `.o` / CRT objects / `.a` / `.so` stay untouched at their real host paths.

#### 2. `src/worker/lld_driver.rs` & `src/worker/executor.rs`
- In `src/worker/lld_driver.rs`: add `base_dir: Option<&Path>` to `expand_args_recursive` (`:432`, used at `:452`) so relative `@rsp` paths resolve against `base_dir` (passing `None` at existing call sites — zero behavioral change), and expose `pub(crate) fn expand_gnu_response_files(args: &[String], cwd: &Path) -> Result<Vec<String>, LldDriverError>` passing `Some(cwd)`.
- In `src/worker/executor.rs`: mark `parse_single_dtlto_job_args` `pub(crate)`.

#### 3. `src/cli.rs` & `src/main.rs`
Add constants & `Invocation` variants:
```rust
pub const LOCAL_DTLTO_CC_BIN_NAME: &str = "shardc-local-dtlto-cc";
pub const LOCAL_DTLTO_LD_BIN_NAME: &str = "ld.lld";
```
In `Invocation`:
- `LocalDtltoCc { args: Vec<String> }`
- `LocalDtltoLd { args: Vec<String> }`
In `parse_invocation`:
- `argv0_name.as_deref() == Some(LOCAL_DTLTO_CC_BIN_NAME)` -> `Invocation::LocalDtltoCc { args: raw_args[1..].to_vec() }`
- `argv0_name.as_deref() == Some(LOCAL_DTLTO_LD_BIN_NAME)` -> `Invocation::LocalDtltoLd { args: raw_args[1..].to_vec() }`
In `src/main.rs`:
- Before `init_tracing`, under `#[cfg(unix)]`, dispatch `Invocation::LocalDtltoCc` -> `shardc::client::local_dtlto::run_local_dtlto_cc_from_env(&args)` and `Invocation::LocalDtltoLd` -> `shardc::client::local_dtlto::run_local_dtlto_ld_from_env(&args)` (`#[cfg(not(unix))]` -> `anyhow::bail!(...)`).
- In the exhaustive post-Tokio `match invocation` (`src/main.rs:444`), add `Invocation::LocalDtltoCc { .. } | Invocation::LocalDtltoLd { .. } => unreachable!("handled synchronously before Tokio runtime")`.

#### 4. `src/client/local_dtlto.rs` (`#[cfg(unix)]`)
Environment variables (all strictly non-secret — zero auth tokens!):
```rust
pub const ENV_LOCAL_DTLTO_REAL_CC: &str = "SHARDC_LOCAL_DTLTO_REAL_CC";
pub const ENV_LOCAL_DTLTO_SHIM_DIR: &str = "SHARDC_LOCAL_DTLTO_SHIM_DIR";
pub const ENV_LOCAL_DTLTO_RUST_LLD: &str = "SHARDC_LOCAL_DTLTO_RUST_LLD";
pub const ENV_LOCAL_DTLTO_BWRAP_BIN: &str = "SHARDC_LOCAL_DTLTO_BWRAP_BIN";
pub const ENV_LOCAL_DTLTO_STAGE_DIR: &str = "SHARDC_LOCAL_DTLTO_STAGE_DIR";
pub const ENV_LOCAL_DTLTO_HELPER: &str = "SHARDC_LOCAL_DTLTO_HELPER";
```
*(Reuses `crate::worker::lld_driver::{ENV_LLD_DTLTO_IPC_SOCKET, ENV_LLD_DTLTO_FALLBACK_SENTINEL}` so `INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND` works unmodified!)*

Public API of `src/client/local_dtlto.rs`:
```rust
pub const DEFAULT_CLIENT_RLIB_UNPACK_CACHE_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB

#[derive(Debug, Clone)]
pub struct LocalDtltoPrereqs {
    pub rust_lld_bin: PathBuf,
    pub bwrap_bin: PathBuf,
    pub local_clang_bin: Option<PathBuf>,
}

/// Probes (and caches per process) local bundled `rust-lld` (`--thinlto-distributor` support),
/// unprivileged `bwrap --tmpfs /` availability, and optional matching-LLVM-major local `clang`
/// (for `compile_locally` fallback). Uses runtime `if !cfg!(target_os = "linux") { return Err("non_linux_host"); }`
/// so non-Linux Unix (macOS) builds pass `RUSTFLAGS="-D warnings"` with zero dead-code warnings.
pub fn probe_local_dtlto_prereqs(
    rustc_sysroot: &Path,
    host_triple: &str,
    llvm_major: u32,
) -> Result<LocalDtltoPrereqs, &'static str>;

/// Synchronous `shardc-local-dtlto-cc` shim entrypoint:
/// Execs `SHARDC_LOCAL_DTLTO_REAL_CC` with `-B<SHARDC_LOCAL_DTLTO_SHIM_DIR>` prepended
/// before all original args and `-fuse-ld=lld` appended at the end.
pub fn run_local_dtlto_cc_from_env(args: &[String]) -> i32;

/// Synchronous `ld.lld` shim entrypoint:
/// 1. Expands GNU `@rsp` files in `args` via `crate::worker::lld_driver::expand_gnu_response_files`.
/// 2. Connects to `SHARDC_LLD_DTLTO_IPC_SOCKET` and sends `LldDtltoIpcRequest::StageInputs`
///    (`extract_embedded_llvmbc: false`).
/// 3. If staging succeeds with `staged_bitcode_count > 0`, launches `bwrap` with:
///    - `--die-with-parent`, `--tmpfs /`, `--proc /proc`, `--dev /dev`
///    - host root symlinks (`--symlink`) & real host root directories (`--bind-try`, skipping
///      `proc`, `dev`, `sys`, `lost+found`, `boot`, `afs`, `__shardc__`, AND skipping non-dir /
///      non-symlink regular files like `/.dockerenv` or `/swapfile`)
///    - `--dir /__shardc__`, `--ro-bind <stage_dir> /__shardc__/dtlto`, `--chdir <cwd>`
///    invoking `<rust_lld_bin>` with `["-flavor", "gnu"]` prepended ONLY if `rewritten_args` does
///    not already start with `"-flavor"`, plus `--thinlto-distributor=<helper>`,
///    `--thinlto-distributor-arg=__internal-dtlto-distributor`,
///    `--thinlto-remote-compiler=/__shardc__/dtlto-clang` (using GNU `@rsp` if > 64 KiB).
///    Stays completely silent on stdout/stderr on success!
/// 4. If staging succeeds with `staged_bitcode_count == 0`, falls back directly to host `<rust_lld_bin>`
///    without writing a fallback error sentinel. On non-zero exit with fallback sentinel present
///    (or staging fallback), sends `CleanupForFallback` and transparently falls back to direct host
///    `<rust_lld_bin>` (prepending `["-flavor", "gnu"]` only if `args` does not already start with
///    `"-flavor"`, no `bwrap`, no `--thinlto-distributor`).
pub fn run_local_dtlto_ld_from_env(args: &[String]) -> i32;

pub struct LocalDtltoSessionConfig {
    pub config: crate::config::Config,
    pub prereqs: LocalDtltoPrereqs,
    pub target_triple: String,
    pub llvm_major: u32,
    pub precomputed_rlib_digests: HashMap<PathBuf, String>,
    /// Base client cache directory (e.g. `<cache_dir>/shardc/client`).
    /// `RlibUnpackCache::open(&rlib_cache_dir, ...)` creates `<rlib_cache_dir>/rlib_unpack`
    /// and `stage_dir` is created under `<rlib_cache_dir>/stage_tmp` (same filesystem -> O(1) hardlinks,
    /// zero `EXDEV` copies to `/tmp` tmpfs!).
    pub rlib_cache_dir: PathBuf,
}

pub struct ActiveLocalDtltoBridge {
    // Owns:
    // - Short `/tmp` 0o700 `TempDir` for `shim/`, `dtlto.sock` (keeps path < SUN_LEN 108B), `fallback_sentinel`
    // - Same-FS 0o700 `TempDir` under `<rlib_cache_dir>/stage_tmp` for `stage_dir` & large upload spills
    // - Background UDS IPC server task and recorded `Option<crate::client::trace::DtltoTelemetry>`
}

impl ActiveLocalDtltoBridge {
    /// Creates the short `/tmp` shim/sock dir and same-FS `stage_tmp` dir, symlinks
    /// `shim/shardc-local-dtlto-cc` & `shim/ld.lld` -> absolutized `self_exe`, binds `dtlto.sock`,
    /// and spawns the async UDS IPC server task.
    pub async fn start(cfg: LocalDtltoSessionConfig) -> anyhow::Result<Self>;

    /// Rewrites `rustc` args for local-leader DTLTO interception:
    /// - First expands response files via `crate::client::classify::expand_response_files(base_args, cwd)
    ///   .unwrap_or_else(|_| base_args.to_vec())` (handles Cargo/overlay >64 KiB `@outer_args.rsp` files;
    ///   `run_local_with_dag` already re-compacts >64 KiB args via `apply_local_driver_args` at `:7431`).
    /// - Stops scanning codegen flags at `--`.
    /// - Parses all 4 rustc codegen forms (`-C linker=`, `-Clinker=`, `--codegen linker=`, `--codegen=linker=`)
    ///   and `linker-flavor` / `linker_flavor` (matching strictly `== "gnu-lld"` for direct LLD mode so
    ///   `"gnu-lld-cc"` still routes through `shardc-local-dtlto-cc`).
    /// - Records original explicit `-C linker=<val>` as `real_cc` (default `"cc"`).
    /// - Strips existing `-C linker=...` before `--` and inserts `-C linker=<shim>/shardc-local-dtlto-cc`
    ///   (or `<shim>/ld.lld` for strict `gnu-lld`) right before `--` (if present), else at the end.
    /// Returns `(rewritten_args, extra_env_vars)` (zero auth tokens in `extra_env_vars`!).
    pub fn prepare_rustc_invocation(
        &self,
        base_args: &[String],
        cwd: &Path,
    ) -> (Vec<String>, Vec<(String, String)>);

    /// Stops the UDS listener, cancels any in-flight remote batch if rustc exited early,
    /// releases temp dirs, and returns recorded `Option<crate::client::trace::DtltoTelemetry>`.
    pub async fn shutdown(self) -> Option<crate::client::trace::DtltoTelemetry>;
}
```

### Detailed Host UDS Bridge Flow (`ActiveLocalDtltoBridge`)
1. **`StageInputs { lld_args, cwd, .. }`:**
   - Persist `host_cwd = PathBuf::from(&cwd)` in bridge state (used by `Distribute` for relative paths!).
   - Inside `spawn_blocking`, acquire an exclusive cross-process advisory `flock(LOCK_EX)` (`libc::flock`) on `<rlib_cache_dir>/.rlib_unpack.lock` (creating `<rlib_cache_dir>` if needed).
   - While holding the flock: call `RlibUnpackCache::open(&rlib_cache_dir, DEFAULT_CLIENT_RLIB_UNPACK_CACHE_MAX_BYTES)`, run `stage_local_dtlto_inputs_with_cache(...)` hardlinking directly into `stage_dir` (same filesystem -> O(1) hardlink, inode refcounts keep all staged files alive after cache drops!), drop the `RlibUnpackCache` and pins, then release the flock!
   - Reply `LldDtltoIpcResponse` with `rewritten_args`, `staged_bitcode_count`, `staged_native_count`, `staged_total_bytes`.
2. **`Distribute { dist_file_path }`:**
   - Parse `dist-file.json`:
     - Resolve `dist_file_abs = resolve_against(&host_cwd, Path::new(&dist_file_path))`.
     - Derive `emit_dir_raw = dist_file_abs.parent()` and `emit_dir_canon = fs::canonicalize(emit_dir_raw)` (recorded in bridge state for `CleanupForFallback`).
     - Validate `common.args` starts with `["/__shardc__/dtlto-clang", "-c", ...]` and passes `validate_dtlto_common_backend_args`.
     - Validate every `primary` and `import` resolves strictly under `/__shardc__/dtlto` (`stage_dir`) as a single-component filename; hash via `stage_dir` (memoized across jobs) -> `digest_to_host_file`.
     - For each job's `index` and `-o` output path (parsed via `crate::worker::executor::parse_single_dtlto_job_args`): resolve against **`host_cwd`** (NOT `dist_file_path.parent()`!), reject any `..` components, verify `strip_prefix(emit_dir_raw)` (or `strip_prefix(&emit_dir_canon)`) succeeds, and record the resulting confined relative path (`idx_rel` / `out_rel`) under `emit_dir_canon` (tracking `dist_rel`, `idx_rel`, `idx_rel.imports`, and `out_rel` in `tracked_emit_intermediates` for cleanup on fallback!).
     - Compute `primary_bc_raw_size` and heaviest-import `cluster_affinity_digest`.
   - Connect authenticated `CoordinatorChannel` via `CoordinatorClientTransport::from_client_config(&cfg.config.client)?.connect_channel(...)` and open `ClientDtltoServiceClient::new(channel).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES).max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES).run_client_dtlto_batch(outbound_stream)`.
   - Send `ClientDtltoSubmit` -> receive `ClientDtltoBatchPlan` (if `!plan.rejected_reason.is_empty()`, reply `LldDtltoIpcResponse::err(true, plan.rejected_reason)` and record `fallback_reason`).
   - Run a **single inbound gRPC demuxer task** reading `CoordinatorToClientDtlto` from `tonic::Streaming` (routing `UploadUrls` to the upload producer via a `tokio::sync::oneshot::Sender` and `JobResult`s to the bounded materializer consumer via `tokio::sync::mpsc::channel`), concurrently with:
     - **Upload producer** (if `!plan.upload_items.is_empty()`):
       - Encode each planned item (`encode_dtlto_pack_zstd_from_readers` for packs; Zstd-1 for standalone blobs), spilling compressed items to `<stage_tmp>` temp files whenever total in-memory encoded bytes would exceed `128 MiB` (constant bounded RAM).
       - Send `ClientDtltoRequestUploadUrls` with exact `compressed_bytes`, await `ClientDtltoUploadUrls` via the `oneshot::Receiver`.
       - Validate each `presigned_put_url` is `http`/`https` (mirroring `validate_presigned_url` in `src/worker/runner.rs:2514`), PUT each item with explicit `Content-Length: compressed_bytes` (up to concurrency 16, retrying transient 5xx/429/network errors, redacting URLs via `.without_url()`).
       - Send `ClientDtltoInputsReady { batch_id }`.
     - **Result consumer** (started immediately so cache hits materialize while uploads run!):
       - Bounded concurrency (16) streaming materializers (constant RAM — never buffers full 300+ MiB `.o`s in memory!):
         - If `compile_locally`: push `idx` to `local_jobs`.
         - If `!obj_zstd_inline.is_empty()`: wrap `std::io::Cursor::new(obj_zstd_inline)` in `zstd::stream::read::Decoder` (`window_log_max(27)`) -> `safe_fs::write_confined_regular_file_atomic_from_reader(&emit_dir_canon, &out_rel, &mut decoder, obj_raw_size, &obj_digest, 0o644, |hdr| validate_dtlto_elf_header(hdr, &target_triple))`.
         - If `!obj_presigned_get_url.is_empty()`: validate `http`/`https` URL, HTTP GET via shared `reqwest::Client` (redacting errors via `.without_url()`), stream response chunks over a bounded `tokio::sync::mpsc::channel::<Option<Vec<u8>>>(8)` into a tiny `ChannelReader` `std::io::Read` adapter (mirroring `src/worker/runner.rs:2394, 2503` — zero new crates!) -> `zstd::stream::read::Decoder` (`window_log_max(27)`) -> `safe_fs::write_confined_regular_file_atomic_from_reader(...)` (64 KiB chunk constant memory!).
         - `validate_dtlto_elf_header` reuses `crate::worker::clang::is_valid_object_for_target(hdr, &target_triple)` (`src/worker/clang.rs:87`).
   - Wait until **all `job_count` results have been received AND every spawned materializer task has completed** (NOT merely after receiving `job_count` gRPC messages!), **then** close the gRPC outbound stream (EOF) so coordinator cleans up `ClientDtltoSessionGuard` / transient `.o` keys only after every download has succeeded!
   - If `!local_jobs.is_empty()`: compile each `compile_locally` job with bounded concurrency (`std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 8)`) using `prereqs.local_clang_bin` inside `bwrap` (mounting `stage_dir` at `/__shardc__/dtlto` with `--chdir <host_cwd>`), or fail with `fallback_whole_link = true` if no matching-LLVM-major local `clang` is available.
   - Store `crate::client::trace::DtltoTelemetry { jobs, hits, misses, wall_ms, local_fallback_jobs, fallback_reason }` and reply `LldDtltoIpcResponse::ok_empty()`.
3. **`CleanupForFallback { reason }`:**
   - Record `fallback_reason = reason` in bridge telemetry, unlink all `tracked_emit_intermediates` under `emit_dir_canon` via `safe_fs::unlink_confined_file`, and reply `LldDtltoIpcResponse::ok_empty()`.

### Steps
1. Add `stage_local_dtlto_inputs_with_cache` to `src/worker/rlib_unpack.rs` (sharing member-staging helpers with `stage_dtlto_inputs_with_cache`).
2. Expose `pub(crate) fn expand_gnu_response_files` in `src/worker/lld_driver.rs` and `pub(crate)` `parse_single_dtlto_job_args` in `src/worker/executor.rs`.
3. Add `LOCAL_DTLTO_CC_BIN_NAME`, `LOCAL_DTLTO_LD_BIN_NAME`, `Invocation::LocalDtltoCc`, `Invocation::LocalDtltoLd` in `src/cli.rs` (updating exhaustive `Invocation` match arms in `src/cli.rs` unit tests) and dispatch them in `src/main.rs` (including the post-Tokio exhaustive `match invocation`).
4. Implement `src/client/local_dtlto.rs` and expose `#[cfg(unix)] pub mod local_dtlto;` in `src/client/mod.rs`.

### Tests
- `worker::rlib_unpack::tests::stage_local_dtlto_inputs_uses_cache_and_stages_raw_bc`: verifies `.rlib` bitcode unpack + `PureNative` passthrough + raw `.rcgu.o` bitcode staging to `/__shardc__/dtlto/<blake3>.bc` + cache reuse on second call.
- `client::local_dtlto::tests::prepare_rustc_invocation_rewrites_cc_clang_and_direct_lld`: verifies default `cc`, all 4 `-C linker` forms (`-C linker=`, `-Clinker=`, `--codegen linker=`, `--codegen=linker=`), strict `linker-flavor=gnu-lld` vs `gnu-lld-cc`, `@rsp` file expansion containing `-C linker=clang`, `--` flag terminator preservation, and ensures zero auth tokens appear in returned env.
- `client::local_dtlto::tests::bwrap_args_mount_canonical_dtlto_and_skip_virtual_and_file_roots`: verifies `bwrap` argv construction skips `proc`/`dev`/`sys`/`lost+found`/`__shardc__` and non-dir regular files, adds `--ro-bind <stage_dir> /__shardc__/dtlto`, and avoids duplicating `-flavor gnu`.
- `client::local_dtlto::tests::parse_local_dist_file_handles_relative_and_absolute_paths_with_confinement`: verifies relative `-o`/`index` paths resolve against `host_cwd` (NOT `dist_file_path.parent()`), rejects `..` escapes, confines `primary`/`import` to `/__shardc__/dtlto`, and computes `primary_bc_raw_size` + `cluster_affinity_digest`.
- `client::local_dtlto::tests::streaming_o_materializer_verifies_blake3_size_and_elf_header`: verifies streaming Zstd decode >512 KiB (proving no `decompress_bitcode_inline` cap!), BLAKE3 mismatch rejection, and non-`ET_REL` ELF rejection.
- `cli::tests::parse_invocation_recognizes_local_dtlto_cc_and_ld_shims`: verifies `shardc-local-dtlto-cc` and `ld.lld` `argv[0]` dispatch.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --lib worker::rlib_unpack::tests::stage_local_dtlto`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --lib client::local_dtlto::tests`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --lib cli::tests::parse_invocation_recognizes_local_dtlto`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets`

**Commit:** `feat(m6b): add client local_dtlto driver, host RlibUnpackCache staging, and bwrap/cc shims`

---

## Phase 4: `wrap.rs` Eligibility, Thin-Target Stub Safety & Mock-S3 E2E Tests

**Goal:** Wire `--thinlto-leader <remote|local|auto>` eligibility, thin-target stub safety, and trace telemetry into `src/client/wrap.rs`, and prove end-to-end hybrid local-leader linking + byte-identical Cloud ThinLTO Object Cache sharing in `tests/m6b_hybrid_local_leader_e2e.rs`.

**Edit:**
- `src/client/remote_link.rs`
- `src/client/wrap.rs`
- `tests/m6b_hybrid_local_leader_e2e.rs` *(new)*

### Contracts

#### 1. `src/client/remote_link.rs`
Add pure eligibility decision helper (100% unit-testable on all platforms):
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalDtltoDecision {
    UseLocalLeader { hydrate_stubs: bool },
    UseRemoteLeader(&'static str),
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_local_dtlto_leader(
    mode: crate::config::ThinLtoLeaderMode,
    is_linux_host: bool,
    is_remote_link: bool,
    is_proc_macro: bool,
    linker_plugin_lto: bool,
    host_triple: &str,
    target_triple: &str,
    llvm_version: &str,
    has_stub_inputs: bool,
    caps: Option<&ClusterCapabilities>,
) -> LocalDtltoDecision
```
Exact rules:
1. If `mode == ThinLtoLeaderMode::Remote` -> `UseRemoteLeader("mode_remote")`.
2. If `!is_linux_host` -> `UseRemoteLeader("non_linux_host")`.
3. If `!is_remote_link || is_proc_macro` -> `UseRemoteLeader("not_eligible_link")`.
4. If `!linker_plugin_lto` -> `UseRemoteLeader("no_linker_plugin_lto")`.
5. If `target_triple != host_triple || !SUPPORTED_DTLTO_TARGETS.contains(&target_triple)` -> `UseRemoteLeader("unsupported_target")`.
6. Parse `llvm_major = parse_llvm_major(llvm_version)`; if `llvm_major < 22` -> `UseRemoteLeader("llvm_too_old")`.
7. Check `caps`:
   - Must have `c.supports_client_dtlto == true`, else `UseRemoteLeader("coordinator_no_client_dtlto")`.
   - Must have `c.dtlto_peer_targets.iter().any(|(m, t)| *m == llvm_major && t == target_triple)`, else `UseRemoteLeader("no_matching_dtlto_peers")`.
8. Check `has_stub_inputs`:
   - If `has_stub_inputs && mode == ThinLtoLeaderMode::Auto` -> `UseRemoteLeader("thin_target_stubs_auto")`.
   - If `has_stub_inputs && mode == ThinLtoLeaderMode::Local` -> `UseLocalLeader { hydrate_stubs: true }`.
   - If `!has_stub_inputs` -> `UseLocalLeader { hydrate_stubs: false }`.

#### 2. `src/client/wrap.rs`
1. **Unblock `--no-thin-target` / materialized-target builds (`src/client/wrap.rs:1984-2031`):**
   - In `Classification::RemoteLinkable`, compute:
     ```rust
     let want_local_dtlto_candidate = cfg!(target_os = "linux")
         && config.client.thinlto_leader != ThinLtoLeaderMode::Remote
         && remote.linker_plugin_lto
         && matches!(
             remote.remote_link_kind,
             RemoteLinkKind::Bin | RemoteLinkKind::Test | RemoteLinkKind::Cdylib
         );
     ```
   - Only take the early `remote_link_disabled` return when `!want_remote_link && !want_local_dtlto_candidate`.
   - Carry `let allow_remote_link_fallback = want_remote_link;` down to line 2944 so that whenever local-leader DTLTO is declined (by `decide_local_dtlto_leader`, prereq probe, or bridge startup) and `!allow_remote_link_fallback`, `wrap.rs` cleanly returns `run_shardable_or_local_fallback(...)` with that reason (preserving `--no-thin-target` local-link semantics instead of sending the link to a remote worker!).
2. **Local-leader DTLTO dispatch (right BEFORE remote-link sysroot preparation at line 2944):**
   - When `config.client.thinlto_leader != ThinLtoLeaderMode::Remote`, obtain effective `ClusterCapabilities`: use `daemon_caps.clone()` if `daemon.is_some()`, or query `GetClusterStatus` directly via `CoordinatorClientTransport` when `daemon.is_none()` (non-daemon mode).
   - Evaluate `decide_local_dtlto_leader(...)` with `cfg!(target_os = "linux")`, `is_remote_link`, `classified.is_proc_macro_crate`, `classified.linker_plugin_lto`, `&toolchain.host_triple`, `&target_triple`, `&toolchain.llvm_version`, `resolved_deps.has_stub_inputs()`, and `effective_caps.as_ref()`.
   - Match on `LocalDtltoDecision`:
     - `UseRemoteLeader(reason)`: if `!allow_remote_link_fallback`, record `local_only` and return `run_shardable_or_local_fallback(...)` with `reason`; else continue to remote-link sysroot preparation.
     - `UseLocalLeader { hydrate_stubs }`: log `tracing::debug!(hydrate_stubs, "selected local-leader DTLTO")` on all platforms and compute `let local_reason = if hydrate_stubs { "local_dtlto_leader_hydrate" } else { "local_dtlto_leader" };` (ensuring `hydrate_stubs` is read in live non-test code on all platforms under `-D warnings`!). Under `#[cfg(target_os = "linux")]` (gating all `crate::client::local_dtlto::*` imports with `#[cfg(target_os = "linux")]` so macOS and Windows compile cleanly with `-D warnings`!):
       1. Resolve host `rustc_sysroot` via existing `resolve_rustc_sysroot_from_probed_or_local(&toolchain, rustc_path, cwd, client_env, inherit_os_env).await` (reusing already-resolved sysroot if present). If `None`, fall through (to remote-leader DTLTO if `allow_remote_link_fallback`, else `run_shardable_or_local_fallback`).
       2. Probe `probe_local_dtlto_prereqs(&rustc_sysroot, &toolchain.host_triple, llvm_major)`:
          - On `Err(reason)`: log at `debug` (or `warn` in `Local` mode) and fall through (to remote-leader DTLTO if `allow_remote_link_fallback`, else `run_shardable_or_local_fallback`).
       3. Build `precomputed_rlib_digests: HashMap<PathBuf, String>` from non-stub `.rlib` entries in `resolved_deps.files` (`fs::canonicalize(&dep.local_path) -> dep.digest`). (Any stubs hydrated by `run_local_with_dag` into an isolated overlay are hashed on demand by `RlibUnpackCache::resolve_immutable_rlib_digest`.)
       4. Resolve client cache root `rlib_cache_dir` (`dirs::cache_dir()` / `XDG_CACHE_HOME` -> `<cache>/shardc/client`, fallback `<temp_dir>/shardc-client-cache`).
       5. Start `ActiveLocalDtltoBridge::start(...)`:
          - On `Err(err)`: log warning and fall through (to remote-leader DTLTO if `allow_remote_link_fallback`, else `run_shardable_or_local_fallback`).
       6. Run local `rustc` through **`run_local_with_dag`** (single hydration + DAG-recording path — NO duplicate hydration!):
          - Add an optional `local_dtlto_hook` parameter to `run_local_with_dag` (`Option<&ActiveLocalDtltoBridge>` on Linux, `Option<()>` with `let _ = local_dtlto_hook;` on non-Linux, passing `None` at all existing call sites) and pass `Some(local_reason)`.
          - Inside `run_local_with_dag`, AFTER `hydrate_for_local_invocation_isolated` computes `base_args` (which already contains `overlay.rewritten_args` when stubs were hydrated in `Local` mode, and fails closed on `MissingStubs`!), invoke `bridge.prepare_rustc_invocation(base_args, cwd)` -> `(final_args, extra_env)`, pass `final_args` to `rustc` (which `apply_local_driver_args` at `:7431` re-compacts if >64 KiB), and append `extra_env` to the child command (which `run_local_with_dag` already strips `SHARDC_AUTH_TOKEN` from at `:7449`!).
       7. Call `let dtlto_telemetry = bridge.shutdown().await;`.
       8. Record trace fields on `trace`:
          - `t.set_link_mode(Some("local_dtlto_leader"));`
          - `if let Some(dt) = dtlto_telemetry.clone() { t.merge_remote_stats(&crate::client::trace::RemoteTraceStats { dtlto_telemetry: Some(dt), ..Default::default() }); }`
          - `if dtlto_telemetry.as_ref().is_some_and(|dt| dt.jobs > 0 && dt.fallback_reason.is_empty()) { t.set_outcome("remote_miss", None); } else { t.set_outcome("local_only", dtlto_telemetry.and_then(|dt| (!dt.fallback_reason.is_empty()).then_some(dt.fallback_reason))); }`
       9. Return the `WrapOutput`.

### Steps
1. Add `LocalDtltoDecision` and `decide_local_dtlto_leader` to `src/client/remote_link.rs`.
2. Add optional `local_dtlto` hook parameter to `run_local_with_dag` (passing `None` at all existing call sites) and wire `decide_local_dtlto_leader` + `ActiveLocalDtltoBridge` + trace recording into `run_wrap` in `src/client/wrap.rs` (gating all `local_dtlto` imports on `#[cfg(target_os = "linux")]`).
3. Create `tests/m6b_hybrid_local_leader_e2e.rs` with an in-process mock S3 server (asserting `X-Amz-SignedHeaders=content-length%3Bhost` AND exact `Content-Length` match on client PUTs!), real coordinator + real LinuxNs peer worker(s):
   - **Test 1 (`m6b_local_leader_distributes_and_shares_cloud_cache_with_remote_leader`):**
     - Skip cleanly if local host lacks `bwrap`, `rustc` LLVM >= 22, bundled `rust-lld --thinlto-distributor`, or matching `clang-<major>` (same gate as `tests/m2_dtlto_s3_data_plane_e2e.rs`).
     - Steps A, B, and C share an explicit `--target-dir` / `CARGO_TARGET_DIR` and build with `--release` and `RUSTFLAGS="-C debuginfo=0 -C linker-plugin-lto -C link-arg=-fuse-ld=lld"` (omitting `DW_AT_comp_dir` so local-compiled and remote-compiled `app_bin` `.rcgu.o` bitcode are byte-identical, matching `tests/m2_dtlto_s3_data_plane_e2e.rs`) so Step B and Step C relink the exact same compiled `.rlib`s and bitcode from Step A.
     - Step A: Build a multi-crate Rust binary using **`--thinlto-leader local`** against Coordinator + Mock S3 + Peer Worker:
       - Assert binary links locally, executes with expected output.
       - Assert mock S3 received client transient pack/blob PUTs WITH `X-Amz-SignedHeaders=content-length%3Bhost` and matching `Content-Length`, AND all transient S3 objects were eagerly deleted after completion.
       - Assert trace shows `link_mode == "local_dtlto_leader"`, `dtlto_telemetry.jobs > 0`, `dtlto_telemetry.misses > 0`.
       - Assert peer worker actually executed the ThinLTO backend jobs.
     - Step B: Remove only the linked output binary (keeping the exact same compiled `.rlib`s on disk) and relink the binary using **`--thinlto-leader remote`** (remote worker leader) against the SAME Coordinator + Mock S3:
       - Assert **100% Cloud ThinLTO Object Cache hits** (`dtlto_telemetry.hits == dtlto_telemetry.jobs`, `dtlto_telemetry.misses == 0`) — proving byte-identical `/__shardc__/dtlto/<blake3>.bc` cache sharing between local-client leader and remote-worker leader!
     - Step C: Remove only the linked output binary again and relink using **`--thinlto-leader local`** (warm local `.rlib` cache + warm Cloud ThinLTO Object Cache):
       - Assert **100% Cloud ThinLTO Object Cache hits** (`dtlto_telemetry.hits == dtlto_telemetry.jobs`, `dtlto_telemetry.misses == 0`) and ZERO transient S3 uploads!
   - **Test 2 (`m6b_auto_mode_skips_local_leader_on_thin_target_stubs_and_local_mode_hydrates`):**
     - Verifies `auto` mode with thin-target stubs routes to remote-leader DTLTO without local hydration, while `local` mode hydrates stubs via `run_local_with_dag` and succeeds without ever linking a stub file.

### Tests
- `client::remote_link::tests::decide_local_dtlto_leader_matrix`: tests all 8 decision rules (`Remote`, non-Linux, proc-macro, no `linker-plugin-lto`, unsupported target, LLVM < 22, `!supports_client_dtlto`, no matching peers, `Auto` + stubs -> remote, `Local` + stubs -> `hydrate_stubs: true`, `Auto` + materialized -> `hydrate_stubs: false`).
- `tests/m6b_hybrid_local_leader_e2e.rs`: full mock-S3 E2E tests (local leader -> remote leader 100% cache sharing, warm local leader 100% cache hit, exact signed `Content-Length` verification, eager S3 transient cleanup, and thin-target stub safety).

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --lib client::remote_link::tests::decide_local_dtlto_leader`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --test m6b_hybrid_local_leader_e2e`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --test m2_dtlto_s3_data_plane_e2e`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets`

**Commit:** `feat(m6b): wire hybrid local-leader DTLTO in wrap.rs with thin-target stub safety and E2E tests`
