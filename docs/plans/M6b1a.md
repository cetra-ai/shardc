# Milestone 6b-1a — Core BwoB Foundations (Stub Codec, Wire/Config, Coordinator `omit_output_blobs`, Stub-Aware Hash Cache & Bidirectional DAG)

## Summary

Milestone 6b-1a implements and verifies the foundational BwoB building blocks required before wiring full client-side stub emission and on-demand hydration in Milestone 6b-1b:
1. A canonical, fixed-size (108-byte), checksum-verified `MRSTUB01` userspace stub codec (`src/stub.rs`) with atomic stub writing and lock-free atomic hydration preserving original stub `mtime`.
2. Additive proto3 `omit_output_blobs` flags on `ExecuteRequest` and `GetActionResultRequest` (non-keyed; preserving 100% `ActionKey` sharing between BwoB and non-BwoB clients) and `ClientConfig.bwob: Option<bool>` (`MANY_RUSTS_BWOB`, `resolved_bwob`, `client_bin_dir`).
3. Coordinator-side `omit_output_blobs` support in `GetActionResult`, `Execute` (cache hit, pipelined metadata, unsharded completion, and sharded assembler completion), suppressing bulk inline bytes for stub-eligible outputs (`.rlib`, `.rmeta`, `.so`, `.dylib`) while continuing to inline small `.d` dep-info files.
4. Dependency/target-scoped stub-aware file inspection (`FileHashCache::inspect_dep_file`, `DaemonRequest::InspectDepFiles`, leaving raw `hash_file` untouched for `src/`/`out/`/`native/` files) and bidirectional `.rmeta` ↔ `.rlib` pairing in `DagStore` preserving unsubstituted `.rlib` direct edges, upgrading transitive `.rmeta` edges on linking invocations (`prefer_rmeta = false`), and including companion `.rmeta` files for nightly `-Z embed-metadata=no`.

## Prerequisites

- `main` at `927d5b7` (Milestones 6a-1 and 6a-2 merged).
- All builds, `cargo clippy`, and `cargo test` commands run remotely on `precision-5770-vm` (never locally on `ragnarok`).

## Read first

- `docs/DESIGN_BWOB.md` §3.2.B (`Userspace Stubs, Bidirectional DAG, Hydration & Isolation`), §3.3 (`Wire Protocol Extensions`), §4, §5.1, §6 (`Milestone 6b-1`).
- `proto/many_rusts.proto` (`GetActionResultRequest`, `ExecuteRequest`).
- `src/config.rs` (`ClientConfig`, `Config::load_with_env`, `Config::client_*_dir`).
- `src/action_key.rs` (`compute_action_key`).
- `src/coordinator/service.rs` (`collect_inline_outputs_blocking`, `try_lookup_single_key`, `lookup_action_cache_entry`, `get_action_result`, `handle_w0_terminal_event`, `run_execute_task` lines 2190–2400).
- `src/client/cache.rs` (`FileHashCache`, `FileStatStamp`, `LruMap`, `is_racy_mtime`).
- `src/client/dag.rs` (`ArtifactKind`, `DepEntry`, `RmetaPair`, `ResolvedDepFile`, `ResolvedDeps`, `DagStore`).
- `src/client/daemon.rs` (`DaemonRequest::HashFiles`, `DaemonResponse::HashedFiles`, `DaemonClient::hash_files`).
- `src/client/wrap.rs` (`pre_hash_direct_externs`, `record_emitted_rmeta_pairs`, `maybe_record_local_json_artifact`).

## What it is, and what it is not

**What it is:**
- `src/stub.rs`: `MRSTUB01` codec, integrity checksum, `is_stub_eligible_output`, atomic stub writer, atomic `mtime`-preserving hydrator, and full unit tests.
- `proto/many_rusts.proto` + `src/config.rs` + `src/action_key.rs`: `omit_output_blobs` wire fields, `ClientConfig.bwob` + `MANY_RUSTS_BWOB` + `resolved_bwob` + `client_bin_dir`, and `ActionKey` invariance test.
- `src/coordinator/service.rs`: Coordinator honors `omit_output_blobs = true` across `GetActionResult`, `Execute` cache hits, `Execute` completion (unsharded & sharded), and `PipelinedMetadata` while still inlining `.d` files and pinning/caching all outputs in CAS.
- `src/client/cache.rs` + `src/client/daemon.rs` + `src/client/dag.rs` + `src/client/wrap.rs` + `src/client/collect.rs`: Stub-aware `DepFileInfo` inspection (strictly scoped to dependency/target artifacts), `InspectDepFiles` UDS RPC, bidirectional `.rmeta` ↔ `.rlib` pairing, unsubstituted `.rlib` direct-edge preservation, linking-mode `.rmeta -> .rlib` upgrade + companion `.rmeta` inclusion (`-Z embed-metadata=no`), and `ResolvedDepFile` stub/size/glibc metadata.

**What it is not (deferred to Milestone 6b-1b):**
- Client sending `omit_output_blobs = true` or writing `MRSTUB01` stubs for remote outputs.
- Stub-safe separation of stubbed inputs from uploadable files in `collect.rs`/`daemon.rs`/`wrap.rs` and speculative-hedge suppression.
- Unconditional pre-local on-demand hydration (`rustc`, `clippy-driver`, Milestone 5b, `many-rusts-rustdoc`), `--bwob`/`--no-bwob` CLI flags, `many-rusts cargo` `<resolved_target_dir>/bwob` isolation, `many-rusts hydrate`, and full BwoB E2E tests.

## Decisions this plan relies on

| ID | Summary |
|---|---|
| `DESIGN_BWOB` §3.2.B | `MRSTUB01` fixed-version canonical binary stub carrying real BLAKE3 digest, real `size_bytes`, `is_executable`, `artifact_kind`, optional `linked_glibc`, and integrity checksum; atomic hydration preserves original stub `mtime` via `std::fs::FileTimes`. |
| `DESIGN_BWOB` §3.2.B | Stub parsing is scoped strictly to dependency/target artifacts (never `src/`, `out/`, or `native/` files) so source fixtures starting with `MRSTUB01` are never misread as CAS stubs. |
| `DESIGN_BWOB` §3.2.B | Bidirectional `.rmeta` ↔ `.rlib` DAG pairing (`rlib -> RmetaPair` and `rmeta -> RlibPair`), preserving unsubstituted `.rlib` direct edges during `prefer_rmeta = true`, upgrading transitive `.rmeta` edges to `.rlib` under `prefer_rmeta = false`, and including companion `.rmeta` on linking runs for `-Z embed-metadata=no`. |
| `DESIGN_BWOB` §3.2.B, §5.1 | BwoB defaults to enabled in `many-rusts cargo` and disabled in direct raw `RUSTC_WRAPPER` (`client.bwob: Option<bool> = None`, `resolved_bwob(is_cargo_subcommand)`). |
| `DESIGN_BWOB` §3.3 | `omit_output_blobs` is additive on `ExecuteRequest` and `GetActionResultRequest` and is never hashed into `ActionKey` (`many-rusts-action-key-v2`). |

## Versions

Zero new crate dependencies (`Cargo.toml` and `Cargo.lock` unchanged). Uses existing `blake3`, `tempfile`, `serde`, and Rust std `std::fs::FileTimes` (`File::set_times`).

## Phase Dependency Graph

```text
Wave 1:   6b1a.1 (src/stub.rs + src/lib.rs)   ||   6b1a.2 (proto + config + action_key + mechanical stubs)   [PARALLEL]
            │                                        │
            ├────────────────────┬───────────────────┘
            ▼                    ▼
Wave 2:   6b1a.3 (Coordinator omit_output_blobs)  ||  6b1a.4 (Stub-aware FileHashCache + InspectDepFiles + Bidirectional DagStore)  [PARALLEL]
```

**Disjoint Edit lists:**
- Wave 1:
  - **6b1a.1:** `src/stub.rs` (new), `src/lib.rs`.
  - **6b1a.2:** `proto/many_rusts.proto`, `src/config.rs`, `src/action_key.rs`, `src/coordinator/state.rs`, `src/coordinator/service.rs`, `src/client/daemon.rs`, `src/client/wrap.rs`, `tests/m3_cluster_e2e.rs`, `tests/m4a2_sched_opt_e2e.rs`, `tests/m4a_perf_pipelining_e2e.rs`, `tests/m4b_cross_compile_e2e.rs`, `tests/m5a2_remote_rlib_sharding_e2e.rs`.
- Wave 2:
  - **6b1a.3:** `src/coordinator/service.rs`.
  - **6b1a.4:** `src/client/cache.rs`, `src/client/dag.rs`, `src/client/daemon.rs`, `src/client/collect.rs`, `src/client/wrap.rs`.

---

## Phase 6b1a.1 — `MRSTUB01` Userspace Stub Codec & Atomic `mtime`-Preserving Hydrator

**Goal:** Implement the canonical 108-byte `MRSTUB01` binary stub codec with BLAKE3 integrity checksum, stub-eligibility helper, atomic stub writer, and lock-free atomic hydrator preserving original stub `mtime`.

**Edit:**
- `src/stub.rs` (new)
- `src/lib.rs`

**Contracts:**

1. `src/lib.rs`: add `pub mod stub;`.

2. `src/stub.rs` binary wire layout (exact 108-byte fixed layout — implement verbatim):
```rust
pub const STUB_MAGIC: &[u8; 8] = b"MRSTUB01";
/// Fixed byte length of every canonical `MRSTUB01` stub file on disk:
/// - `[0..8]`   : magic `b"MRSTUB01"` (8 bytes)
/// - `[8]`      : `artifact_kind` u8 (`0=Other, 1=Rlib, 2=Rmeta, 3=So, 4=Dylib`)
/// - `[9]`      : `is_executable` u8 (`0` or `1`)
/// - `[10]`     : `has_linked_glibc` u8 (`0` or `1`)
/// - `[11]`     : `reserved` u8 (must be `0`)
/// - `[12..20]` : `size_bytes` u64 little-endian
/// - `[20..24]` : `linked_glibc_major` u32 LE (`0` when `has_linked_glibc == 0`)
/// - `[24..28]` : `linked_glibc_minor` u32 LE (`0` when `has_linked_glibc == 0`)
/// - `[28..92]` : `digest` 64-byte lowercase ASCII BLAKE3 hex of real artifact bytes
/// - `[92..108]`: 16-byte integrity checksum = first 16 bytes of `blake3::hash(&buf[0..92])`
pub const STUB_FILE_LEN: usize = 108;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StubArtifactKind {
    Other = 0,
    Rlib = 1,
    Rmeta = 2,
    So = 3,
    Dylib = 4,
}

impl StubArtifactKind {
    pub fn from_path(path: &Path) -> Self {
        match path.extension().and_then(|e| e.to_str()) {
            Some("rlib") => Self::Rlib,
            Some("rmeta") => Self::Rmeta,
            Some("so") => Self::So,
            Some("dylib") => Self::Dylib,
            _ => Self::Other,
        }
    }

    pub fn from_tag(tag: u8) -> anyhow::Result<Self> {
        match tag {
            0 => Ok(Self::Other),
            1 => Ok(Self::Rlib),
            2 => Ok(Self::Rmeta),
            3 => Ok(Self::So),
            4 => Ok(Self::Dylib),
            _ => anyhow::bail!("invalid MRSTUB01 artifact_kind tag: {tag}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StubMetadata {
    pub digest: String,
    pub size_bytes: u64,
    pub is_executable: bool,
    pub artifact_kind: StubArtifactKind,
    pub linked_glibc: Option<(u32, u32)>,
}

/// Returns `true` when `rel_path` has a stub-eligible intermediate extension
/// (`.rlib`, `.rmeta`, `.so`, `.dylib`). Never returns `true` for `.d` dep-info files,
/// `.a` staticlibs, or extensionless binaries.
pub fn is_stub_eligible_output(rel_path: &str) -> bool {
    matches!(
        Path::new(rel_path).extension().and_then(|e| e.to_str()),
        Some("rlib" | "rmeta" | "so" | "dylib")
    )
}

pub fn encode_stub(meta: &StubMetadata) -> anyhow::Result<[u8; STUB_FILE_LEN]>;
pub fn decode_stub(bytes: &[u8]) -> anyhow::Result<StubMetadata>;

/// Inspects `path` without reading large files: returns `Ok(None)` immediately if `path`
/// is not a regular file or `meta.len() != STUB_FILE_LEN as u64`, or if the 108 bytes do
/// not decode as a valid `MRSTUB01` stub. Returns `Err` only on I/O errors (e.g. `NotFound`,
/// permission denied).
pub fn read_stub_file(path: &Path) -> anyhow::Result<Option<StubMetadata>>;

/// Atomically writes a valid `MRSTUB01` stub to `dest` (creating parent dirs if needed,
/// writing via `NamedTempFile::new_in(parent)`, setting mode `0o755` if `meta.is_executable`
/// else `0o644`, flushing, and calling `persist(dest)`).
pub fn write_stub_atomic(dest: &Path, meta: &StubMetadata) -> anyhow::Result<()>;

/// Lock-free, atomic in-place hydration of `stub_path` with `real_bytes`, preserving the
/// stub's original `mtime` and applying `0o755` / `0o644` permissions from `expected`.
///
/// Behavior:
/// 1. Verify `real_bytes.len() as u64 == expected.size_bytes` and
///    `blake3::hash(real_bytes).to_hex().as_str() == expected.digest`.
/// 2. Inspect `stub_path` via `fs::symlink_metadata`:
///    - If `stub_path` is already hydrated (not a valid `MRSTUB01` stub on disk, e.g. a
///      concurrent process already replaced it with the real file): return `Ok(false)`.
///    - Verify the on-disk stub's decoded digest matches `expected.digest` (if a different
///      stub replaced it concurrently, bail with mismatch).
///    - Capture `orig_mtime = stub_meta.modified()?`.
/// 3. Write `real_bytes` to `NamedTempFile::new_in(parent)`, flush, set permissions
///    (`0o755` if `expected.is_executable` else `0o644`), apply
///    `FileTimes::new().set_modified(orig_mtime)` via `tmp.as_file().set_times(...)`,
///    and atomically `tmp.persist(stub_path)`.
/// 4. Return `Ok(true)`.
pub fn hydrate_stub_atomic(
    stub_path: &Path,
    expected: &StubMetadata,
    real_bytes: &[u8],
) -> anyhow::Result<bool>;
```

**Steps:**
1. Create `src/stub.rs` implementing `STUB_MAGIC`, `STUB_FILE_LEN`, `StubArtifactKind`, `StubMetadata`, `is_stub_eligible_output`, `encode_stub`, `decode_stub`, `read_stub_file`, `write_stub_atomic`, and `hydrate_stub_atomic`.
   - In `encode_stub`: validate `CasStore::validate_digest(&meta.digest)?;`, fill bytes `[0..92]` strictly per layout, compute `blake3::hash(&buf[..92])`, copy first 16 bytes into `[92..108]`.
   - In `decode_stub`: check `bytes.len() == STUB_FILE_LEN`, check `&bytes[..8] == STUB_MAGIC`, check `bytes[11] == 0`, check `bytes[9] <= 1`, `bytes[10] <= 1`, verify 16-byte BLAKE3 checksum over `&bytes[..92]` BEFORE trusting fields, verify `linked_glibc_major == 0 && linked_glibc_minor == 0` when `has_linked_glibc == 0`, validate UTF-8 + `CasStore::validate_digest` on `&bytes[28..92]`, decode `StubArtifactKind::from_tag(bytes[8])?`.
   - In `read_stub_file`: use `fs::symlink_metadata(path)?`; if `!meta.file_type().is_file() || meta.len() != STUB_FILE_LEN as u64`, return `Ok(None)`. Open and read up to `STUB_FILE_LEN + 1` bytes; if `buf.len() != STUB_FILE_LEN`, return `Ok(None)`; return `Ok(decode_stub(&buf).ok())`.
   - In `write_stub_atomic`: normalize parent via `let parent = dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));`, call `fs::create_dir_all(parent)?`, write via `NamedTempFile::new_in(parent)?`, set permissions, flush, and persist.
   - In `hydrate_stub_atomic`: normalize `parent` the same way (`filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))`), reject `!stub_meta.file_type().is_file()` cleanly with `anyhow::bail!` (rejecting symlinks, directories, FIFOs, sockets, and missing files); when `stub_meta.len() != STUB_FILE_LEN as u64` (already replaced by a real non-108-byte file), return `Ok(false)` immediately; when `stub_meta.len() == STUB_FILE_LEN as u64`, open `let file = fs::File::open(stub_path)?;`, capture `orig_mtime = file.metadata()?.modified()?` from that open handle (ensuring `orig_mtime` belongs to the exact decoded stub inode), read at most `STUB_FILE_LEN + 1` bytes via `Read::take(file, (STUB_FILE_LEN + 1) as u64)` — if `buf.len() != STUB_FILE_LEN` or `decode_stub(&buf)` fails (replaced concurrently or real 108-byte file), return `Ok(false)`; if `decode_stub` succeeds and `on_disk.digest != expected.digest`, bail; otherwise replace atomically with preserved `orig_mtime`.
2. Export `pub mod stub;` in `src/lib.rs`.
3. Add comprehensive unit tests in `src/stub.rs`.

**Tests:**
- `stub::tests::encode_decode_roundtrip_with_and_without_glibc` — round-trips all `StubArtifactKind` variants, `is_executable` true/false, `linked_glibc` `None` and `Some((2, 35))`, and checks exact length `108`.
- `stub::tests::decode_rejects_corrupted_truncated_and_invalid_fields` — verifies rejection of flipped bit in payload/checksum, wrong magic, wrong length, non-zero reserved byte, non-zero glibc when `has_linked_glibc == 0`, uppercase/invalid digest, invalid `artifact_kind` tag, invalid bool byte.
- `stub::tests::is_stub_eligible_output_classifies_extensions` — true for `.rlib`, `.rmeta`, `.so`, `.dylib`; false for `.d`, `.a`, extensionless binary, `.o`.
- `stub::tests::write_and_hydrate_stub_atomic_preserves_mtime_and_permissions` — writes a stub, backdates its `mtime` by 120 seconds, hydrates with real bytes, asserts real content matches, `is_executable` mode (`0o755` vs `0o644`) matches, `mtime` equals the exact backdated `mtime`, and a second `hydrate_stub_atomic` call returns `Ok(false)` without modifying the file.
- `stub::tests::hydrate_stub_rejects_size_and_digest_mismatch` — verifies error and untouched stub on disk when `real_bytes` size or BLAKE3 digest mismatches `expected`.
- `stub::tests::read_stub_file_skips_non_stub_files_and_symlinks` — verifies `Ok(None)` for regular real `.rlib` files (different size and same 108-byte non-stub size) and symlinks.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib stub::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6b1a): add MRSTUB01 userspace stub codec and mtime-preserving hydrator`

---

## Phase 6b1a.2 — Proto `omit_output_blobs`, `ClientConfig.bwob` & Mechanical Stubs

**Goal:** Add additive `omit_output_blobs` proto fields to `ExecuteRequest` and `GetActionResultRequest`, add `ClientConfig.bwob: Option<bool>` (`MANY_RUSTS_BWOB`, `resolved_bwob`, `client_bin_dir`), verify `ActionKey` ignores `omit_output_blobs`, and update all existing struct literals.

**Edit:**
- `proto/many_rusts.proto`
- `src/config.rs`
- `src/action_key.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`
- `tests/m3_cluster_e2e.rs`
- `tests/m4a2_sched_opt_e2e.rs`
- `tests/m4a_perf_pipelining_e2e.rs`
- `tests/m4b_cross_compile_e2e.rs`
- `tests/m5a2_remote_rlib_sharding_e2e.rs`

**Contracts:**

1. `proto/many_rusts.proto` additive fields:
```protobuf
message GetActionResultRequest {
  string action_key = 1;
  optional string secondary_action_key = 2;
  bool omit_output_blobs = 3;
}

message ExecuteRequest {
  // ... existing fields 1..=19 unchanged ...
  bool omit_output_blobs = 20; // non-keyed; never hashed into ActionKey
}
```

2. `src/config.rs` additions:
- Add `pub bwob: Option<bool>` to `ClientConfig` (default `None` in `ClientConfig::default()`).
- In `Config::load_with_env`:
  ```rust
  if let Some(val) = env("MANY_RUSTS_BWOB") {
      config.client.bwob = Some(parse_env_bool("MANY_RUSTS_BWOB", &val)?);
  }
  ```
- On `Config`:
  ```rust
  /// Resolves whether BwoB is enabled: `client.bwob` when explicitly set (TOML/env/CLI),
  /// otherwise `true` for `many-rusts cargo` and `false` for direct raw `RUSTC_WRAPPER`.
  pub fn resolved_bwob(&self, is_cargo_subcommand: bool) -> bool {
      self.client.bwob.unwrap_or(is_cargo_subcommand)
  }

  pub fn client_bin_dir(&self) -> PathBuf {
      self.resolved_data_dir().join("client").join("bin")
  }
  ```

**Steps:**
1. Add `omit_output_blobs` fields to `GetActionResultRequest` (tag `3`) and `ExecuteRequest` (tag `20`) in `proto/many_rusts.proto`.
2. Add `bwob: Option<bool>`, `MANY_RUSTS_BWOB` env parsing, `resolved_bwob`, and `client_bin_dir` in `src/config.rs`, plus unit test.
3. Add `omit_output_blobs: false` to all existing `ExecuteRequest` and `GetActionResultRequest` struct literals across the files in **Edit** (and `bwob: None` in `src/client/daemon.rs` if `ClientConfig` is constructed without `..Default::default()`).
4. Add unit test `action_key::tests::action_key_ignores_omit_output_blobs` in `src/action_key.rs`.

**Tests:**
- `config::tests::config_bwob_defaults_env_toml_and_bin_dir` — verifies `bwob == None` default, `resolved_bwob(true) == true`, `resolved_bwob(false) == false`, TOML `bwob = false` / `bwob = true`, `MANY_RUSTS_BWOB=0` / `MANY_RUSTS_BWOB=1` overriding TOML, invalid bool rejected, and `client_bin_dir()` == `<data_dir>/client/bin`.
- `action_key::tests::action_key_ignores_omit_output_blobs` — verifies `compute_action_key` returns identical digests for `omit_output_blobs: false` vs `true`.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib config::tests` passes.
  - `cargo test --lib action_key::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6b1a): add omit_output_blobs proto fields and client.bwob config`

---

## Phase 6b1a.3 — Coordinator `omit_output_blobs` Output Omission

**Goal:** Honor `omit_output_blobs` across Coordinator `GetActionResult`, `Execute` (cache hits, pipelined metadata, unsharded completion, and sharded assembler completion) so stub-eligible outputs (`.rlib`, `.rmeta`, `.so`, `.dylib`) omit bulk inline bytes while `.d` dep-info files continue inlining and all outputs remain verified and pinned in CAS.

**Edit:**
- `src/coordinator/service.rs`

**Contracts:**

1. Update `collect_inline_outputs_blocking`:
```rust
fn collect_inline_outputs_blocking(
    cas: Arc<CasStore>,
    hot_cache: Arc<HotChunkCache>,
    outputs: &[OutputFile],
    mut preloaded: HashMap<String, Vec<u8>>,
    skip_digests: &HashSet<String>,
    omit_stub_eligible: bool,
) -> Vec<InlineBlob>
```
Inside the `for out in outputs` loop, right before checking `out.size_bytes`:
```rust
if omit_stub_eligible && crate::stub::is_stub_eligible_output(&out.rel_path) {
    continue;
}
```
*(All non-stub-eligible outputs such as `.d` dep-info files continue to be inlined whenever `size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES` and within `MAX_INLINE_OUTPUT_TOTAL_BYTES`.)*

2. Thread `omit_output_blobs: bool` into:
- `try_lookup_single_key(state, key, omit_output_blobs: bool)` -> passes `omit_output_blobs` to `collect_inline_outputs_blocking`.
- `lookup_action_cache_entry(state, primary_key, secondary_key, omit_output_blobs: bool)` -> passes `omit_output_blobs` to `try_lookup_single_key`.
- `ExecutionServiceImpl::get_action_result` -> passes `req.omit_output_blobs` to `lookup_action_cache_entry`.
- `run_execute_task`:
  - Cache lookup (`!req.no_cache`): passes `req.omit_output_blobs` to `lookup_action_cache_entry`.
  - Sharded path (`handle_w0_terminal_event`): add `omit_output_blobs: bool` parameter (passed from `req.omit_output_blobs`), forwarded to `collect_inline_outputs_blocking` on assembler `JobEvent::Completed`.
  - Unsharded `JobEvent::PipelinedMetadata`:
    - Always ingest `pm.inline_blob` into CAS (or pin in CAS) and verify digest/size as before!
    - When `pm.inline_blob` is ingested and `data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES`: still populate `state.hot_cache` (so non-BwoB cache hits benefit), **but** only push `blob` into `out_inline` when `!(req.omit_output_blobs && crate::stub::is_stub_eligible_output(&meta.rel_path))`.
    - In the `else` branch (no `pm.inline_blob` from worker): skip reading/building `out_inline` entirely when `req.omit_output_blobs && crate::stub::is_stub_eligible_output(&meta.rel_path)`.
  - Unsharded `JobEvent::Completed`: copy `let omit_output_blobs = req.omit_output_blobs;` before `spawn_blocking(move || ...)` (so `req` is not partially moved inside the `'attempt` loop) and pass `omit_output_blobs` to `collect_inline_outputs_blocking`.
- Note on sharded object delivery (`omit_stub_eligible = false`): both `run_execute_shards_task` (line 1291, streaming CGU `.o` objects for local assembly) AND `run_sharded_attempt` (line 1768, delivering peer shard `.o` objects to the assembler worker via `DeliverShardObjects`) MUST pass `omit_stub_eligible = false` to `collect_inline_outputs_blocking`!

**Steps:**
1. Update `collect_inline_outputs_blocking` with `omit_stub_eligible: bool`.
2. Thread `omit_output_blobs` through `try_lookup_single_key`, `lookup_action_cache_entry`, `get_action_result`, `handle_w0_terminal_event` (and `run_sharded_attempt`), and `run_execute_task` (`PipelinedMetadata`, cache hit, and `Completed`).
3. Add unit tests in `src/coordinator/service.rs`.

**Tests:**
- `coordinator::service::tests::omit_output_blobs_omits_stub_eligible_but_inlines_dep_info_on_execute_and_cache` — runs an `Execute` with `omit_output_blobs = true` producing a small `.rlib`, a small `.rmeta` (including `PipelinedMetadata`), and a small `.d` file:
  - Asserts `PipelinedMetadata` event has `inline_blobs.is_empty()` while metadata digest/size/json_artifact_line are preserved and pinned in CAS.
  - Asserts `Completed` event has `inline_blobs` containing ONLY the `.d` digest (NOT `.rlib` or `.rmeta`), while all outputs are stored in Coordinator CAS and Action Cache.
  - Asserts `GetActionResult` with `omit_output_blobs = true` returns ONLY the `.d` digest in `inline_blobs`, whereas `GetActionResult` with `omit_output_blobs = false` on the exact same `action_key` returns all 3 blobs (`.rlib`, `.rmeta`, `.d`) in `inline_blobs` (proving 100% Action Cache sharing between BwoB and non-BwoB clients!).
  - Also runs a second `Execute` with `omit_output_blobs = true` and `no_cache = false` hitting the Action Cache directly in `run_execute_task`, asserting the `Completed` event returns ONLY the `.d` digest in `inline_blobs`.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib coordinator::service::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6b1a): honor omit_output_blobs on coordinator Execute, PipelinedMetadata, and GetActionResult`

---

## Phase 6b1a.4 — Stub-Aware `FileHashCache`, Daemon `InspectDepFiles` & Bidirectional `DagStore`

**Goal:** Add dependency-scoped stub-aware file inspection to `FileHashCache` and the client daemon, and upgrade `DagStore` to bidirectional `.rmeta` ↔ `.rlib` pairing, unsubstituted `.rlib` direct-edge preservation, and linking-mode `.rmeta -> .rlib` upgrade + companion `.rmeta` inclusion (`-Z embed-metadata=no`).

**Edit:**
- `src/client/cache.rs`
- `src/client/daemon.rs`
- `src/client/dag.rs`
- `src/client/collect.rs`
- `src/client/wrap.rs`

**Contracts:**

1. `src/client/cache.rs` dependency-scoped stub inspection:
```rust
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DepFileInfo {
    /// BLAKE3 digest of the real artifact bytes (embedded digest when `is_stub == true`).
    pub digest: String,
    /// Uncompressed byte length of the real artifact (embedded `size_bytes` when `is_stub == true`).
    pub size_bytes: u64,
    /// `true` when the on-disk file is a valid `MRSTUB01` pointer stub.
    pub is_stub: bool,
    /// Executable permission of the real artifact (embedded `is_executable` when `is_stub == true`).
    pub is_executable: bool,
    /// Optional glibc `(major, minor)` recorded on stubbed host `.so` artifacts.
    pub linked_glibc: Option<(u32, u32)>,
}

/// Inspects a dependency/target artifact without using a daemon cache.
/// NEVER call this on `src/`, `out/`, or `native/` files — use raw hashing for those.
pub fn inspect_dep_file_uncached(path: &Path) -> anyhow::Result<DepFileInfo>;
```
On `FileHashCache`:
- Keep `hash_file(&self, path: &Path) -> anyhow::Result<String>` **100% raw-bytes only** (never parses `MRSTUB01`).
- Add `dep_entries: LruMap<FileStatStamp, DepFileInfo>` inside `FileHashCacheInner`.
- Add `pub fn inspect_dep_file(&self, path: &Path) -> anyhow::Result<DepFileInfo>`:
  - Checks `meta.is_file()`, computes `FileStatStamp`, checks `dep_entries` when `!is_racy_mtime(&meta)` (incrementing `inner.hits += 1` under `#[cfg(test)]` on hit, matching `hash_file`).
  - Uses a shared internal helper `inspect_open_dep_file(file: &mut std::fs::File, before_meta: &std::fs::Metadata, path: &Path) -> anyhow::Result<DepFileInfo>` (shared with `inspect_dep_file_uncached` so both paths behave identically!):
    - If `before_meta.len() == crate::stub::STUB_FILE_LEN as u64`:
      - Read up to `STUB_FILE_LEN + 1` bytes into `buf` (looping on `Read::read` until EOF or `buf.len() == STUB_FILE_LEN + 1`).
      - If `buf.len() == STUB_FILE_LEN` and `Ok(stub) = crate::stub::decode_stub(&buf)`: return `DepFileInfo { digest: stub.digest, size_bytes: stub.size_bytes, is_stub: true, is_executable: stub.is_executable, linked_glibc: stub.linked_glibc }`.
      - Otherwise (either `decode_stub` failed OR the file grew past 108 bytes concurrently): initialize `let mut hasher = blake3::Hasher::new(); hasher.update(&buf); let mut total_read = buf.len() as u64;`, then continue streaming the remainder of `file` to EOF into `hasher` (updating `total_read`) so a concurrently growing file is NEVER truncated to 109 bytes! Return `DepFileInfo { digest: hasher.finalize().to_hex().to_string(), size_bytes: total_read, is_stub: false, is_executable: (before_meta.permissions().mode() & 0o111) != 0, linked_glibc: None }`.
    - Else: stream `file` to EOF into `blake3::Hasher`, returning `DepFileInfo { digest, size_bytes: total_read, is_stub: false, is_executable: (before_meta.permissions().mode() & 0o111) != 0, linked_glibc: None }`.
  - Checks `after_key == before_key && !is_racy_mtime(&after_meta)` before inserting into `dep_entries` (using `self.max_entries`).

2. `src/client/daemon.rs` additive UDS RPC:
- Add to `DaemonRequest`:
  ```rust
  InspectDepFiles {
      paths: Vec<PathBuf>,
  },
  ```
- Add to `DaemonResponse`:
  ```rust
  InspectedDepFiles {
      entries: Vec<Option<DepFileInfo>>,
  },
  ```
- Handle `DaemonRequest::InspectDepFiles { paths }` in `handle_connection` via `spawn_blocking` calling `hash_cache.inspect_dep_file(&path).ok()`.
- Add `pub async fn inspect_dep_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<DepFileInfo>>>` on `DaemonClient` (returning `Ok(Vec::new())` immediately if `paths.is_empty()`).

3. `src/client/dag.rs` bidirectional pairing & stub-aware resolution:
- Add `RlibPair`:
  ```rust
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RlibPair {
      pub filename: String,
      pub digest: String,
  }
  ```
- Validate with `is_valid_rlib_filename(filename: &str) -> bool` (`is_valid_dep_filename(filename) && filename.ends_with(".rlib")`).
- On `DagStore`:
  - `fn rlib_pair_path(&self, rmeta_digest: &str) -> anyhow::Result<PathBuf>` -> `<root>/<ab>/<cd>/<rmeta_digest>.rlib.json`.
  - `pub fn record_rlib_pair(&self, rmeta_digest: &str, rlib_filename: &str, rlib_digest: &str) -> anyhow::Result<()>` (atomic write via `NamedTempFile::new_in(parent)`).
  - `pub fn load_rlib_pair(&self, rmeta_digest: &str) -> anyhow::Result<Option<RlibPair>>` (validates `pair.digest` and `is_valid_rlib_filename(&pair.filename)`).
  - `pub fn record_bidirectional_pair(&self, rlib_filename: &str, rlib_digest: &str, rmeta_filename: &str, rmeta_digest: &str) -> anyhow::Result<()>` validating BOTH digests (`CasStore::validate_digest`) and BOTH filenames (`is_valid_rlib_filename`, `is_valid_rmeta_filename`) up front before writing either file (avoiding partial writes on validation errors), then calling both `self.record_rmeta_pair(rlib_digest, rmeta_filename, rmeta_digest)?;` and `self.record_rlib_pair(rmeta_digest, rlib_filename, rlib_digest)?;`.
- Extend `ResolvedDepFile`:
  ```rust
  #[derive(Debug, Clone)]
  pub struct ResolvedDepFile {
      pub local_path: PathBuf,
      pub canonical_path: String,
      pub digest: String,
      pub size_bytes: u64,
      pub is_executable: bool,
      pub is_so: bool,
      pub is_stub: bool,
      pub linked_glibc: Option<(u32, u32)>,
  }
  ```
- Add on `ResolvedDeps`:
  ```rust
  pub fn has_stub_inputs(&self) -> bool {
      self.files.iter().any(|f| f.is_stub)
  }
  ```
- Update `resolve_transitive_closure_with_mode` and `resolve_transitive_closure_with_daemon_mode`:
  - Replace `HashMap<PathBuf, String>` memo with `HashMap<PathBuf, DepFileInfo>` populated via `inspect_dep_file_uncached` (sync) or `daemon.inspect_dep_files` (async, with `spawn_blocking(inspect_dep_file_uncached)` fallback if UDS fails). Replace/remove the now-unused private helpers `DagStore::hash_file_memo` and `DagStore::batch_hash_paths` (keeping `pub fn DagStore::hash_file` used by `collect.rs` and tests), and move `use std::os::unix::fs::PermissionsExt;` into `#[cfg(test)] mod tests` so `clippy -D warnings` has zero unused-import or dead-code warnings.
  - **Direct `--extern` handling:**
    1. Inspect `ext.path` -> `orig_info: DepFileInfo` (`orig_digest = orig_info.digest`, `orig_kind = ArtifactKind::from_path(&ext.path)`).
    2. **Always record the unsubstituted direct edge in `direct_dep_entries`**:
       ```rust
       if seen_direct_entries.insert((filename.clone(), orig_digest.clone())) {
           direct_dep_entries.push(DepEntry {
               filename: filename.clone(),
               digest: orig_digest.clone(),
               artifact_kind: orig_kind,
           });
       }
       ```
       *(Preserves `.rlib` direct edges even when `prefer_rmeta == true` substitutes `.rmeta` into `files` and `direct_extern_canonical`!)*
    3. When `prefer_rmeta == true` and `orig_kind == ArtifactKind::Rlib`: substitute `.rmeta` into `files` and `direct_extern_canonical` as before (if `valid_rmeta_pair_for_rlib(&orig_digest)` matches on disk), preserving `is_stub` and `size_bytes` from the inspected `.rmeta`'s `DepFileInfo`.
    4. When `prefer_rmeta == false` and `orig_kind == ArtifactKind::Rlib`: include the `.rlib` in `files` AND check `self.load_rmeta_pair(&orig_digest)`: if `Some(rmeta_pair)` and `parent.join(&rmeta_pair.filename)` inspects with `info.digest == rmeta_pair.digest`, also push the companion `.rmeta` into `files` (under `deps/{dir_idx}/{rmeta_pair.filename}`, NOT overwriting `direct_extern_canonical` or `direct_dep_entries`) to support nightly `-Z embed-metadata=no`!
    5. Derive `is_executable = info.is_executable || used_kind.is_host_dylib()` (never calling `fs::metadata().permissions()` directly on a stub!).
  - **Transitive BFS handling:**
    1. When `prefer_rmeta == true`: identical `.rlib -> .rmeta` substitution logic using `DepFileInfo` memo (carrying `size_bytes`, `is_stub`, `linked_glibc`, `is_executable`).
    2. When `prefer_rmeta == false`:
       - If `entry.artifact_kind == ArtifactKind::Rmeta`:
         - Look up `let Some(rlib_pair) = self.load_rlib_pair(&entry.digest).ok().flatten() else { return None; };` (if no `.rlib` pair exists, return `None` — linking closure is incomplete!).
         - Find `(dir_idx, rlib_path, rlib_info)` in `dir_list` where `dir.path.join(&rlib_pair.filename)` inspects with `rlib_info.digest == rlib_pair.digest`; if not found, return `None`.
         - Add the upgraded `.rlib` to `files` (under `deps/{dir_idx}/{rlib_pair.filename}`).
         - Check if companion `dir_path.join(&entry.filename)` exists in that same dir (`dir_list` dir) with `info.digest == entry.digest`; if so, also add the companion `.rmeta` to `files` (supporting `-Z embed-metadata=no`).
         - Advance BFS frontier using `rlib_pair.digest` if `self.load(&rlib_pair.digest).ok().flatten().is_some()`, else `entry.digest` (checking `visited_digests.insert(...)`).
       - If `entry.artifact_kind == ArtifactKind::Rlib`:
         - Resolve `(dir_idx, matched_path, info)` in `dir_list` as before and push to `files`.
         - Also check `self.load_rmeta_pair(&entry.digest)`: if `Some(rmeta_pair)` and `matched_path.parent().unwrap().join(&rmeta_pair.filename)` inspects with `rmeta_info.digest == rmeta_pair.digest`, push the companion `.rmeta` to `files` (`deps/{dir_idx}/{rmeta_pair.filename}`).
       - For `So`, `Dylib`, `Other`: resolve in `dir_list`, propagate `size_bytes`, `is_stub`, `linked_glibc`, `is_executable = info.is_executable || entry.artifact_kind.is_host_dylib()`.
    - Note for async `resolve_transitive_closure_with_daemon_mode`: batch-inspect companion `.rmeta` and upgraded `.rlib` candidate paths via `Self::batch_inspect_paths` (calling `daemon.inspect_dep_files`) in the same level-by-level BFS pattern so zero redundant per-file UDS RPCs are issued!

4. `src/client/wrap.rs` & `src/client/collect.rs` caller updates:
- In `src/client/wrap.rs`:
  - Update `record_emitted_rmeta_pairs` (`src/client/wrap.rs:1616`) to extract `rlib_filename` from `path.file_name()` and call `dag_store.record_bidirectional_pair(rlib_filename, rlib_digest, rmeta_filename, rmeta_digest)` so both directions are recorded on every local and remote compile emitting both `.rlib` and `.rmeta`.
  - Update `pre_hash_direct_externs` (`src/client/wrap.rs:1594`) and `maybe_record_local_json_artifact` (`src/client/wrap.rs:1685`) to call `crate::client::cache::inspect_dep_file_uncached(path).map(|i| i.digest)` instead of `DagStore::hash_file(path)` so stubs resolve to real artifact digests.
- In `src/client/collect.rs`: update the `ResolvedDepFile` test struct literal (`src/client/collect.rs:1389`) with `size_bytes`, `is_stub: false`, `linked_glibc: None`.

**Steps:**
1. Implement `DepFileInfo`, `inspect_dep_file_uncached`, and `FileHashCache::inspect_dep_file` in `src/client/cache.rs`, plus unit tests.
2. Add `DaemonRequest::InspectDepFiles`, `DaemonResponse::InspectedDepFiles`, handler, and `DaemonClient::inspect_dep_files` in `src/client/daemon.rs`, plus unit test.
3. Implement `RlibPair`, `record_rlib_pair`, `load_rlib_pair`, `record_bidirectional_pair`, extended `ResolvedDepFile`, `ResolvedDeps::has_stub_inputs`, and updated sync + daemon BFS resolution in `src/client/dag.rs` (updating the existing `direct_dep_entries` assertion at `src/client/dag.rs:1195-1202` to expect the preserved unsubstituted `.rlib` entry, and adding new bidirectional/stub/companion-rmeta unit tests).
4. Update `record_emitted_rmeta_pairs`, `pre_hash_direct_externs`, `maybe_record_local_json_artifact`, and test literals in `src/client/wrap.rs` and `src/client/collect.rs`.

**Tests:**
- `client::cache::tests::inspect_dep_file_reads_stubs_while_hash_file_stays_raw` — writes a valid `MRSTUB01` stub to disk, asserts `cache.inspect_dep_file` returns the embedded real digest, real `size_bytes`, `is_stub = true`, `is_executable`, and `linked_glibc` (and caches on non-racy mtime), while `cache.hash_file` returns the raw BLAKE3 hash of the 108 bytes on disk (proving source files starting with `MRSTUB01` are never misread as stubs!).
- `client::daemon::tests::daemon_inspect_dep_files_returns_stub_and_real_metadata` — calls `DaemonClient::inspect_dep_files` over UDS on a real file, a `MRSTUB01` stub, and a missing path, verifying exact `DepFileInfo` results.
- `client::dag::tests::dag_bidirectional_pair_upgrades_transitive_rmeta_and_includes_companion_rmeta` — records crate A with bidirectional `(liba.rlib, liba.rmeta)` pair, crate B depending on `liba.rmeta` (simulating Cargo pipelining), and resolves crate C (`prefer_rmeta = false`, both sync and daemon modes) against stubbed `liba.rlib`, stubbed `liba.rmeta`, and stubbed `libb.rlib`:
  - Asserts `liba.rlib` AND companion `liba.rmeta` (and `libb.rlib` + companion `libb.rmeta` if paired) are all present in `resolved.files` with `is_stub == true` and real artifact digests and real `size_bytes`, and `resolved.has_stub_inputs() == true`.
  - Asserts that when `liba.rlib` is deleted (or `rlib` pair is absent), `prefer_rmeta = false` returns `None` rather than silently returning only `.rmeta`.
- `client::dag::tests::dag_prefer_rmeta_preserves_unsubstituted_rlib_direct_edges` — verifies (in the updated `dag_prefer_rmeta_substitutes_direct_and_transitive_rlibs_and_guards_stale_rmeta` test at `src/client/dag.rs:1074`, assertions at `1195-1202`, or a dedicated test) that `prefer_rmeta = true` substitutes `.rmeta` into `files` and `direct_extern_canonical` while keeping the unsubstituted `.rlib` entry in `direct_dep_entries`.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib stub::tests` passes.
  - `cargo test --lib client::cache::tests` passes.
  - `cargo test --lib client::dag::tests` passes.
  - `cargo test --lib client::daemon::tests` passes.
  - `cargo test --lib client::collect::tests` passes.
  - `cargo test --lib client::wrap::tests` passes.
  - Full `cargo test` passes across all unit and E2E tests.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6b1a): add stub-aware FileHashCache, InspectDepFiles RPC, and bidirectional DagStore`
