# Milestone 6d-2b — End-to-End External System Library Resolution (Daemon, `collect.rs`/`wrap.rs` Proactive + Single Reactive Retry & E2E Suite)

## Summary

Milestone 6d-2b completes Milestone 6d-2 — and the entire Build Without the Bytes (BwoB) architecture in `docs/DESIGN_BWOB.md` — by wiring the compiled Milestone 6d-2a foundations (`ClientConfig.bwob_max_external_static_bytes`, `DagStore` `<digest>.libs.json`, `build_augmented_sysroot`, `collect_in_target_native_so_entries`, `ElfStubCache`, worker `missing_native_libs`, and classifier external `-L native=` / `-l` extraction) end-to-end across Daemon, Collector/Wrapper, and E2E tests in **3 focused phases**:

1. **Phase `6d-2b.1` (`src/client/daemon.rs`, `src/client/wrap.rs` 1 match arm):**
   - Upgrade `DaemonState` to hold `BaseSysrootCacheData`, `ElfStubCache`, and a bounded `InMemoryBlobCache` (serving both `InputKind::TreeBundle` and `InputKind::Regular` in `collect_unique_input_sources` and `upload_missing_blobs_from_paths`).
   - Add `DaemonRequest::BuildAugmentedSysroot` and `DaemonRequest::CollectInTargetNativeStubs` UDS RPCs (zero stub/bundle bytes sent over UDS JSON!).
   - Propagate `missing_native_libs: Vec<String>` end-to-end from `ExecuteEvent::LinkFallback` through `RemotePipelineOutcome::Fallback` -> `RemoteDaemonOutcomeWire::Fallback` -> `RemoteDaemonOutcome::Fallback`.
2. **Phase `6d-2b.2` (`src/client/collect.rs`, `src/client/wrap.rs`):**
   - Add `append_in_target_native_so_stubs_daemon` & `append_in_target_native_so_stubs_sync` in `src/client/collect.rs` (mounting in-target `OUT_DIR` `.so` stubs + soname symlinks directly in `native/<idx>/` alongside `.a` archives so `.so`-before-`.a` precedence is preserved!).
   - Record path-independent `DagStore::record_native_libs` across ALL 4 local & remote DAG recording paths (`maybe_record_local_json_artifact`, `promote_speculative_result`, `handle_pipelined_metadata`, `materialize_remote_outputs`).
   - Remove the Milestone 6d-2a transitional guard at `src/client/wrap.rs:731`, move remote-link mode selection after `resolved_deps` resolution so transitive `resolved_deps.native_libs` participate in `needs_external_sysroot` and `proc-macro` external-dylib disqualification, proactively build augmented sysroots (never selecting `WORKER_NATIVE_LIBC` when `needs_external_sysroot` is true!), and implement **single reactive `missing_native_libs` retry** on both daemon and direct non-daemon paths!
3. **Phase `6d-2b.3` (`tests/m6d2_external_libs_e2e.rs`):**
   - 5 comprehensive E2E tests covering external versioned `.so` + `COPY` relocation + GNU linker script + soname-less `.so` + in-target `.so`-vs-`.a` precedence, external static `.a` for both `bin` and `proc-macro`, single reactive `#[link]` `missing_native_libs` retry, `bwob_max_external_static_bytes` cap fallback, and `proc-macro` external dynamic `.so` rejection/fallback.

## Prerequisites

- `main` at `36cfd78` (Milestone 6d-2a complete & merged; 391 tests + clippy green).
- All Rust builds, `cargo clippy`, and `cargo test` commands run remotely on `precision-5770-vm` (never locally on `ragnarok`).

## Read first

- `docs/DESIGN_BWOB.md` §3.2.F, §6 (`Milestone 6d-2`).
- `src/client/dag.rs` (`NativeLibKind`, `NativeLibSpec`, `is_standard_os_runtime_lib`, `filter_native_libs_for_dag_record`, `DagStore::record_native_libs`, `ResolvedDeps.native_libs`).
- `src/client/sysroot.rs` (`BaseSysrootCacheData`, `build_client_base_sysroot_with_data`, `ElfStubCache`, `ExternalLibKind`, `ExternalLibRequest`, `AugmentedSysrootRequest`, `build_augmented_sysroot`, `InTargetNativeEntry`, `collect_in_target_native_so_entries`).
- `src/client/daemon.rs`, `src/client/collect.rs`, `src/client/wrap.rs`.
- `tests/m6d1_sysroot_lld_e2e.rs` (E2E harness style with `run_worker_with_shutdown_with_driver_exe`).

## What it is, and what it is not

**What it is:**
- Complete end-to-end Milestone 6d-2 external dynamic & static system library resolution under `CLIENT_VIRTUAL_SYSROOT` (proactive DAG `-l` propagation + `-L`-order `native/<idx>/` & `sysroot/ext/<idx>/` + single reactive `missing_native_libs` retry + `64 MiB` static cap + `proc-macro` external-dylib boundary + full E2E verification).

**What it is not (out of scope per `DESIGN_BWOB.md` §6):**
- macOS `.tbd` / Mach-O virtual sysroots, Windows remote linking, FUSE/NFSv3 VFS backend, peer-to-peer worker CAS replication.

## Decisions this plan relies on

| ID | Summary |
|---|---|
| `DESIGN_BWOB` §3.2.F | External dynamic `.so` stubs are strictly scoped to `bin`/`--test`; `proc-macro` stays restricted to base glibc sysroot + static `.a` archives within `bwob_max_external_static_bytes` + standard OS runtime `DT_NEEDED` allowlist. |
| `DESIGN_BWOB` §3.2.F | Path-independent `DagStore` persistence of `-l` specs (skipping `static:+bundle` on `.rlib`s, recording `[]` on `proc-macro` `.so`, never storing `-L native=` paths in `DagStore`). |
| `DESIGN_BWOB` §3.2.F | Exact `-L` precedence: in-target `OUT_DIR` `.so` stubs in `native/<idx>/` alongside `.a`; external `-L native=` and `cc -print-search-dirs` libraries in `sysroot/ext/<idx>/` ahead of `sysroot/lib/`. |
| `DESIGN_BWOB` §3.2.F | Single reactive retry on non-retryable worker `LinkFallback { missing_native_libs }` (avoiding Coordinator failover & worker `speed_score` decay) before falling back to local hydration + linking. |

## Versions

Zero new crate dependencies (`Cargo.toml` and `Cargo.lock` unchanged).

## Phase Dependency Graph

```text
Wave 1:   6d-2b.1 (src/client/daemon.rs + 1 wrap.rs match arm)
             │
             ▼
Wave 2:   6d-2b.2 (src/client/collect.rs + src/client/wrap.rs)
             │
             ▼
Wave 3:   6d-2b.3 (tests/m6d2_external_libs_e2e.rs)
```

---

## Phase 6d-2b.1 — Client Daemon: `BuildAugmentedSysroot`, `CollectInTargetNativeStubs`, Regular In-Memory Blobs & `missing_native_libs`

**Goal:** Upgrade `DaemonState` with cached `BaseSysrootCacheData`, `ElfStubCache`, and a bounded `InMemoryBlobCache` supporting both `TreeBundle` and `Regular` inputs, add `BuildAugmentedSysroot` and `CollectInTargetNativeStubs` UDS RPCs, and thread `missing_native_libs: Vec<String>` through daemon fallback outcomes.

**Edit:**
- `src/client/daemon.rs`
- `src/client/wrap.rs` (only the 1 `RemoteDaemonOutcome::Fallback` match arm at line `:2841` to add `..` so Phase `6d-2b.1` compiles cleanly!)

**Contracts:**

1. `src/client/daemon.rs` — Bounded in-memory blob cache & `DaemonState` fields:
   ```rust
   const MAX_IN_MEMORY_BLOB_CACHE_BYTES: usize = 128 * 1024 * 1024;
   const MAX_IN_MEMORY_BLOB_CACHE_ENTRIES: usize = 512;

   #[derive(Debug, Default)]
   struct InMemoryBlobCache {
       entries: HashMap<String, Arc<Vec<u8>>>,
       order: VecDeque<String>,
       total_bytes: usize,
   }
   ```
   - `InMemoryBlobCache::insert(&mut self, digest: String, bytes: Arc<Vec<u8>>)`:
     - If `digest` already present: no-op.
     - While `self.entries.len() >= MAX_IN_MEMORY_BLOB_CACHE_ENTRIES || self.total_bytes.saturating_add(bytes.len()) > MAX_IN_MEMORY_BLOB_CACHE_BYTES`: pop oldest from `order` and remove from `entries`, subtracting its byte length (if `order` becomes empty, still insert the single current blob so a legitimate 64 MiB augmented sysroot can always be uploaded on the immediately following `ExecuteRemote`!).
   - In `DaemonState` (update all 5 `DaemonState` struct literals in `src/client/daemon.rs` at `:1594, :6100, :6181, :6336, :6955`):
     - Change `base_sysroots: tokio::sync::Mutex<HashMap<String, Option<Arc<crate::client::sysroot::BaseSysrootCacheData>>>>` (singleflight built via `build_client_base_sysroot_with_data(&target_triple)` inside `get_or_build_base_sysroot_data`; keep `data.bundle.bytes` populated inside `BaseSysrootCacheData` — cloning `Arc::new(data.bundle.bytes.clone())` into `base_sysroot_bytes` — because `build_augmented_sysroot` returns `Ok(base.bundle.clone())` on its zero-`ext/` fast path; `get_or_build_base_sysroot` delegates to `get_or_build_base_sysroot_data`).
     - Add `elf_stub_cache: Arc<std::sync::Mutex<crate::client::sysroot::ElfStubCache>>`.
     - Add `in_memory_blobs: std::sync::RwLock<InMemoryBlobCache>`.
   - Helper `DaemonState::get_in_memory_blob_bytes(&self, digest: &str) -> Option<Arc<Vec<u8>>>`:
     - Checks `base_sysroot_bytes` first, then `in_memory_blobs` (keep `get_base_sysroot_bytes` or update existing test at `src/client/daemon.rs:11650` to `get_in_memory_blob_bytes`).
   - Update `collect_unique_input_sources`, `upload_missing_blobs_from_paths`, AND `find_missing_stub_inputs` (`daemon.rs:2690-2708`):
     - In `collect_unique_input_sources`:
       - For `InputKind::TreeBundle`: check `tree_bundle_specs.get(&entry.digest)`, then `state.get_in_memory_blob_bytes(&entry.digest)` -> `InputSource::InMemory(bytes)`.
       - For `InputKind::Regular`: check `input_blob_paths.get(&entry.digest)`, then `state.get_in_memory_blob_bytes(&entry.digest)` -> `InputSource::InMemory(bytes)`, then `stub_input_paths.contains_key(&entry.digest)` -> `InputSource::Stub`!
     - In `upload_missing_blobs_from_paths`: check `tree_bundle_specs.get(digest)`, then `state.get_in_memory_blob_bytes(digest)` -> `InputSource::InMemory(bytes)`, then `input_blob_paths.get(digest)`! (Already handles both `TreeBundle` and `Regular` digests seamlessly!)
     - In `find_missing_stub_inputs`: add `state: &DaemonState` parameter (updating its 3 call sites in `src/client/daemon.rs` at `:2996, :3211, :3575`, all of which already have `state` in scope!) and require `state.get_in_memory_blob_bytes(digest).is_none()` (defense-in-depth so an in-memory blob digest can never be misclassified as a missing `MRSTUB01` stub).

2. `src/client/daemon.rs` — New UDS RPCs (`DaemonRequest` / `DaemonResponse` / `DaemonClient`):
   ```rust
   #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
   pub enum InTargetNativeStubMeta {
       Stub { filename: String, digest: String },
       Symlink { filename: String, target: String },
   }
   ```
   - Add to `DaemonRequest`:
     ```rust
     BuildAugmentedSysroot {
         target_triple: String,
         external_search_dirs: Vec<PathBuf>,
         in_target_native_dirs: Vec<PathBuf>,
         libs: Vec<crate::client::sysroot::ExternalLibRequest>,
         allow_external_dylibs: bool,
         max_external_static_bytes: u64,
     },
     CollectInTargetNativeStubs {
         dir: PathBuf,
     },
     ```
   - Add to `DaemonResponse`:
     ```rust
     AugmentedSysroot {
         result: Result<CachedBaseSysrootMeta, String>,
     },
     InTargetNativeStubs {
         result: Result<Vec<InTargetNativeStubMeta>, String>,
     },
     ```
   - Add `DaemonClient` methods:
     - `pub async fn build_augmented_sysroot(&self, target_triple: &str, external_search_dirs: Vec<PathBuf>, in_target_native_dirs: Vec<PathBuf>, libs: Vec<crate::client::sysroot::ExternalLibRequest>, allow_external_dylibs: bool, max_external_static_bytes: u64) -> anyhow::Result<Result<CachedBaseSysrootMeta, String>>`
     - `pub async fn collect_in_target_native_stubs(&self, dir: &Path) -> anyhow::Result<Result<Vec<InTargetNativeStubMeta>, String>>`
   - Server handlers in `handle_connection`:
     - `BuildAugmentedSysroot`: calls `state.get_or_build_base_sysroot_data(&target_triple).await` -> on `None`, returns `Err("client base sysroot unavailable".to_string())`; else clones `Arc<BaseSysrootCacheData>` and `Arc<Mutex<ElfStubCache>>`, runs `build_augmented_sysroot(&base_data, &req, &mut stub_cache)` inside `tokio::task::spawn_blocking`, stores `(bundle.digest, Arc::new(bundle.bytes))` in `in_memory_blobs` (if not already in `base_sysroot_bytes`), and returns `Ok(CachedBaseSysrootMeta { digest, byte_len, metadata })`!
     - `CollectInTargetNativeStubs`: runs `collect_in_target_native_so_entries(&dir, &mut stub_cache)` inside `tokio::task::spawn_blocking`, inserts each `InTargetNativeEntry::StubBytes { digest, bytes, .. }` into `in_memory_blobs`, and returns `Ok(metas)`!

3. `src/client/daemon.rs` — Thread `missing_native_libs: Vec<String>` through fallback outcomes:
   - Add `missing_native_libs: Vec<String>` to:
     - `RemotePipelineOutcome::Fallback { reason, retry_without_tree_bundles, missing_native_libs }`
     - `RemoteDaemonOutcomeWire::Fallback { reason, retry_without_tree_bundles, #[serde(default)] missing_native_libs }`
     - `RemoteDaemonOutcome::Fallback { reason, retry_without_tree_bundles, missing_native_libs }`
   - In `execute_remote_pipeline` (`execute_event::Event::LinkFallback(fb)` at `:3322`): forward `missing_native_libs: fb.missing_native_libs` (all other `Fallback` returns pass `missing_native_libs: Vec::new()`).
   - Update `handle_connection` (`:2100`), `DaemonClient::execute_remote_streaming` (`:5180`), the test destructuring at `src/client/daemon.rs:10875` (`..`), and `src/client/wrap.rs:2841` (`Ok(RemoteDaemonOutcome::Fallback { reason, retry_without_tree_bundles, .. })`).

**Steps:**
1. Add `InMemoryBlobCache`, `InTargetNativeStubMeta`, upgraded `DaemonState`, `BuildAugmentedSysroot`, `CollectInTargetNativeStubs`, `InputKind::Regular` `InputSource::InMemory` resolution, and `missing_native_libs` propagation in `src/client/daemon.rs`.
2. Update the 1 `RemoteDaemonOutcome::Fallback` pattern match at `src/client/wrap.rs:2841`.
3. Add unit tests for `InMemoryBlobCache` eviction & `InputKind::Regular` `InputSource::InMemory` resolution, `BuildAugmentedSysroot` / `CollectInTargetNativeStubs` UDS roundtrip (Linux glibc gated where calling `build_client_base_sysroot_with_data`), and `RemoteDaemonOutcomeWire::Fallback` `missing_native_libs` serde roundtrip + backward-compatible default.

**Tests:**
- `client::daemon::tests::in_memory_blob_cache_evicts_and_resolves_regular_and_bundle_inputs`
- `client::daemon::tests::fallback_wire_roundtrips_missing_native_libs_with_default`
- `client::daemon::tests::daemon_build_augmented_sysroot_and_collect_in_target_stubs` (`#[cfg(all(target_os = "linux", target_env = "gnu"))]`)

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::daemon::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-2b): add daemon augmented sysroot RPC, in-target stub cache, and missing_native_libs forwarding`

---

## Phase 6d-2b.2 — Client `collect.rs` & `wrap.rs`: DAG `-l` Recording, In-Target `.so` Stubs, Proactive Resolution & Single Reactive Retry

**Goal:** Mount in-target `OUT_DIR` `.so` stubs in `native/<idx>/`, record path-independent `-l` specs in `DagStore` on all local & remote builds, wire proactive external sysroot resolution (blocking `WORKER_NATIVE_LIBC` whenever external libs are required), and add single reactive `missing_native_libs` retry across both daemon and direct paths.

**Edit:**
- `src/client/collect.rs`
- `src/client/wrap.rs`

**Contracts:**

1. `src/client/collect.rs` — In-target `OUT_DIR` `.so` stub appenders (preserving exact `.so`-before-`.a` precedence inside `native/<idx>/` without altering existing `collect_cargo_inputs*` signatures!):
   ```rust
   /// Collects in-target `OUT_DIR` `.so` stubs + soname symlinks via the client daemon
   /// (`CollectInTargetNativeStubs`, storing stub bytes in daemon `in_memory_blobs`), appends
   /// `InputFile` entries under `native/<dir.idx>/<filename>` into `collected.input_manifest`,
   /// and re-sorts `collected.input_manifest` by `canonical_path` (preserving deterministic order).
   /// Rejects any `canonical_path` collision with existing manifest entries, and MUST NOT mutate
   /// `collected.has_so_inputs` (`has_so_inputs` is strictly for `deps/*.so`).
   pub async fn append_in_target_native_so_stubs_daemon(
       collected: &mut CollectedCargoInputs,
       native_search_dirs: &[SearchDir],
       daemon: &DaemonClient,
   ) -> anyhow::Result<()>;

   /// Synchronous (no-daemon) equivalent taking `&mut Vec<InputFile>` and `&mut HashMap<String, Vec<u8>>`
   /// directly (so `try_remote_execute` can call it directly after `CollectedCargoInputs` is moved
   /// into `req` & `blobs`!): synthesizes in-target `.so` stubs + soname symlinks via
   /// `collect_in_target_native_so_entries`, inserts stub bytes into `blob_bytes`, appends
   /// `InputFile` entries under `native/<dir.idx>/<filename>` into `input_manifest`, rejects
   /// `canonical_path` collisions, and re-sorts `input_manifest` by `canonical_path`.
   pub fn append_in_target_native_so_stubs_sync(
       input_manifest: &mut Vec<InputFile>,
       blob_bytes: &mut HashMap<String, Vec<u8>>,
       native_search_dirs: &[SearchDir],
       stub_cache: &mut crate::client::sysroot::ElfStubCache,
   ) -> anyhow::Result<()>;
   ```

2. `src/client/wrap.rs` — Path-independent `DagStore::record_native_libs` on ALL 4 DAG recording paths (and their intermediate callers):
   - Compute `let dag_native_libs = filter_native_libs_for_dag_record(&cli_native_libs, is_proc_macro_crate);` (so `static:+bundle` is skipped on `.rlib`/`.rmeta`, `static:-bundle` & `dylib` are preserved, and `proc-macro` `.so` always records `[]`!).
   - Record via `dag_store.record_native_libs(&digest, &dag_native_libs)` (best-effort `tracing::warn!` on error, matching `dag_store.record`):
     1. `maybe_record_local_json_artifact` (`wrap.rs:2107`): take `cli_native_libs: &[NativeLibSpec]` and `is_proc_macro_crate: bool` — record `filter_native_libs_for_dag_record(cli_native_libs, is_proc_macro_crate || matches!(kind, ArtifactKind::So | ArtifactKind::Dylib))` on `.rlib`/`.rmeta`/`.so`/`.dylib`! Update BOTH non-test callers (`run_local_with_dag` at `:3079` where `dag_ctx` is `Option<&DagLocalContext>`, passing `dag_ctx.map(|c| c.cli_native_libs.as_slice()).unwrap_or(&[])` & `dag_ctx.is_some_and(|c| c.is_proc_macro_crate)`, and `try_client_assembler_sharding` at `:4122`, passing `&local_link.dag_ctx.cli_native_libs` & `local_link.dag_ctx.is_proc_macro_crate`) plus the unit test caller at `:6105`.
     2. `promote_speculative_result` (`wrap.rs:2336`): take `dag_native_libs: &[NativeLibSpec]` — record for every emitted `.rlib`/`.rmeta`!
     3. `handle_pipelined_metadata` (`wrap.rs:2733`): take `dag_native_libs: &[NativeLibSpec]` — record for pipelined `.rmeta`!
     4. `materialize_remote_outputs` (`wrap.rs:4922, 4933`): take `dag_native_libs: &[NativeLibSpec]` — record `dag_native_libs` for `.rlib`/`.rmeta` and `&[]` for `is_proc_macro_crate && matches!(entry.kind, ArtifactKind::So | ArtifactKind::Dylib)`! Thread `dag_native_libs: &[NativeLibSpec]` through BOTH intermediate callers: `try_finalize_remote` (`wrap.rs:2765`, called at `:1423, :1607`) and `finalize_remote_success` (`wrap.rs:4970`, called at `:4412, :4499` and unit test `:5656`), plus unit test callers of `materialize_remote_outputs` at `wrap.rs:6848, 6868, 7156, 7193, 7261`!

3. `src/client/wrap.rs` — Proactive external lib resolution & mode selection:
   - **Remove the transitional `|| remote.requires_external_native_linking` local-fallback guard at `wrap.rs:731`!**
   - Pure helper `build_proactive_external_lib_requests(cli_libs: &[NativeLibSpec], dag_libs: &[NativeLibSpec]) -> Vec<ExternalLibRequest>`:
     - Concatenates `cli_libs` then `dag_libs`, mapping `NativeLibKind::Dylib -> ExternalLibKind::Dylib`, `NativeLibKind::Static -> ExternalLibKind::Static`, deduplicating preserving order.
   - Pure helper `compute_needs_external_sysroot(classified: &ClassifiedRemote, proactive_libs: &[ExternalLibRequest]) -> (bool /* needs_external */, bool /* proc_macro_has_external_dylib */)`:
     - `proc_macro_has_external_dylib`: `classified.is_proc_macro_crate && proactive_libs.iter().any(|l| l.kind == ExternalLibKind::Dylib && (l.verbatim || !is_standard_os_runtime_lib(&l.name)))`.
     - `needs_external`: `classified.requires_external_native_linking` OR any `l` in `proactive_libs` where:
       - `l.kind == ExternalLibKind::Dylib && (l.verbatim || !is_standard_os_runtime_lib(&l.name))`, OR
       - `l.kind == ExternalLibKind::Static` and the file (`l.name` if verbatim else `format!("lib{}.a", l.name)`) does NOT exist as a file in `classified.native_search_dirs`!
   - Update `select_remote_link_mode(is_proc_macro: bool, client_glibc: GlibcVersion, caps: ClusterCapabilities, has_sysroot: bool, requires_virtual_sysroot: bool) -> Option<LinkMode>`:
     - When `requires_virtual_sysroot == true`: **NEVER return `LinkMode::WorkerNativeLibc`!** Return `Some(LinkMode::ClientVirtualSysroot)` iff `caps.has_tree_bundle_worker && caps.has_sysroot_lld_worker && has_sysroot`, else `None`!
     - Update `should_prepare_base_sysroot(is_proc_macro: bool, client_glibc: GlibcVersion, caps: ClusterCapabilities, requires_virtual_sysroot: bool) -> bool`: returns `caps.has_tree_bundle_worker && caps.has_sysroot_lld_worker && (requires_virtual_sysroot || !is_proc_macro || !is_native_worker_glibc_compatible(client_glibc, caps))`.
   - **Order inside `run_wrap_inner`:**
     - Resolve `resolved_deps` FIRST (before selecting `selected_link_mode` and before calling `get_base_sysroot` / `build_augmented_sysroot`!).
     - Compute `proactive_libs = build_proactive_external_lib_requests(&classified.cli_native_libs, &resolved_deps.native_libs)` and `(needs_external_sysroot, proc_macro_has_external_dylib)`.
     - If `is_remote_link && proc_macro_has_external_dylib`: fall back locally immediately via `run_shardable_or_local_fallback(...)`!
     - In daemon path (`is_remote_link && let Some(dc) = daemon`):
       - Query `caps = dc.cluster_capabilities(...)`.
       - If `should_prepare_base_sysroot(classified.is_proc_macro_crate, cg, caps, needs_external_sysroot)`:
         - If `needs_external_sysroot`: call `dc.build_augmented_sysroot(&target_triple, classified.external_native_search_dirs.clone(), in_target_native_dirs.clone(), proactive_libs.clone(), !classified.is_proc_macro_crate, config.client.bwob_max_external_static_bytes).await` -> `Ok(Ok(meta))` => `Some(meta)`, `Ok(Err(reason))` => log debug reason & `None` (which causes `select_remote_link_mode` to return `None` -> clean local fallback!).
         - Else: call `dc.get_base_sysroot(&target_triple).await.ok().flatten()`.
       - Call `select_remote_link_mode(classified.is_proc_macro_crate, cg, caps, sysroot_meta.is_some(), needs_external_sysroot)`; if `None`, fall back locally immediately!
     - When `selected_link_mode == Some(LinkMode::ClientVirtualSysroot)` and `!classified.is_proc_macro_crate` and `!classified.native_search_dirs.is_empty()`:
       - Call `append_in_target_native_so_stubs_daemon(&mut collected, &classified.native_search_dirs, dc).await` (on `Err`, log debug & break to local fallback!).

4. `src/client/wrap.rs` — Single reactive `missing_native_libs` retry (BOTH daemon AND direct non-daemon paths!):
   - Helper `missing_lib_token_to_request(token: &str) -> ExternalLibRequest`:
     - `if let Some(v) = token.strip_prefix(':') { ExternalLibRequest { kind: ExternalLibKind::AnyHint, name: v.to_string(), verbatim: true } } else { ExternalLibRequest { kind: ExternalLibKind::AnyHint, name: token.to_string(), verbatim: false } }`
   - Update `FinalizeRemoteOutcome::Fallback { missing_native_libs: Vec<String> }` (forwarding `missing_native_libs` from `RemoteDaemonOutcome::Fallback` at `wrap.rs:2841`!).
   - **Daemon path (`run_wrap_inner`):**
     - Make `req` mutable (`let mut req = ...` at `:1279`) and wrap the streaming execution (including creation of `(stream_tx, mut stream_rx)`, `stream_closed`, and both `FinalizeRemoteOutcome::Fallback { missing_native_libs }` match arms at `:1461` and `:1631`) in an inner `'reactive: loop` tracked by `let mut reactive_retry_count: u8 = 0;`!
     - When `selected_link_mode == Some(LinkMode::ClientVirtualSysroot)` and attempt 0 returns `Fallback { missing_native_libs }` with `!missing_native_libs.is_empty()` and `reactive_retry_count == 0`:
       - Merge `missing_native_libs.iter().map(|t| missing_lib_token_to_request(t))` into `effective_libs` (deduped; if no new request was added, break to local fallback!).
       - Call `dc.build_augmented_sysroot(&target_triple, classified.external_native_search_dirs.clone(), in_target_native_dirs.clone(), effective_libs.clone(), !classified.is_proc_macro_crate, config.client.bwob_max_external_static_bytes).await`:
         - If `Ok(Ok(new_meta))` AND `new_meta.digest != current_sysroot_digest`: replace the `"sysroot"` `InputFile` digest in `req.input_manifest`, update `current_sysroot_digest`, increment `reactive_retry_count = 1`, and **`continue 'reactive;`** (creating fresh `(stream_tx, stream_rx)` for the single retry)!
         - Else (error, cap exceeded, disallowed dylib, or unchanged digest): break to local fallback (`run_shardable_or_local_fallback`)!
   - **Direct (no-daemon) path (`try_remote_execute`):**
     - Pass `external_search_dirs: &[PathBuf]`, `in_target_native_dirs: &[SearchDir]`, `proactive_libs: &[ExternalLibRequest]`, `needs_external_sysroot: bool`, `dag_native_libs: &[NativeLibSpec]` into `try_remote_execute` (and forward `dag_native_libs` into `finalize_remote_success` -> `materialize_remote_outputs`).
     - Retain `mut base_data: Option<BaseSysrootCacheData> = None`, `mut stub_cache = ElfStubCache::new()`, `mut effective_libs: Vec<ExternalLibRequest> = proactive_libs.to_vec()`, `mut current_sysroot_digest: Option<String> = None`, and `let mut selected_mode: Option<LinkMode> = None;`.
     - When `is_remote_link`, query `GetClusterStatus` -> `caps`:
       - Build `base_data = build_client_base_sysroot_with_data(&target)` (via `spawn_blocking`) whenever `should_prepare_base_sysroot(is_proc_macro_crate, client_glibc, caps, needs_external_sysroot)` (retaining `base_data` even when `needs_external_sysroot == false` so reactive retry can augment it without rebuilding!).
       - If `needs_external_sysroot` and `base_data` is `Some`: run `build_augmented_sysroot(&base_data, ...)` (moving `stub_cache` into/out of `spawn_blocking`); on `Err`, fall back locally!
       - Select `selected_mode = select_remote_link_mode(is_proc_macro_crate, client_glibc, caps, initial_sysroot_bundle.is_some(), needs_external_sysroot)`.
       - If `selected_mode == Some(LinkMode::ClientVirtualSysroot)`:
         - Push `"sysroot"` `InputFile` to `req.input_manifest`, insert `(bundle.digest, bundle.bytes)` into `blobs`, set `current_sysroot_digest = Some(bundle.digest)`.
         - If `!is_proc_macro_crate && !in_target_native_dirs.is_empty()`: call `append_in_target_native_so_stubs_sync(&mut req.input_manifest, blobs, in_target_native_dirs, &mut stub_cache)` (on `Err`, return `Ok(RemoteExecuteOutcome::Fallback)`!).
     - Wrap `compute_action_key(&req)` -> `GetActionResult` -> `FindMissingBlobs` + `upload_missing_blobs` -> inner `for attempt in 0..2` (`Execute` + `MissingBlobs` recovery) inside an outer **`'reactive: loop`** tracked by `let mut reactive_retry_count: u8 = 0;`!
     - Inside the inner `Execute` stream, on `ExecuteEvent::LinkFallback(fb)`:
       - If `selected_mode == Some(LinkMode::ClientVirtualSysroot) && !fb.missing_native_libs.is_empty() && reactive_retry_count == 0` and `let Some(ref bd) = base_data`:
         - Merge `fb.missing_native_libs.iter().map(|t| missing_lib_token_to_request(t))` into `effective_libs` (checking at least one new request was added!).
         - Rebuild `new_bundle = build_augmented_sysroot(bd, ...)` in `spawn_blocking`; if `Ok(new_bundle)` and `Some(&new_bundle.digest) != current_sysroot_digest.as_ref()`:
           - Update the `"sysroot"` `InputFile` digest in `req.input_manifest`, insert `(new_bundle.digest.clone(), new_bundle.bytes)` into `blobs`, set `current_sysroot_digest = Some(new_bundle.digest)`, increment `reactive_retry_count = 1`, and **`continue 'reactive;`** (so `compute_action_key`, `FindMissingBlobs`, `upload_missing_blobs`, and fresh `for attempt in 0..2` run cleanly for the new augmented sysroot digest!).
       - Otherwise return `Ok(RemoteExecuteOutcome::Fallback)`.

**Steps:**
1. Implement `append_in_target_native_so_stubs_daemon` and `append_in_target_native_so_stubs_sync` in `src/client/collect.rs`.
2. Update `src/client/wrap.rs` (DAG `-l` recording across all 4 paths, post-`resolved_deps` mode selection + proactive augmented sysroot, `requires_virtual_sysroot` guard, in-target `.so` stubs, and single reactive `missing_native_libs` retry on both daemon and direct paths).
3. Add unit tests for `append_in_target_native_so_stubs_sync`, `build_proactive_external_lib_requests`, `compute_needs_external_sysroot`, `select_remote_link_mode(..., requires_virtual_sysroot = true)`, and `missing_lib_token_to_request`.

**Tests:**
- `client::collect::tests::append_in_target_native_so_stubs_sync_adds_stubs_symlinks_and_rejects_collisions` (`#[cfg(all(target_os = "linux", target_env = "gnu"))]`)
- `client::wrap::tests::select_remote_link_mode_artifact_aware_precedence` (extended with `requires_virtual_sysroot = true` never selecting `WorkerNativeLibc`!)
- `client::wrap::tests::proactive_external_libs_and_missing_lib_token_mapping`
- Verify `cargo test --test m6c_remote_linking_e2e && cargo test --test m6d1_sysroot_lld_e2e` remain 100% green!

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::collect::tests && cargo test --lib client::wrap::tests && cargo test --test m6c_remote_linking_e2e && cargo test --test m6d1_sysroot_lld_e2e` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-2b): wire proactive external sysroot, in-target .so stubs, DAG -l recording, and reactive retry`

---

## Phase 6d-2b.3 — Milestone 6d-2 End-to-End Test Suite (`tests/m6d2_external_libs_e2e.rs`)

**Goal:** Prove end-to-end external dynamic & static system library resolution under default-on BwoB across real compiled C `.so`/`.a` fixtures, versioned symbols, `COPY` relocations, soname-less `.so`s, GNU linker scripts, in-target `.so`-vs-`.a` precedence, `proc-macro` static `.a` + external-dylib rejection, reactive `#[link]` retry, and `bwob_max_external_static_bytes` cap fallback.

**Edit:**
- `tests/m6d2_external_libs_e2e.rs` (new)

**Contracts & Tests (gated `#![cfg(all(target_os = "linux", target_env = "gnu"))]`, using real `MANY_RUSTS_BIN` `run_worker_with_shutdown_with_driver_exe`, `--release`, `CARGO_INCREMENTAL` removed, `Register`-only `glibc = 2.99` spoof, recursive `WalkDir` artifact lookup, and including `"MANY_RUSTS_BWOB_MAX_EXTERNAL_STATIC_BYTES"` + `"LD_LIBRARY_PATH"` in `SANITIZED_ENV_VARS`):**

1. **`e2e_m6d2_external_dylib_versioned_copy_reloc_sonameless_script_and_in_target_precedence`:**
   - Real compiled C fixtures outside `target/`:
     - `libextver.so.1` (GNU version script `EXTVER_1.0`, function `extver_add(int, int)` + exported global `extern int extver_magic;` `STT_OBJECT`!) + GNU linker script `libextver.so` (`GROUP ( <abs>/libextver.so.1 )`),
     - soname-less `libnosoname.so` (built without `-Wl,-soname`, exporting `nosoname_val()`).
   - Workspace (`sys_dep` -> `mid_lib` -> `app_bin` + `#[test]`):
     - `sys_dep/build.rs` compiles BOTH `libintarget.so` (returning `100`) AND `libintarget.a` (returning `999`) into `OUT_DIR`, emitting `cargo:rustc-link-search=native=<OUT_DIR>`, `cargo:rustc-link-search=native=<ext_dir>`, `cargo:rustc-link-lib=dylib=extver`, `cargo:rustc-link-lib=dylib=nosoname`, `cargo:rustc-link-lib=dylib=intarget`!
   - Builds `many-rusts cargo build --release` AND `many-rusts cargo test --release --no-run` under default-on BwoB against a `glibc = 2.99` worker! (Plus, if host `BaseSysrootBundle` has `has_non_pie_crt == true`, also runs a second build with `RUSTFLAGS="-C relocation-model=static"` to force a literal non-PIE `R_X86_64_COPY` / `R_AARCH64_COPY` relocation on `extver_magic`!)
   - Asserts:
     - `sys_dep`, `mid_lib`, `app_bin`, and `app_bin --test` ALL succeed remotely (`app_bin` & `--test` with `LinkMode::ClientVirtualSysroot` + `"sysroot"` `TreeBundle`, `exit_code == 0` completions, zero intermediate `.rlib` downloads!).
     - Executing `app_bin` AND the test binary with `LD_LIBRARY_PATH=<ext_dir>:<sys_dep_out_dir>` exits `0` and prints the exact dynamic `intarget` value (`100` — proving `.so`-before-`.a` precedence in `native/<idx>/`, NOT `999`!), versioned `extver_add`, `extver_magic`, and `nosoname_val`!

2. **`e2e_m6d2_external_static_archive_bin_and_proc_macro_within_cap`:**
   - Real compiled external `libextstat.a` outside `target/` compiled with **`cc -c -fPIC`** + `ar rcs` (required so `-shared` `stat_macro.so` links cleanly without `R_X86_64_PC32` relocation errors!), exporting `extstat_val() -> 77`.
   - Workspace:
     - `stat_macro` (`proc-macro` with `build.rs` emitting `cargo:rustc-link-search=native=<ext_dir>` + `cargo:rustc-link-lib=static=extstat` and calling `extstat_val()` inside the macro to expand a literal!),
     - `stat_dep` (`rlib` with `cargo:rustc-link-search=native=<ext_dir>` + `cargo:rustc-link-lib=static:-bundle=extstat` — unbundled!),
     - `app_bin` (`bin` using `stat_macro!()` + `stat_dep::get()`).
   - Asserts BOTH `stat_macro` (`proc-macro`) AND `app_bin` complete remotely via `LinkMode::ClientVirtualSysroot` on the `glibc = 2.99` worker (with `stat_macro.so` passing strict OS runtime `DT_NEEDED` allowlist and remaining an `MRSTUB01` stub with `linked_glibc == host_glibc`!), zero `.rlib` downloads, and `app_bin` executes cleanly without needing `LD_LIBRARY_PATH`!

3. **`e2e_m6d2_reactive_missing_native_libs_retry_for_in_source_link_attribute`:**
   - External `libextreact.so` in `<ext_dir>` (exporting `react_val() -> 55`).
   - Workspace (`attr_lib` -> `app_bin`): `attr_lib/build.rs` emits ONLY `cargo:rustc-link-search=native=<ext_dir>` (NO `cargo:rustc-link-lib`!), and `attr_lib/src/lib.rs` uses raw `#[link(name = "extreact")] extern "C" { fn react_val() -> i32; }`.
   - Asserts:
     - Worker attempt 1 for `app_bin` returns `JobLinkFallback` with `missing_native_libs == ["extreact"]` (recorded by worker proxy!).
     - Worker attempt 2 for `app_bin` succeeds via `LinkMode::ClientVirtualSysroot` with updated `"sysroot"` digest (`exit_code == 0`, zero `.rlib` downloads!).
     - Executing `app_bin` with `LD_LIBRARY_PATH=<ext_dir>` exits `0` and prints `55`!

4. **`e2e_m6d2_static_cap_exceeded_falls_back_cleanly_to_local_link`:**
   - External `libbigstat.a` (~128 KiB archive) in `<ext_dir>`.
   - Workspace (`dep_lib` -> `app_bin`): `dep_lib/build.rs` emits `cargo:rustc-link-search=native=<ext_dir>` and **`cargo:rustc-link-lib=static:-bundle=bigstat`** (unbundled, so `dep_lib` itself compiles remotely as an `rlib` and propagates `bigstat` to `app_bin`!).
   - Runs `many-rusts cargo build --release` with `MANY_RUSTS_BWOB_MAX_EXTERNAL_STATIC_BYTES=4096`.
   - Asserts `app_bin` does NOT execute remotely via `ClientVirtualSysroot` or `WorkerNativeLibc` (falls back cleanly to local hydration + linking after `StaticCapExceeded`), while `dep_lib` compiled remotely, and `app_bin` executes cleanly!

5. **`e2e_m6d2_proc_macro_external_dylib_rejected_and_falls_back_locally`:**
   - Workspace with `dyn_dep` (`rlib` with `build.rs` emitting `cargo:rustc-link-search=native=<ext_dir>` + `cargo:rustc-link-lib=dylib=extver`), `dyn_macro` (`proc-macro` depending on `dyn_dep` and actually calling `dyn_dep::extver_add(...)` inside the macro expansion so `--as-needed` does not strip `DT_NEEDED: libextver.so.1` — exercising `wrap.rs`'s transitive `DagStore` `proc_macro_has_external_dylib` check!), and `app_bin` (using `dyn_macro!()`).
   - Set **`LD_LIBRARY_PATH=<ext_dir>` on the `many-rusts cargo build --release` command** (safe because `collect_normalized_env` never forwards `LD_LIBRARY_PATH` to remote workers, so workers still lack `libextver.so.1` while local `rustc` can `dlopen(libdyn_macro.so)` during local fallback!).
   - Asserts `dyn_macro` NEVER sends any `ExecuteRequest` (rejected locally before RPC so no un-`dlopen`able `.so` is ever built on workers!), while `app_bin` still builds (falling back locally when worker `dlopen` lacks `libextver.so.1`) and executes cleanly (without needing `LD_LIBRARY_PATH` at runtime)!

**Steps:**
1. Write `tests/m6d2_external_libs_e2e.rs`.
2. Run `cargo test --test m6d2_external_libs_e2e`, full `cargo test`, and `cargo clippy --all-targets -- -D warnings` on `precision-5770-vm`.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --test m6d2_external_libs_e2e` passes (all 5 E2E tests!).
  - Full `cargo test` and `cargo clippy --all-targets -- -D warnings` pass with 0 failures and 0 warnings.

**Commit:** `test(m6d-2b): add Milestone 6d-2 end-to-end external system library tests`
