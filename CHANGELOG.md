# Changelog

All notable changes to `shardc` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-18

### Added
- **Coordinator-Side In-Flight Compile Coalescing (Singleflight):** Deduplicates concurrent cache-miss compilations across parallel worktrees, agents, and CI jobs on both Rust (`ExecutionService::execute`) and C/C++ (`ExecutionService::execute_c`) paths via `InFlightCompileRegistry`.
  - Streams live progress (`InstallingToolchain`, `AcceptedJobId`, and pipelined `.rmeta` `PipelinedMetadata`) to both live and late-joining followers while respecting each caller's own `omit_output_blobs`, inline blob hydration, and `session_id` CAS pins.
  - Refcounted subscriber cancellation keeps the worker compile alive if the leader disconnects while followers remain, and cancels the worker job immediately once the last subscriber disconnects.
  - Strictly isolates namespaces/tenants, `--no-cache` requests, cross-glibc `WorkerNativeLibc` proc-macro bounds, and CGU sharding eligibility, evicts in-flight entries on `purge_tenant_cache`, shares deterministic compile errors (`exit_code != 0`), and falls back cleanly on transient worker errors.
  - Exposes Prometheus metrics `shardc_singleflight_in_flight`, `shardc_singleflight_waiters`, and `shardc_singleflight_coalesced_total`, with deferred Action Cache miss/hit accounting to prevent double-counting coalesced hits.

## [1.1.0] - 2026-12-18

### Added
- **0-RTT Local Action Cache (`M18b`):** Persistent SQLite local Action Cache (`local_ac`) with epoch, workspace, and digest indexing, `StartBuild` FIFO verification runner, and `VerifyAndPinOutputs` coordinator RPC with durable per-namespace `cache_epoch` atomic purge rotation — collapsing WAN round-trips on warm rebuilds and worktrees.
- **1-RTT Optimistic Execute (`M18a`):** Negotiated inline input caps (`512 KiB` single / `2 MiB` total) advertised via `ClusterStatus` and `optimistic_execute` config so small crates skip pre-upload round-trips.
- **Client Local CAS & Generalized Overlays (`M3a` / `M3b`):** Single-owner daemon `CasStore` with singleflight downloads, `EnsureCasBlobs`, CoW reflink materialization, and generalized `LocalInvocationOverlay` with CAS hardlinks and dep-info rewriting.
- **Lazy Thin-Binary Stubs (`M4`):** Added `ThinBinariesMode`, `SHARDC_EXEC_STUB_V1` executable stubs gated on coordinator retention, `shardc-exec-stub` transparent hydration, and `shardc hydrate` CLI support — dramatically shrinking `./target` disk usage for large multi-binary / `--tests` workspaces while excluding `.wasm` artifacts.
- **Linux `cdylib` & `rlib,cdylib` Remote Linking:** Remote linking and Action Cache support for Linux `cdylib` and mixed `rlib,cdylib` crates, plus allowing Cargo's `-C prefer-dynamic` flag on proc-macro crates.
- **`wasm32-unknown-unknown` Remote Linking (`LinkMode::SelfContained`):** Added `LinkMode::SelfContained` and worker `supports_self_contained_linking` capability across proto, coordinator, worker, and client so `wasm32-unknown-unknown` `bin`/`cdylib` crates link and cache remotely.
- **OOM Memory-Floor Retries & High-Memory Scheduling:** Workers advertise `max_job_memory_bytes` and honor `AssignJob.min_memory_bytes`; OOM compilations automatically retry on higher-memory workers with local fallback. Added soft high-memory worker preference with an `8 GiB` Attempt-0 floor for LTO, `opt+cgu1`, and bitcode shard0 jobs, plus single elevated-memory sharded OOM retry.
- **Workspace Manifest Staging & `proc-macro-crate` Compatibility:** Added `supports_ws_manifest` and `supports_real_ws_manifest` capabilities, ancestor workspace `Cargo.toml` staging, and worker `CARGO` locate-project shim injection.
- **Deterministic Build Scripts & Linux `split-debuginfo` Normalization:** Inject `SOURCE_DATE_EPOCH=0` under `deterministic_build_scripts`, normalize Linux `split-debuginfo=unpacked|packed` to `off` for remote builds, and exclude compiled native libraries/binaries in `out_dir_hygiene`.

### Changed
- Raised default client and coordinator `max_source_bytes` to `128 MiB`.
- Bumped default `worker.job_timeout_secs` from `600s` to `1200s` (configurable via `SHARDC_WORKER_JOB_TIMEOUT_SECS`) and raised the bitcode UDS socket timeout to `1200s` for very large sharded crates.
- Bounded bitcode `.rlib` repacking in `reconcile_and_repack_bitcode_rlibs` by `max_job_fsize_bytes` (default `2 GiB`, clamped to `4 GiB`) instead of the `512 MiB` per-CGU input cap.
- Raised `RLIMIT_NOFILE` and hoisted `--config` flags in `shardc cargo` to prevent shadowing.
- Improved input collection failure reporting with granular fallback reasons.

### Fixed
- Skip auto-install reservation on OOM memory-floor retries.
- Raised `env!` macro scan cap and preserved pipelined `.rmeta` SVH consistency.
- Fixed `cc-wrap/cc` and `cc-wrap/c++` symlinks for autotools compatibility.
- Supported Cargo 1.101 `build-dir` layout and runtime `OUT_DIR` omission.

## [1.0.0] - 2026-12-15

### Added
- Initial stable release of `shardc` distributed Rust & C/C++ compilation, intra-crate LLVM CGU sharding on stock `rustc` + `libLLVM.so`, thin `./target` stubs, macOS Apple Silicon remote cross-compilation to Linux workers, Linux namespace / KVM microVM sandboxing, and tiered S3 CAS.

[1.2.0]: https://github.com/cetra-ai/shardc/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/cetra-ai/shardc/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/cetra-ai/shardc/releases/tag/v1.0.0
