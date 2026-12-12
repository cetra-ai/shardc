# Design Doc: Overnight Deferred Bugfixes & Client Thin-Client Defaults

## Goals

Fix all 8 deferred bugs discovered during the 488-crate overnight real-world sweep (plus the `bwob_local_overflow` thin-client default) cleanly, preserving cross-user Action Cache sharing for normal crates, rolling-upgrade safety across client/coordinator/worker, and full E2E verification:

1. **Bug #3 (`insta`, `figment`):** Stop leaking `CARGO_TARGET_DIR` and `RUSTDOC` environment variables into test binaries spawned by `shardc cargo`.
2. **Bug #6 (`hexyl`, `ron`, `dprint`, `ripgrep`):** Eliminate spurious `no_matching_host_worker` / `no_compatible_link_worker` local fallbacks caused by transient control-channel disconnects or probe timeouts.
3. **Bug #7 (`goblin` `parse_self`) & `bwob_local_overflow` UX default:** Keep local `./target` spotless by default (`bwob_local_overflow = false`) while giving crates whose tests inspect their own `.rlib` on disk a clean opt-in materialization setting (`bwob_hydrate_crates` / `SHARDC_HYDRATE_CRATES`).
4. **Bugs #12 (`openssl-src`), #8 (`rage` / `rust-embed` debug), and #5 (`cxx` / `scratch`):** Detect when a compiled output embeds literal sandbox source or `OUT_DIR` paths into runtime data sections (`.rodata*` / `.data*`), and transparently recompile with real paths (remotely via `bwrap` bind-mount where safe, or locally) while keeping 100% cross-user cache hits for crates that only use `CARGO_MANIFEST_DIR` / `OUT_DIR` at compile time (`include_str!`, `include!`).
5. **Bugs #2 (`askama`) and #10 (`pathfinding` `trybuild`):** Preserve Cargo's relative `input_rs` path inside the worker sandbox for workspace crates (negotiated via worker capability for rolling-upgrade safety) so `proc_macro::Span::call_site().local_file()` matches local `cargo` identically, and pass portable `--remap-path-prefix` for all canonical source and `OUT_DIR` paths so `.rmeta` macro spans and `.rodata` panic locations never leak sandbox paths.

## Non-Goals

- Changing BwoB's default behavior of leaving `.rlib`s as 0-byte stubs (Bug #7 is opt-in per crate).
- Adding a remote `bwrap` bind-mount for arbitrary client `OUT_DIR` paths (Bug #5 `scratch` is a tiny ~40 LOC crate; clean local fallback on `embeds_canonical_out_path` avoids new coordinator/worker mount policy surface).
- Scanning Mach-O / PE binary formats or `lib.rmeta` metadata-only `pub const`/`#[inline]` items for `.rodata` leaks (Linux workers produce ELF binaries and Unix `ar` `.rlib` archives; non-ELF/non-ar files safely return no-leak, and `#[inline]` constants are caught when instantiated in downstream binaries/tests).

## Architecture & Contracts

### Part 1: Client Cargo Hygiene, Probe Resilience & BwoB Defaults (Milestone 1)

1. **Cargo `--config` injection (Bug #3):**
   - Parse optional leading `+<toolchain>` and Cargo global options (`-v`/`-vv`/`-vvv`/`-q`/`--verbose`/`--quiet`/`--frozen`/`--locked`/`--offline`/`--color`/`--color=...`/`--config`/`--config=...`/`-Z`/`-Z...`/`-C`/`-C...`) before classifying the subcommand into **built-in** (`build`/`b`, `test`/`t`, `check`/`c`, `run`/`r`, `bench`, `doc`, `rustc`, `rustdoc`, `metadata`, `clean`, `fix`, `fetch`, `tree`, `update`, `verify-project`, `package`, `publish`, `install`) vs **non-built-in / external** (`clippy`, `nextest`, `insta`, or no subcommand such as `shardc cargo --explain E0382`).
   - Gate both BwoB target-dir and BwoB rustdoc wrapper injection on `!is_non_project_cargo_invocation(cargo_args)`.
   - **Target dir (`build.target-dir`):**
     - Detect user-explicit target dir from `--target-dir`, `--config build.target-dir=...` (scanning all args before `--`), `CARGO_TARGET_DIR`, or `CARGO_BUILD_TARGET_DIR`, and record it in `effective_bwob_target_dir` so `SHARDC_SUMMARY` hydration reporting still works.
     - When none is user-specified:
       - For **built-in subcommands**, inject `--config build.target-dir=<toml_str>` immediately after any leading `+<toolchain>` and leading global options (before the subcommand) instead of setting `CARGO_TARGET_DIR` in the child environment. Cargo does not export `--config build.target-dir` into test binaries, eliminating nested-`cargo` target-dir lock contention (`insta`).
       - For **external / non-built-in subcommands** (`clippy`, `nextest`, etc., where outer `cargo` does not forward `--config` to `cargo-<subcmd>`), keep `cmd.env("CARGO_TARGET_DIR", &bwob_target_dir)`.
   - **Rustdoc wrapper (`build.rustdoc`):**
     - Because Cargo checks the legacy `RUSTDOC` env var *before* `--config build.rustdoc`, handle the cases explicitly (preserving `!is_rustdoc_wrapper_path(...)` anti-recursion guards and `env_remove("SHARDC_REAL_RUSTDOC")` scrubbing):
       - If the user already set `RUSTDOC` in env (and it is not already our wrapper): preserve existing wrapping via `SHARDC_REAL_RUSTDOC=<user>` + `RUSTDOC=<wrapper>` so BwoB stub hydration keeps working.
       - Otherwise, for **built-in subcommands**: if the user set `CARGO_BUILD_RUSTDOC` or a leading `--config build.rustdoc=...` (and it is not already our wrapper), extract that value into `SHARDC_REAL_RUSTDOC`; then inject `--config build.rustdoc=<toml_str>` **after** any leading user `--config` flags (before the subcommand, where Cargo's CLI last-wins order beats `CARGO_BUILD_RUSTDOC` and `.cargo/config.toml`; a rare user `--config build.rustdoc=...` placed *after* the subcommand still wins) and do **not** set `RUSTDOC` in env (fixing `figment::mini_cargo`).
       - For **external / non-built-in subcommands**: keep `cmd.env("RUSTDOC", &wrapper_symlink)`.
   - Update `tests/cargo_shim_e2e.rs` assertions for the injected `--config` arguments and absent `CARGO_TARGET_DIR`/`RUSTDOC` env vars, and add an E2E test confirming test binaries observe neither env var.

2. **Cluster capability probe resilience & `Unknown` vs `Known(false)` (Bug #6):**
   - **1-shot stale control-channel retry:** In `fetch_cluster_status_for_probe` (and shared with `DaemonRequest::GetClusterStatus`), when a transport error evicts a previously cached control channel, reconnect and retry **once** within the remaining probe timeout budget before returning an error.
   - **Preserve stale snapshot across transient errors:** Both `evict_control_channel` and `evict_channel` stop deleting `cluster_host_snapshots[coordinator_url]` (the snapshot stays eligible for stale-grace until `invalidate_cluster_status` or `CLUSTER_HOSTS_STALE_GRACE` expires). In `resolve_cluster_host_snapshot_with_timeout`, on transient transport `Error` (never on auth/permission errors `Unauthenticated`/`PermissionDenied`), serve a still-within-grace cached snapshot and set `retry_after` cooldown, matching `TimedOut` behavior. Update the existing unit test asserting stale-snapshot deletion on control-channel eviction.
   - **Backward/forward-compatible IPC `Unknown` distinction:** Add `#[serde(default)] probe_unavailable: bool` to both `DaemonResponse::MatchingHostWorker` and `DaemonResponse::TreeBundleWorker` (defaults to `false` with older daemons, ignored by older clients). Expose `Result<Option<bool>>` from `DaemonClient::has_matching_host_worker` and `Result<Option<ClusterCapabilities>>` from `DaemonClient::cluster_capabilities`, and update `DaemonClient::has_tree_bundle_worker` accordingly.
   - **Optimistic client policy on `Unknown` (`Ok(None)`):**
     - Host-dylib pre-check (both main `wrap_rustc` and `try_client_assembler_sharding`): short-circuit locally (`no_matching_host_worker`) **only** on `Ok(Some(false))`, never on `Ok(None)`.
     - Tree-bundle attempt (both main `wrap_rustc` and `try_client_assembler_sharding`): when `daemon_caps` is `None`, default `use_bundles_this_attempt = true` (existing `for bundle_attempt in 0..2` retries cleanly without bundles if rejected).
     - Remote link mode selection (`is_remote_link == true`): when `daemon_caps` is `None`, optimistically prepare/attempt `LinkMode::ClientVirtualSysroot` when base sysroot is available (or `LinkMode::WorkerNativeLibc` for Linux native targets when base sysroot is unavailable **and** `!needs_external_sysroot`, matching `select_remote_link_mode`); if the cluster genuinely lacks a compatible worker, `Execute` returns `UnavailableReason` and falls back cleanly.
     - Proactive capability-gated features (`daemon_can_mount_real_manifest` and `has_workspace_layout_worker`): stay conservative (`false`) when `daemon_caps` is `None` so neither real-manifest mounts nor `/__shardc__/ws` requests are ever sent to unverified/legacy workers.

3. **Thin-client default & per-crate BwoB materialization opt-in (Bug #7 + UX):**
   - Flip `ClientConfig::default().bwob_local_overflow` from `true` to `false`. Update `config_m6b2_defaults_env_overrides_and_validation` in `src/config.rs`, explicitly set `bwob_local_overflow = true` in `tests/m6b1_bwob_e2e.rs` (`e2e_bwob_speculative_hedge_suppressed_on_stub_inputs`) and `tests/m2b_daemon_cargo_e2e.rs` (`e2e_shardc_cargo_amplifies_build_jobs_from_cluster`, which tests pooling `12 + local_cores` jobs), and add an explicit thin-client default jobs assertion.
   - Add `pub bwob_hydrate_crates: Vec<String>` on `ClientConfig` (default empty; TOML `client.bwob_hydrate_crates`, env `SHARDC_HYDRATE_CRATES` comma-separated). `SHARDC_HYDRATE_CRATES` **overrides** TOML `client.bwob_hydrate_crates` (with an empty/whitespace-only env value clearing the list), matching all other `SHARDC_*` env overrides. Normalize entries (`trim`, `-` -> `_`, drop empty) on load. When `classified.crate_name` matches any entry, force `omit_output_blobs = false` on **both** daemon and non-daemon direct paths so `.rlib`/`.rmeta` are materialized on disk (fixing `goblin::parse_self`).

### Part 2: Universal Remapping, Workspace-Relative `input_rs`, and `.rodata` Leak Detection (Milestone 2)

1. **Universal portable `--remap-path-prefix` (Bug #10 + foundation for #12/#8/#5):**
   - Every canonical remote `rustc` invocation receives deterministic, cross-user-cacheable `--remap-path-prefix` flags prepended **before** user-supplied `--remap-path-prefix` flags (preserving user last-match-wins precedence):
     - Workspace crates using `/__shardc__/ws[/<rel>]`: `--remap-path-prefix /__shardc__/ws=` (ensures `include!(concat!(env!("CARGO_MANIFEST_DIR"), "/gen.rs"))` panics never leave `/__shardc__/ws/...` in `.rodata`).
     - Workspace crates using legacy `/__shardc__/src` (older workers, `has_user_src_remap`, or real-manifest-mount retry): existing `--remap-path-prefix /__shardc__/src=<rel>` when `client_src_root` is under `cwd` with a valid relative path, falling back to `--remap-path-prefix /__shardc__/src=` if `client_src_root` is outside `cwd` or `rel` fails sanitization (so no canonical compile leaks `/__shardc__/src`).
     - Absolute local path-dependency crates (`manifest_dir.is_some() && !input_rs_is_relative && is_workspace_crate`, e.g., `trybuild` compiling `pathfinding` via absolute path dependency): `--remap-path-prefix /__shardc__/src=` (remaps `/__shardc__/src/src/matrix.rs` -> `src/matrix.rs`, fixing Bug #10).
     - Crates.io / git registry crates (`manifest_dir.is_some() && !is_workspace_crate`): `--remap-path-prefix /__shardc__/src=<sanitized_crate_dir_name>` (e.g., `openssl-src-300.6.1+3.6.3`), falling back to `--remap-path-prefix /__shardc__/src=crate` if the directory name contains `'='`, slashes, control chars, or `"__shardc__"`. Raw non-Cargo `rustc` invocations (`manifest_dir.is_none()`) omit `<crate_dir_name>` and use `--remap-path-prefix /__shardc__/src=` so tempdir names never pollute cache keys.
     - Any remote compile with canonical `OUT_DIR` (`/__shardc__/out`): `--remap-path-prefix /__shardc__/out=out` (removes `/__shardc__/out/...` panic locations from `include!(concat!(env!("OUT_DIR"), "/gen.rs"))`).
   - Update unit tests in `src/client/wrap.rs` (`workspace_relative_src_remap_args_*`) and `tests/file_macro_parity_e2e.rs` (`remote_direct_no_daemon_path_also_remaps_workspace_and_not_external`) for the newly remapped external/raw paths.

2. **Workspace-relative sandbox layout via `/__shardc__/ws[/<rel>]` (Bug #2):**
   - **Rolling-upgrade capability negotiation:** Add `bool supports_workspace_layout = 14;` to `WorkerSummary` and `bool supports_workspace_layout = 16;` to `WorkerRegister`, plumbed everywhere `supports_manifest_dir_mount` is plumbed:
     - `ClusterCapabilities::has_workspace_layout_worker` and `DaemonResponse::TreeBundleWorker`.
     - Coordinator `worker_matches_spec`, `waiter_matches_worker`, `auto_install_targets` (skip legacy workers when `requires_workspace_layout`), and multi-tenant `cluster_status_for_principal` `GroupKey` (include `w.supports_workspace_layout` so grouped summaries never merge incompatible workers).
     - Daemon `ClusterHostSnapshot::best_matching_worker_speed` (filter by `requires_workspace_layout && !w.supports_workspace_layout`) and `retry_without_tree_bundles` (exclude `canonical_ws_rel_dir_from_env(&req.normalized_env).is_some()` so a lost workspace-layout worker does not trigger a doomed non-bundle retry).
     - Direct (non-daemon) path: connect and query `GetClusterStatus` **before** building `req.normalized_args`/`req.normalized_env`/`PathMapping` whenever `is_remote_link || can_use_real_manifest_dir_mount_any_crate || proactive_manifest_env_key.is_some() || workspace_layout_candidate` (passing the cached `ClusterCapabilities` into `try_remote_execute` so `GetClusterStatus` is never called twice, and allowing `try_remote_execute` to rebuild `req.normalized_env`, `req.normalized_args`, and `PathMapping` on reactive retry).
   - **Zero new `ExecuteRequest` fields:** When `input_rs_is_relative == true`, `manifest_dir` is under `cwd`, `!preserve_manifest_env_paths`, `!has_user_src_remap` (preserving existing user `--remap-path-prefix <ws>=/custom-ws` behavior tested in `tests/file_macro_parity_e2e.rs`), and the cluster advertises `has_workspace_layout_worker` (conservative `false` when `daemon_caps == None`):
     - Set canonical manifest root to `/__shardc__/ws` (root crate, `rel == ""`) or `/__shardc__/ws/<rel>` (member crate, e.g., `/__shardc__/ws/testing`), threading this canonical manifest root through `normalize_env_path_value` (so both `CARGO_MANIFEST_DIR` and `CARGO_MANIFEST_PATH` normalize consistently to `/__shardc__/ws[/<rel>]`) and through `PathMapping` (so `.d` env-deps and `stderr` rewrite `/__shardc__/ws[/<rel>]` cleanly back to `src_root`).
     - Keep Cargo's relative `input_rs` (e.g., `testing/tests/paths.rs`) in `normalized_args` (validated by `validate_positional_arg`, no `..`).
     - `requested_manifest_dir_mount_from_env` returns `None` for `/__shardc__/ws` and `/__shardc__/ws/<rel>`, while `validate_normalized_env` validates them via a dedicated `validate_canonical_ws_manifest_dir` (normal UTF-8 path segments, no `..`, no control chars, len <= 4096).
   - **Worker execution (both `linux-ns` and `non-ns`):**
     - `bwrap`: add `--ro-bind <job_dir>/src /__shardc__/ws[/<rel>]` (keeping `/__shardc__/src` bound too) and `--chdir /__shardc__/ws`.
     - `non-ns`: for `rel == ""`, rename `<job_dir>/src` -> `<job_dir>/ws` and symlink `<job_dir>/src -> ws` so `<job_dir>/ws` is a real directory and `getcwd() == CARGO_MANIFEST_DIR == <job_dir>/ws`; for non-empty `rel` with `k` segments, create real parent dirs under `<job_dir>/ws/` and symlink `<job_dir>/ws/<rel>` -> `("../" * k) + "src"`, and set `cmd.current_dir(<job_dir>/ws)` (existing `--remap-path-prefix <sandbox_root_str>=/__shardc__` already maps `<sandbox_root>/ws` -> `/__shardc__/ws`).
   - **Reactive retry args & mapping rebuild:** Whenever reactive retry transitions from canonical `/__shardc__/ws[/<rel>]` to `preserve_manifest_env_paths = true` (on both daemon and direct paths), rebuild `req.normalized_env`, `req.normalized_args` (restoring absolute `/__shardc__/src/<rel_rs_canonical>` + `--remap-path-prefix /__shardc__/src=<rel>` so `rustc` under `cwd = /__shardc__/src` finds the file and preserves `file!()` parity), and `PathMapping` (switching canonical src prefix back to `/__shardc__/src`).

3. **Worker-side streaming ELF/ar `.rodata` leak scanner & client reaction (Bugs #12, #8, #5):**
   - **Bounded-memory scanner (`src/path_leak.rs`):** Zero-dependency pure-Rust scanner handling both Unix `ar` archives (`.rlib`, including GNU `//` extended filename table capped at 16 MiB to prevent OOM on malformed archives; skipping `/`, `/SYM64/`, and `lib.rmeta`) and ELF32/ELF64 (LSB/MSB) binaries/dylibs/objects (including ELF extended section numbering: `e_shnum == 0` -> section header 0's `sh_size`, `e_shstrndx == 0xffff` -> section header 0's `sh_link`). Reads **only** `SHT_PROGBITS` + `SHF_ALLOC` sections (skipping `SHF_COMPRESSED = 0x800`) whose names start with `.rodata`, `.data`, or `.data.rel.ro`, streaming via fixed-size chunk reads (`FileExt::read_exact_at` / slice windows) with `max_needle_len - 1` overlap so 500 MiB binaries use <128 KiB RAM.
   - **Sandbox-mode-aware needles:** On `bwrap` workers, scan for `/__shardc__/src`, `/__shardc__/ws` (`embeds_src`) and `/__shardc__/out` (`embeds_out`). On `non-ns` workers, scan for **both** `<sandbox_root_str>/{src,ws,out}` and `/__shardc__/{src,ws,out}` (since non-ns `rustc` receives `<sandbox_root_str>/...` in `CARGO_MANIFEST_DIR` and `OUT_DIR`).
   - **Proto & Action Cache:** Add `bool embeds_canonical_src_path = 8;` and `bool embeds_canonical_out_path = 9;` to `ActionResult` in `proto/shardc.proto` (automatically persisted in SQLite `ActionCache`; proto3 `false` default preserves compatibility with existing cached entries and older workers).
   - **Client handling (works identically on BwoB 0-byte stub builds & Action Cache hits, on both daemon and direct paths):**
     - Split manifest-mount eligibility into two helpers:
       1. `can_use_real_manifest_dir_mount` (workspace-only — kept for proactive `.rs` scanning and `reject_manifest_path_env_dep` so registry `include_str!` crates never lose cross-user cache hits).
       2. `can_use_real_manifest_dir_mount_any_crate` (path-safe check for *any* crate including crates.io registry crates like `openssl-src` — used for daemon `learned_manifest_env` and reactive `embeds_canonical_src_path` retry).
     - **Pipelined `.rmeta` SVH race (`E0460`) prevention:**
       - `collect_normalized_env_with_options` already scans the crate's `.rs` files (`rs_scan.discovered_keys`). Return `uses_canonical_path_env_macro: bool` on `CollectedEnvResult` (true when `rs_scan.discovered_keys` contains `"CARGO_MANIFEST_DIR"`, `"CARGO_MANIFEST_PATH"`, or `"OUT_DIR"`, or `direct_extern_crates` includes `"rust_embed"` / `"rust_embed_impl"`).
       - When `!preserve_manifest_env_paths && uses_canonical_path_env_macro`, the client ignores early `ExecuteRemoteStreamEvent::PipelinedMetadata` frames on Attempt 1 (zero protocol changes; normal crates without those macros keep 100% pipelining speed). Because `libA.rmeta` is not emitted to Cargo until `ActionResult` passes the `.rodata` leak check, `openssl-src`, `scratch`, `rust-embed`, and all direct `env!()` crates have **zero** `E0460` SVH mismatch race on cold builds.
       - For the narrow residual case where an unrecognized third-party proc-macro expands `env!("CARGO_MANIFEST_DIR")` inside a pipelined `rlib` without mentioning it in `.rs` source and `pipelined_emitted` already fired before `ActionResult`: initialize `let mut pipelined_emitted = None;` *before* `'reactive: loop` (carrying it across retries), gate `allow_speculative_hedge` on `&& pipelined_emitted.is_none()`, record `"CARGO_MANIFEST_DIR"` in `learned_keys` (so subsequent builds proactively preserve real paths), and suppress duplicate JSON metadata artifact lines on retry/fallback (accepting the narrow cold-build third-party proc-macro `rlib -> rlib` SVH caveat).
     - Strict evaluation order on successful `ActionResult` (before writing outputs to disk):
       1. Existing `.d` `find_manifest_path_env_dep` check when `reject_manifest_path_env_dep == true` (preserves `test_manifest_env_dep:*` exact fallback reason).
       2. If `result.embeds_canonical_out_path`: fall back locally (`out_dir_path_baked_in_output`) with `disable_shardable_fallback = true` (precedence over `embeds_canonical_src_path` because a manifest bind-mount cannot fix a baked `OUT_DIR`).
       3. Else if `result.embeds_canonical_src_path && !preserve_manifest_env_paths`:
          - Record `"CARGO_MANIFEST_DIR"` in daemon `learned_keys` unconditionally (so subsequent builds skip the canonical compile).
          - If `can_use_real_manifest_dir_mount_any_crate` and a mount-capable worker is online (`has_manifest_dir_mount_worker`): retry remotely with `preserve_manifest_env_paths = true` (rebuilding `normalized_env`, `normalized_args`, and `PathMapping`), even if `pipelined_emitted.is_some()`.
          - Otherwise: fall back locally (`src_dir_path_baked_in_output`) with `disable_shardable_fallback = true`.
     - Add human-readable entries in `format_hydration_reason` (`src/client/hydrate.rs`) for `out_dir_path_baked_in_output` and `src_dir_path_baked_in_output`.

## Key Decisions & Trade-Offs

| ID | Decision | Alternatives Rejected & Why |
|---|---|---|
| D1 | Use Cargo `--config build.target-dir` & `--config build.rustdoc` for built-in subcommands; preserve env wrapping when user sets `RUSTDOC` or invokes external subcommands (`clippy`, `nextest`). | Always env vars (leaks into `insta`/`figment` tests); `CARGO_TARGET_*_RUNNER` wrapper (breaks user runners); always `--config` (dropped before external subcommands and overridden by legacy `RUSTDOC` env). |
| D2 | 1-shot stale control-channel retry + keep stale snapshot across transient transport errors + additive `probe_unavailable: bool` IPC field with optimistic remote linking on `Unknown`. | Retry-only without `Unknown` (still triggers false 866 MiB local fallbacks on 2s timeout); changing `has_worker` to `Option<bool>` (breaks wire compat with running daemons). |
| D3 | Flip `bwob_local_overflow` default to `false`; add normalized `bwob_hydrate_crates` / `SHARDC_HYDRATE_CRATES` opt-in for Bug #7. | Always materialize workspace `.rlib`s on `cargo test` (bloats `./target` on large workspaces for a 1-in-500 edge case). |
| D4 | Streaming worker-side ELF/ar `.rodata`/`.data` scan (both `/__shardc__/...` and non-ns `<sandbox_root>/...`) + `ActionResult` flags, paired with universal `--remap-path-prefix` and pipelined-aware reactive retry. | Rejecting all registry `# env-dep:CARGO_MANIFEST_DIR` / `OUT_DIR` (destroys cross-user cache for `include_str!`/`include!` and still misses `rust-embed` Bug #8); client-side scanning (incompatible with BwoB stubs). |
| D5 | Local fallback (`disable_shardable_fallback = true`) on `embeds_canonical_out_path` rather than a new `bwrap` `OUT_DIR` mount protocol. | Full `real_out_dir_mount` across proto/coordinator/worker (high complexity for 1 tiny ~40 LOC crate `scratch`). |
| D6 | Capability-negotiated (`supports_workspace_layout`) canonical `CARGO_MANIFEST_DIR = /__shardc__/ws[/<rel>]` + relative `input_rs` on both `bwrap` and `non-ns`, bypassing only when user passes a source `--remap-path-prefix` or `preserve_manifest_env_paths` is active. | Unconditional `/__shardc__/ws` without capability flag (breaks rolling upgrades against older clusters); adding `ExecuteRequest.workspace_rel_dir` (touches 103 struct literals); tactical `askama`-only stderr fallback (fragile). |

## Open Questions

None — all options were selected by the user.

## Milestones

Milestone 1 finishes first on the client IPC/wrap surface (`src/client/daemon.rs`, `src/client/wrap.rs`), while Milestone 2's pure scanner (`src/path_leak.rs`) and proto/coordinator/worker phases have zero overlap with Milestone 1 and run in parallel alongside Milestone 1; Milestone 2's client phases build cleanly on top of Milestone 1:

1. **Milestone 1 — Client Reliability, Cargo Hygiene & BwoB Defaults**
   - *Delivers:* Bug #3 (`insta`/`figment` clean `--config` injection), Bug #6 (probe retry + stale grace + `Unknown` vs `Known(false)` + optimistic remote linking on `Unknown`), Bug #7 (`bwob_hydrate_crates` / `SHARDC_HYDRATE_CRATES`), and `bwob_local_overflow = false` default.
   - *Depends on:* Current `main` (`47ca907`).
   - *Leaves out:* Worker/proto changes, `.rodata` scanning, and relative `input_rs`.

2. **Milestone 2 — Path Fidelity & Runtime Canonical-Path Leak Detection**
   - *Delivers:* Streaming ELF/ar `.rodata` leak scanner + `ActionResult` flags, universal `--remap-path-prefix` (Bug #10 `pathfinding`), capability-negotiated workspace-relative `input_rs` via `/__shardc__/ws[/<rel>]` (Bug #2 `askama`), and pipelined-safe client reactive retry / fallback on `embeds_canonical_src_path` / `embeds_canonical_out_path` (Bugs #12 `openssl-src`, #8 `rage`, #5 `cxx`).
   - *Depends on:* Pure scanner + proto/coordinator/worker phases depend only on `main` (`47ca907`) and run in parallel with Milestone 1; client phases depend on Milestone 1 (`Option<ClusterCapabilities>` in `daemon.rs` and `wrap.rs`).
   - *Leaves out:* Remote `OUT_DIR` bind-mounting (local fallback is used for `embeds_canonical_out_path`).
