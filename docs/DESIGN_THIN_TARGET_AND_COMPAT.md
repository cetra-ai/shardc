# Design Doc: Outreach Compatibility Polish & Thin Target v2

## 1. Goals and Non-Goals

### Goals
1. **Unblock 100% remote compilation on SurrealDB and Fuel Core (M1):**
   - Support ancestor workspace manifest staging (`ws_manifest/Cargo.toml`) and the worker `CARGO` `locate-project` shim **together** with real `CARGO_MANIFEST_DIR` bind-mounts (unblocking crates like `surrealdb-core` that both invoke `env!("CARGO_MANIFEST_DIR")` and use `proc-macro-crate` workspace dependency renames).
   - Give known high-memory single-unit / LTO compilations (`-C lto*`, `-C linker-plugin-lto`, or `-C opt-level=2|3|s|z` / `-O` combined with `-C codegen-units=1`, like `fuel_core`) an elevated Attempt-0 per-job memory floor (`8 GiB`, clamped by worker cap) and soft preference for larger-memory workers so they succeed cleanly on Attempt 0 without wasting time on an OOM kill, firing noisy alerts, or risking a pipelined-`.rmeta` SVH mismatch if a retry worker disconnects.
2. **Eliminate avoidable `input_collection_failed` fallbacks on large `-sys` crates (M2 — Option 2):**
   - Exclude native build artifacts (`*.a`, `*.lib`, `*.so`, `*.so.*`, `*.dylib`, `*.dll`, `*.rlib`, `*.rmeta`, and compiled ELF/Mach-O/PE binaries detected by magic bytes) from `OUT_DIR` tree bundles, raise the shared `max_source_bytes` default on both client and coordinator from `64 MiB` to `128 MiB` (covering `aws-lc-sys`'s `68 MiB` crate source while keeping `crates.io` zero-upload fetch bit-identical), and report granular trace fallback sub-reasons so `protobuf-src` and `aws-lc-sys` compile remotely.
3. **Eliminate per-worktree hydration bloat via a shared client CAS + overlay hydration (M3a & M3b — Option 3):**
   - Persist hydrated and downloaded artifacts in an LRU-managed local client CAS owned exclusively by each client daemon (`<resolved_data_dir>/client/cas-<16hex>`, default `~/.cache/shardc/client/cas-<16hex>` on Linux and `~/Library/Caches/shardc/client/cas-<16hex>` on macOS), with per-digest download singleflight and copy-on-write reflink materialization (`FICLONE` / `clonefile`) for real files on disk.
   - Generalize `LocalInvocationOverlay` (placing ephemeral overlay directories on the **same filesystem** under `<resolved_data_dir>/client/overlays-<16hex>/`, never `/tmp`) so local `build.rs`, proc-macro, fallback `rustc`/`clippy`, and `rustdoc` invocations hardlink stubbed deps (`0o444`/`0o555`) from the shared client CAS while keeping `./target/shardc/*/deps/*.rlib` and `*.rmeta` as 108-byte stubs permanently — zero in-place hydration bloat, zero cross-worktree duplication, and zero POSIX inode `mtime` conflicts.
4. **Add lazy on-demand thin-binary stubs (M4 — Option 1):**
   - Avoid downloading unexecuted test binaries (and optionally all binaries) during `cargo build` / `cargo build --tests`, writing a tiny self-hydrating executable stub (`SHARDC_EXEC_STUB_V1`) instead that transparently hydrates from the local daemon's client CAS or remote coordinator CAS on first `execve`, runs macOS ad-hoc `codesign` when required, atomically replaces itself in-place preserving Cargo's `mtime`, and `execv`s the real binary.
   - Default `thin_binaries = "tests"` (stub `--test` executables by default; download `[[bin]]` eagerly for seamless `lldb`/`docker COPY` ergonomics), with `"all"` and `"off"` configurable via config and env.

### Non-Goals
- Running `build.rs` scripts remotely or caching `build.rs` outputs in `target/*/build/` (remains local by design for host probes and C/C++ build safety).
- Adding a FUSE filesystem or kernel-level virtual filesystem dependency (all thin-binary and overlay mechanisms remain pure userspace POSIX).
- Modifying `ActionResult` protobuf wire format. (`WorkerRegister`, `WorkerSummary`, and `ExecuteRequest` receive strictly scoped capability/field additions only where explicitly required by M1's wire contract.)
- Changing Cargo's own binary/fingerprint semantics or requiring a custom `rustc` / `cargo` fork.

---

## 2. Architecture

### 2.1 High-Level Component Map

```
                   ┌──────────────────────────────────────────────┐
                   │   shardc client (cargo wrapper / exec-stub)  │
                   ├──────────────────────┬───────────────────────┤
                   │  Thin-target emitter │  Local overlay runner │
                   │  • MRSTUB01 (.rlib/  │  • Ephemeral TempDir  │
                   │    .rmeta/.so)       │    in data_dir/client │
                   │  • ExecStub (tests / │  • Hardlinks from     │
                   │    optional bins)    │    Client CAS (0444)  │
                   │                      │  • Rewrites --extern, │
                   │                      │    -L, and output .d  │
                   └──────────┬───────────┴──────────┬────────────┘
                              │ UDS (pinned lease)   │ hardlink / reflink
                              ▼                      ▼
                   ┌──────────────────────────────────────────────┐
                   │  shardc local daemon (single-owner CAS)      │
                   │  (<resolved_data_dir>/client/cas-<16hex>)    │
                   │  • Exclusive CasStore owner (LRU-bounded)    │
                   │  • Singleflight CAS downloads                │
                   │  • Pins blobs across UDS handoff (no TOCTOU) │
                   └──────────────────────┬───────────────────────┘
                                          │ gRPC / HTTP CAS
                                          ▼
                   ┌──────────────────────────────────────────────┐
                   │   shardc coordinator + workers               │
                   │   • Attempt-0 LTO/CGU=1 soft preference +    │
                   │     8 GiB memory floor                       │
                   │   • real_manifest_dir_mount + ws_manifest    │
                   │     (capability-gated: supports_real_ws_*)   │
                   │   • matched_action_key confirms CAS retention│
                   └──────────────────────────────────────────────┘
```

### 2.2 Part-by-Part Contracts

#### A. Real Manifest Dir Mount + Workspace Manifest Staging (M1)
- **Capability Gate (new wire bit):** Existing `5af0543` workers already advertise `supports_ws_manifest = true` and `supports_manifest_dir_mount = true`, yet reject combining the two. Therefore M1 adds an explicit capability bit `supports_real_ws_manifest` on `WorkerRegister` and `WorkerSummary` (and propagates it through grouped tenant status and daemon `ClusterCapabilities`). Clients attach `ws_manifest/Cargo.toml` alongside `real_manifest_dir_mount` **only** when a worker advertises `supports_real_ws_manifest` (true on `linux-ns` and `kvm-microvm` once guest forwarding is wired, or gated strictly to `linux-ns` if KVM guest does not forward it — M1 wires both or gates KVM cleanly to match what the worker actually executes).
- **Request Contract & ActionKey:** Add a dedicated keyed field on `ExecuteRequest` carrying the real workspace root directory path (e.g., `/home/u/surrealdb`), hashed into `ActionKey` so cache entries with vs. without a mounted real workspace manifest never collide. All three client paths — daemon `wrap` (initial + reactive retries), direct `--no-daemon` `remote_exec`, and `rustdoc_wrap` — preserve `ws_manifest/Cargo.toml` + the workspace root field when transitioning to `real_manifest_dir_mount` if `supports_real_ws_manifest` is available.
- **Validation & Overlap Safety:** Coordinator and worker validate that:
  1. The declared workspace root passes real-mount path validation (rejecting `/`, `/tmp`, `/usr`, `/etc`, `/proc`, `/__shardc__`, etc.).
  2. It is a **strict ancestor** of `real_manifest_dir_mount` whose relative member path passes `can_stage_ws_manifest_for_rel`.
  3. The mounted **file** path `{real_ws_root}/Cargo.toml` (not the directory `{real_ws_root}`, since `real_manifest_dir_mount` and `real_out_dir_mount` are descendants of `{real_ws_root}`) does not overlap `real_out_dir_mount` or any worker `mounted_ro` system/toolchain path.
- **Worker Execution & `cwd` Handling:**
  - Inside `bwrap`, `--ro-bind` `ws_manifest/Cargo.toml` at `{real_ws_root}/Cargo.toml`, bind `shardc-cargo-locate` at `/__shardc__/bin/shardc-cargo-locate`, and set `CARGO=/__shardc__/bin/shardc-cargo-locate`.
  - Because `in_sandbox_cwd` under `real_manifest_dir_mount` is `/__shardc__/src` (whose parent `/__shardc__` has no `Cargo.toml`), `shardc-cargo-locate` replaces `cwd` with `CARGO_MANIFEST_DIR` as its base directory whenever `cwd == /__shardc__/src` and `CARGO_MANIFEST_DIR` is a non-canonical absolute path — handling both absent `--manifest-path` and relative `--manifest-path Cargo.toml`.
  - Because `{real_ws_root}/Cargo.toml` is already at its real host path, both `shardc-cargo-locate` ancestor walks and direct `CARGO_MANIFEST_DIR` parent walks succeed with zero dep-info remapping.

#### B. Attempt-0 High-Memory Floor for LTO / Single-CGU Optimized Crates (M1)
- **Classification:** Before Attempt 0 dispatch, the coordinator classifies an `ExecuteRequest` as high-memory when its normalized flags include any of:
  - `-C lto` (including `=thin`, `=fat`, `=yes`, `=true`, bare `-C lto`) or `-C linker-plugin-lto`, OR
  - `-C codegen-units=1` combined with an optimizing level (`-C opt-level=2|3|s|z` or `-O`).
- **Soft Preference & Floor (distinct from hard OOM filter):**
  - Soft memory preference is a **separate parameter** from hard `min_job_memory_bytes` so Attempt 0 NEVER hard-excludes smaller workers, NEVER bypasses `local_idle_slots`, and NEVER suppresses `auto_install_targets`.
  - When soft memory preference is set and multiple eligible workers are free (or during fair-share waiter slot simulation), higher `max_job_memory_bytes` workers are preferred first (so 96 GiB burst workers win over an 8 GiB base worker even if the base worker has slightly higher `speed_score`).
  - On Attempt 0 dispatch of a high-memory crate, the coordinator sets `AssignJob.min_memory_bytes` to `8 GiB` clamped to `assigned_worker.max_job_memory_bytes` **only when `assigned_worker.max_job_memory_bytes > 0`** (never clamping to `0` on legacy/uncapped workers).
  - If a high-memory crate still OOMs at `8 GiB`, the existing Phase-4 OOM retry escalates cleanly to `> 8 GiB` (up to `16 GiB` on burst workers).

#### C. `OUT_DIR` Hygiene, Shared Source Cap & Actionable Diagnostics (M2)
- **`OUT_DIR` Hygiene Exclusions:** Under `out_dir_hygiene` (enabled by default), `OUT_DIR` tree packing excludes build-script native/binary byproducts that `rustc` never reads via `/__shardc__/out/` (unless explicitly in `keep_rel_paths`):
  - Native static/shared libraries and Rust intermediates anywhere in `OUT_DIR`: `*.a`, `*.lib`, `*.so`, `*.so.*`, `*.dylib`, `*.dll`, `*.rlib`, `*.rmeta` (`-L native=...` libraries are already collected separately into `native/<idx>/`, never via `out/`).
  - Existing object/dep/debug byproducts (`*.o`, `*.obj`, `*.d`, `*.dep`, `*.pdb`) and `CMakeFiles/` directories.
  - Compiled native executables detected by **strict binary magic bytes** (ELF `\x7fELF`, Mach-O 32/64-bit magic or fat `0xCAFEBABE`/`0xBEBAFECA` with `nfat_arch` in `1..=16` and valid Mach-O `cputype` at offset `8..12` to avoid colliding with Java `.class` files, and PE `MZ` with valid `e_lfanew` at offset `0x3c` pointing to `PE\0\0` to avoid colliding with generated text/data files — **never** bare `+x` mode bits and never following symlinks).
  - All new hygiene rules are included in `TreePackExclusions` and the client daemon's tree-bundle cache key so stale cached bundles are never reused across config/version upgrades.
- **Unified 128 MiB Default `max_source_bytes` (preserving `crates.io` zero-upload fetch):**
  - Raise BOTH `client.max_source_bytes` and `coordinator.max_source_bytes` defaults from `64 MiB` to **`128 MiB`** (safely within `MAX_TREE_BUNDLE_EXTRACT_BYTES = 256 MiB`).
  - Do **not** apply client-only `-sys` source filtering inside `CARGO_MANIFEST_DIR`, because coordinator `crates.io` zero-upload fetch verifies the exact `src` `TreeBundle` BLAKE3 digest against the unpacked `.crate` tarball. Raising both defaults to `128 MiB` handles `aws-lc-sys` (`68 MiB` unpacked crate source) cleanly while keeping `crates.io` zero-upload fetch bit-identical.
- **No Unsound `OUT_DIR` Skipping:** Never skip an entire oversized `OUT_DIR` based on static `.rs` scanning for literal `include*!`/`OUT_DIR` (macros like `tonic::include_proto!` or proc-macros read `OUT_DIR` without literal `include!` in crate source). If `OUT_DIR` still exceeds the budget after hygiene exclusions, fail collection cleanly and fall back locally with a granular trace reason (`input_collection_src_budget_exceeded`, `input_collection_out_dir_budget_exceeded`, `input_collection_io_error`, etc.) instead of opaque `input_collection_failed`.

#### D. Shared Client Local CAS & CoW Reflink Materialization (M3a)
- **Single-Owner Client CAS Isolation:**
  - `CasStore` maintains an in-memory LRU index and sweeps `tmp/` on `open()`, so it MUST have a single owning process.
  - Each client daemon owns `<resolved_data_dir>/client/cas-<16hex>` keyed by the **resolved daemon socket identity** (`transport.fingerprint()[..16]` for default sockets, or a 16-hex BLAKE3 hash of the resolved socket path whenever `client.daemon_socket` / `SHARDC_DAEMON_SOCKET` is explicitly set). That shares one CAS across **all worktrees** of a default account while guaranteeing strict 1:1 daemon ↔ `CasStore` ownership even for parallel explicit-socket daemons.
  - Default size cap: `10 GiB` (configurable via `client.local_cas_max_bytes` / `SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES`, forwarded across daemon auto-spawn `connect_or_spawn` just like `SHARDC_CLIENT_LOCAL_AC_MAX_BYTES`), using `CasKeyMode::DigestAndExec` (`0o444` for non-exec blobs, `0o555` for executables).
  - Non-daemon processes (`--no-daemon`, `shardc-exec-stub`) **never** call `CasStore::open()`; UDS-connected clients obtain the daemon's active `overlays_dir` / CAS key directly from the daemon (avoiding any key drift when `shardc cargo` strips `SHARDC_AUTH_TOKEN` from child env!).
- **Eviction-Race-Free Handoff & Singleflight:**
  - The daemon deduplicates concurrent downloads per digest via singleflight, verifies BLAKE3, commits the **exact unsigned bytes** to its `CasStore`, and holds a `PinGuard` tied to the active UDS claim lease (mirroring `uds_claim_guard`) until the client finishes hardlinking/reflinking/copying — eliminating any eviction TOCTOU window. Clients must never rename, mutate, or `codesign` a pinned CAS blob path in place.
- **CoW Reflink Materialization & macOS `codesign` Ordering:**
  - When materializing real files into `./target` (non-stubbed binaries, explicit `shardc hydrate`, or hydrated exec-stubs), attempt copy-on-write reflink (`FICLONE` on Linux Btrfs/XFS, `clonefile` on macOS APFS) from the pinned client CAS blob onto a private temp file in the destination directory, falling back to streaming copy on `EXDEV` / unsupported FS.
  - On macOS, run `maybe_codesign_staged_macho` (`MH_EXECUTE`) **after** reflinking/copying out of client CAS onto the private staging temp file and **before** `set_times(orig_mtime)` + atomic `rename()`, so the shared client CAS always stores the unmodified BLAKE3-verified bytes while every materialized Apple Silicon executable is properly ad-hoc signed with preserved `mtime`.

#### E. Generalized Overlay Hydration for Local Invocations (M3b)
- **Same-Filesystem Ephemeral Overlays:**
  - Place `LocalInvocationOverlay` directories under the daemon-reported `<resolved_data_dir>/client/overlays-<16hex>/` (keyed identically to the owning daemon's `cas-<16hex>` on the same filesystem, NEVER `/tmp` which is commonly `tmpfs` and causes `EXDEV`!), with startup sweep of orphaned dirs from crashed processes. Under `--no-daemon` (when no daemon is running), local invocations download stubs directly into an ephemeral per-invocation overlay `TempDir` under `<resolved_data_dir>/client/overlays-direct/` (keeping `./target/shardc/*/deps/` as stubs without opening any daemon `CasStore`).
- **Universal Overlay Hydration:**
  - Generalize `LocalInvocationOverlay` (currently used only for shadow-tainted fallbacks) so **all** local `rustc`, `clippy`, `rustdoc`, `build.rs`, client-assembled sharding (`ShardableLocalLink`), and fallback invocations consuming `MRSTUB01` stubs populate their ephemeral overlay directory by **hardlinking** (`0o444`/`0o555`) from the daemon-pinned client CAS blobs (falling back to copy only on `EXDEV`), leaving `./target/shardc/*/deps/*.rlib` and `*.rmeta` as 108-byte stubs permanently.
  - Decouple **both** shadow-taint gates from `overlay.is_some()` — gate `BuildRecipe` suppression AND `try_shardable_local_link` abort specifically on `overlay.has_shadow_tainted_rebuilds`, threading the overlay (and `.d` rewriting) cleanly into client-assembled local Shard 0 / local linking so non-tainted `ShardableLocalLink` builds continue sharding cleanly without hydrating `./target` in place.
  - Rewrite overlay directory paths back to original `target/shardc/*/deps/` paths inside generated `.d` dep-info files on **all** overlay-backed local runs (both staged and non-staged `rustc`/`clippy`/`rustdoc`/sharded local link) so Cargo's dependency tracking and fingerprints remain 100% accurate.

#### F. Lazy On-Demand Thin-Binary Stubs (M4)
- **Configuration, Eligibility & CLI:**
  - Config key: `client.thin_binaries = "tests" | "all" | "off"` (default `"tests"` when `thin_target = true`; `"off"` when `thin_target = false`), overridable via `SHARDC_THIN_BINARIES`.
  - **Strict target-kind eligibility:** Exec-stubbing applies **only** to `RemoteLinkKind::Test` (under `"tests"` and `"all"`) and `RemoteLinkKind::Bin` (under `"all"` only), and strictly to executable binary outputs (`out.is_executable && !is_stub_eligible_output(&out.rel_path)`). It **never** applies to `RemoteLinkKind::Cdylib` (`.so`/`.dylib` loaded via `dlopen`/FFI), `RemoteLinkKind::ProcMacro`, or `build_script_*`.
  - `thin_target_hydrate_crates` forces eager download for named crates even under `"tests"` or `"all"`.
  - Existing `shardc hydrate [path]` (keeping the existing CLI signature) recognizes and materializes both `MRSTUB01` and `SHARDC_EXEC_STUB_V1` stubs (explicitly hydrating binaries before `lldb`, `objdump`, `strip`, or `docker COPY`).
- **Stub Format (`SHARDC_EXEC_STUB_V1`) & Security:**
  - Compact executable (`0o755`) shebang file:
    ```
    #!/<short_bin_dir>/shardc-exec-stub
    # SHARDC_EXEC_STUB_V1
    # digest=<64-char-blake3>
    # size=<u64>
    # coordinator=<advisory-coordinator-url>
    # checksum=<32-char-blake3-hex>
    ```
  - **Security invariant:** The stub **never** carries a `config=` path and **never** redirects connections or auth tokens to an untrusted coordinator URL! `shardc-exec-stub` resolves `Config` strictly from trusted user sources (`SHARDC_CONFIG` / `~/.config/shardc/config.toml` + env); `# coordinator=` is used strictly as an advisory match check (refusing mismatch rather than sending tokens elsewhere).
  - Dedicated symlink `<client_bin_dir>/shardc-exec-stub -> shardc`, ensured by the client wrapper itself before emitting a stub (so direct `RUSTC_WRAPPER=shardc` usage outside `shardc cargo` works identically), and dispatched synchronously in `main.rs` via `std::env::args_os()` (before `args()`, preserving non-UTF-8 arguments passed to user binaries/tests!).
  - If `<client_bin_dir>/shardc-exec-stub` exceeds Linux's conservative 120-byte shebang limit or contains whitespace, `shardc` eagerly downloads the binary instead of writing a broken stub.
- **Coordinator CAS Persistence Confirmation Contract:**
  - When `thin_binaries` selects an executable for stubbing, the client sets `omit_output_blobs = true` (which disables worker `conditional_overlapped_upload` so the binary is committed to Coordinator CAS instead of ephemeral `UploadBlobLive`) and skips eager download of the executable output (while still downloading non-stub sidecars like `.d` / `.dSYM` / `.pdb`).
  - **Confirmation invariant:** The client emits `SHARDC_EXEC_STUB_V1` **only** when the coordinator confirms CAS/AC retention via `matched_action_key.is_some()` on `ExecuteEvent` / `GetActionResultResponse`!
  - Whenever `--no-cache`, `WorkerNativeLibc`, `client.cache_linked_binaries = false`, or `matched_action_key.is_none()` (e.g., binary exceeded `max_cached_binary_bytes` or ran on a pre-M8b worker), the client eagerly downloads the committed binary while the session pin holds it instead of emitting an exec-stub.
- **Execution & Self-Hydration Flow:**
  1. `execve` invokes `shardc-exec-stub <invoked_path> [user_args...]`.
  2. Resolve symlinks (`target_path = canonicalize(invoked_path)`) so invoking via a symlink replaces the target stub rather than clobbering the symlink, while preserving `invoked_path` as `argv[0]` for `execv`.
  3. Read `target_path`. If it is no longer a `SHARDC_EXEC_STUB_V1` stub (already hydrated by a concurrent process), immediately `execv(target_path, [invoked_path, user_args...])`.
  4. Validate checksum and advisory coordinator match; request `<digest>` from the local daemon over UDS (auto-starting the daemon if stopped; note that if `SHARDC_AUTH_TOKEN` was ephemeral during build and absent during direct execution, the user sees a clear diagnostic pointing to `shardc hydrate` or auth config).
  5. Record `stub_mtime = stat(target_path).mtim`. Stage into a temp file in `target_path.parent()` via reflink (or copy) from the daemon-pinned client CAS blob, set `0o755`, run `maybe_codesign_staged_macho` on macOS, restore `set_times(stub_mtime)`, and atomically `rename()` over `target_path` (no `ETXTBSY`, race-safe under parallel test execution, preserves Cargo fingerprints; note for `[[bin]]` under `"all"`, Cargo hardlinks `deps/<bin>-<hash>` -> `<profile>/<bin>` so atomic rename safely breaks the hardlink while preserving `mtime`).
  6. If `target_path.parent()` is read-only, hydrate to an executable temp file under client staging and `execv` that instead.
  7. Call `execv(real_path, [invoked_path, user_args...])`, preserving PID, stdio, env, signals, non-UTF-8 argv, and exit code.

---

## 3. Decisions and Trade-Offs

| Decision | Choice | Rejected Alternatives & Why |
|---|---|---|
| **M1: Capability gate for `real_manifest_dir_mount + ws_manifest`** | Add explicit `supports_real_ws_manifest` on `WorkerRegister` + `WorkerSummary` and a keyed `ExecuteRequest` field for `{real_ws_root}` | **Reusing `supports_ws_manifest`:** Rejected because `5af0543` workers already advertise `supports_ws_manifest = true` while rejecting `ws_manifest` under `real_manifest_dir_mount`. **Mounting at `/__shardc__/ws/Cargo.toml` + env override:** Rejected because mounting at `{real_ws_root}/Cargo.toml` supports both `proc-macro-crate` (`cargo locate-project`) and direct `CARGO_MANIFEST_DIR` parent walks. |
| **M1: Preventing Attempt-0 OOM on LTO / CGU=1 crates** | Distinct soft higher-memory worker preference + `8 GiB` Attempt-0 floor (clamped only when `max_job_memory_bytes > 0`) | **Raising global 1-slot default from `3.5 GiB` to `8 GiB`:** Rejected (loses noisy-neighbor protection and breaks cgroup policy tests). **Hard-filtering out small workers on Attempt 0:** Rejected (would fail single-worker 8 GiB deployments). |
| **M2: Handling `aws-lc-sys` (`68 MiB`) & `protobuf-src` (`OUT_DIR`)** | Hygiene exclusions in `OUT_DIR` (libraries + magic-byte binaries) + raising both client & coordinator `max_source_bytes` defaults to `128 MiB` | **Client-only `-sys` filtering in `CARGO_MANIFEST_DIR`:** Rejected because it breaks coordinator `crates.io` zero-upload fetch (`TreeBundle` digest mismatch). **Skipping oversized `OUT_DIR` via static `include*!` scan:** Rejected because macros like `tonic::include_proto!` read `OUT_DIR` without literal `include!` in source. **Excluding executables by `+x` mode:** Rejected because generated `.rs`/data files may carry `0o755`. |
| **M3a: Multi-process safety of Client Local CAS** | Per-daemon-fingerprint CAS (`<resolved_data_dir>/client/cas-<16hex>`) owned exclusively by the daemon + UDS pin lease | **Shared uncoordinated `CasStore::open()` across daemons/CLI:** Rejected because `CasStore` uses an in-memory LRU `Mutex` and wipes `tmp/` on `open()`, causing cross-process corruption and eviction races. |
| **M3b: Avoiding per-worktree `.rlib`/`.rmeta` hydration bloat** | Ephemeral per-invocation `LocalInvocationOverlay` under `<resolved_data_dir>/client/overlays-<16hex>/` (same FS as CAS) hardlinked `0o444` from CAS + `.d` rewriting + reflink for real files | **In-place hardlinking directly into `./target/shardc/*/deps/`:** Rejected because POSIX `mtime` lives on the inode (breaks Cargo fingerprints across worktrees) and `rustc` opens outputs with `O_WRONLY\|O_TRUNC` (`EACCES` on `0o444` or CAS corruption on `0o644`). **Overlays in `/tmp`:** Rejected because `/tmp` is commonly `tmpfs` (`EXDEV` degrades hardlinks to RAM copies). |
| **M4: Default mode & security of `thin_binaries`** | Default `"tests"`, shebang `shardc-exec-stub`, trusted user config only (never `config=` or redirect from stub), require `matched_action_key.is_some()` | **`"all"` default:** Breaks `lldb`/`objdump`/`docker COPY` on `[[bin]]` without explicit hydrate. **Trusted `config=`/`coordinator=` inside stub:** Security vulnerability (credential exfiltration + arbitrary binary execution from untrusted repo files). **Stubbing unretained binaries:** Risk of `NotFound` on first execution. **Compiled ELF/Mach-O wrappers or FUSE:** Heavy signing/OS complexity. |

---

## 4. Open Questions

None currently — the two key product decisions (`thin_binaries = "tests"` default, and sequencing M1 outreach compat fixes before M2–M4) are resolved.

---

## 5. Milestones

**Parallelism:** **Milestone 1** and **Milestone 2** are **independent** and can be planned, reviewed, and implemented in parallel in separate worktrees (merged sequentially onto the integration branch). **M3a → M3b → M4** run in order after M1+M2 merge, respecting hard refactor boundaries across >2k-LOC client modules (`daemon.rs`, `wrap.rs`, `hydrate.rs`). Each milestone is sized to one cohesive 3–5 phase plan drafted from the live codebase immediately before that milestone starts.

### Milestone 1: SurrealDB & Fuel Core Compatibility Polish
- **Delivers:**
  - `real_manifest_dir_mount` works seamlessly together with `ws_manifest/Cargo.toml` and `CARGO=/__shardc__/bin/shardc-cargo-locate` (validated strict ancestor mount `{real_ws_root}/Cargo.toml`, gated by new `supports_real_ws_manifest` capability bit + keyed `ExecuteRequest` field, `cwd == /__shardc__/src` fallback in `shardc-cargo-locate`, and `rustdoc_wrap` parity).
  - High-memory compilations (`-C lto*`, `-C linker-plugin-lto`, `-C opt-level=2|3|s|z`/`-O` + `-C codegen-units=1`) receive a soft higher-memory worker preference and `8 GiB` Attempt-0 memory floor (clamped only when `max_job_memory_bytes > 0`) so `fuel_core` compiles cleanly on Attempt 0 without OOM retries or noisy alerts.
  - All three outreach targets (**SurrealDB**, **Qdrant**, **Fuel Core**) pass 100% end-to-end on `shardc`.
- **Depends on:** Current `main` (`5af0543`). *(Independent of Milestone 2.)*
- **Leaves out:** `OUT_DIR` `-sys` hygiene, client local CAS, overlay hydration, and thin-binary stubs (M2–M4).

### Milestone 2: `OUT_DIR` Hygiene, 128 MiB Source Cap & Granular Collection Diagnostics (Option 2)
- **Delivers:**
  - `OUT_DIR` hygiene excludes native libraries (`*.a`, `*.lib`, `*.so*`, `*.dylib`, `*.dll`), Rust intermediates (`*.rlib`, `*.rmeta`), and compiled native binaries detected by magic bytes (ELF/Mach-O/PE), hashed into `TreePackExclusions` / daemon bundle cache keys.
  - Both `client.max_source_bytes` and `coordinator.max_source_bytes` defaults raised from `64 MiB` to `128 MiB` (preserving `crates.io` zero-upload fetch digest parity).
  - Granular trace fallback sub-reasons (`input_collection_src_budget_exceeded`, `input_collection_out_dir_budget_exceeded`, `input_collection_io_error`).
  - `protobuf-src` and `aws-lc-sys` compile remotely instead of falling back locally.
- **Depends on:** Current `main` (`5af0543`). *(Independent of Milestone 1.)*
- **Leaves out:** Client local CAS, overlay hydration, and thin-binary stubs (M3a–M4).

### Milestone 3a: Shared Client Local CAS, Daemon Singleflight & CoW Reflink Materialization (Option 3, Part 1)
- **Delivers:**
  - Single-owner persistent LRU-bounded client `CasStore` (`<resolved_data_dir>/client/cas-<16hex>`, `10 GiB` default, `CasKeyMode::DigestAndExec`) managed exclusively by the client daemon.
  - Per-digest download singleflight and UDS-lease-pinned blob handoff (`PinGuard`) preventing eviction races.
  - Copy-on-write reflink materialization (`FICLONE` / `clonefile`, falling back to streaming copy on `EXDEV`/ext4) with macOS `maybe_codesign_staged_macho` applied strictly on private staged copies before `set_times` + atomic `rename()`.
- **Depends on:** Milestone 2.
- **Leaves out:** Generalizing `LocalInvocationOverlay` across all local invocations (M3b) and thin-binary stubs (M4).

### Milestone 3b: Generalized Overlay Hydration for Local Invocations (Option 3, Part 2)
- **Delivers:**
  - Ephemeral overlay directories placed on the same filesystem as the client CAS (`<resolved_data_dir>/client/overlays-<16hex>/`, with daemon startup cleanup).
  - Generalized `LocalInvocationOverlay` for all local `rustc`, `clippy`, `rustdoc`, `build.rs`, and fallback invocations consuming `MRSTUB01` stubs, hardlinking `0o444`/`0o555` deps from M3a's daemon-pinned client CAS so `./target/shardc/*/deps/*.rlib` and `*.rmeta` stay 108-byte stubs permanently across all worktrees with zero POSIX `mtime` conflicts.
  - Decoupled `BuildRecipe` suppression (`has_shadow_tainted_rebuilds`) and `.d` dep-info path rewriting for all overlay-backed local runs.
- **Depends on:** Milestone 3a (consumes compiled M3a client CAS & pin-lease APIs cleanly across the hard refactor boundary).
- **Leaves out:** Lazy executable stubs for `--test` / `[[bin]]` binaries (M4).

### Milestone 4: Lazy On-Demand Thin-Binary Stubs (Option 1)
- **Delivers:**
  - `client.thin_binaries = "tests" | "all" | "off"` (default `"tests"`), `SHARDC_THIN_BINARIES`, and secure `SHARDC_EXEC_STUB_V1` self-hydrating executable stubs dispatched via `shardc-exec-stub` using `args_os()`.
  - Coordinator CAS/AC persistence confirmation via `matched_action_key.is_some()` (eager download fallback for `--no-cache`, `WorkerNativeLibc`, `cache_linked_binaries = false`, oversized binaries, or >120-byte shebang paths).
  - Transparent `execve` -> singleflight hydrate from M3a client CAS / remote CAS -> macOS `codesign` -> atomic `rename()` preserving `mtime` -> `execv()` for `cargo test`, `cargo run`, `CARGO_BIN_EXE_*`, and direct execution, plus `shardc hydrate` support for exec-stubs.
  - Final re-benchmark of **Qdrant**, **SurrealDB**, and **Fuel Core** confirming dramatic `./target` disk reduction and faster warm `cargo build --tests`.
- **Depends on:** Milestone 3a and Milestone 3b.
- **Leaves out:** Remote/cached `build.rs` execution and FUSE-based target dirs.
