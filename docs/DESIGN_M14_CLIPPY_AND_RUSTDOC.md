# Design Doc — M14: Remote `clippy-driver` & Remote `rustdoc --test` Compilation

> **Status:** Approved
> **Baseline:** `main` (`3726667`, post-M13 Apple Silicon + Option 1 + M11d bounded auto-install)
> **Scope:** Open-source core (`cetra-ai/shardc`) — client, coordinator, and Linux `bwrap` worker

---

## 1. Goals and Non-Goals

### Goals
1. **Remote `clippy-driver` execution (`shardc cargo clippy`):** Offload workspace `clippy-driver` invocations to Linux `bwrap` workers — for both Linux and Apple Silicon macOS clients — with shared Action Cache reuse, exact lint/JSON diagnostic fidelity, zero BwoB `.rmeta`/`.rlib` hydration, and zero macOS shadow-taint local rebuilds.
2. **Remote `rustdoc --test` compilation + local binary execution (`shardc cargo test --doc`):** Compile and link doctest executables remotely on Linux `bwrap` workers against CAS `.rlib`s (never hydrating `./target` `.rlib`s on the developer's machine!), return only the compiled doctest executable(s) + compile-time results (`compile_fail`, diagnostics), and execute the binaries **locally** on the user's machine with exact working directory, environment, and test-runner semantics.
3. **Full fidelity for Rust doctest kinds:** Preserve exact Cargo/`rustdoc` semantics for normal doctests, `should_panic` (including `should_panic(expected = "...")`), `compile_fail`, `no_run` (compiled only — **never** executed), `ignore`, merged doctests (Rust 2024 default and optional Edition ≤ 2021 merging), and user `--test-args` / `--test-run-directory`.
4. **Cross-OS Apple Silicon macOS parity:** Support both `clippy-driver` (via M13a Dual-Host Proc-Macro Shadowing) and `rustdoc --test` (via M13a shadow proc-macros + M13b Darwin virtual sysroot + `rust-lld -flavor darwin` + local ad-hoc `codesign`) on 100% Linux worker fleets.
5. **Security & Action Cache isolation:** Strictly isolate `rustc`, `clippy-driver`, and `rustdoc` cache entries by driver identity and capture mode; validate `CLIPPY_ARGS`, `CLIPPY_CONF_DIR`, `rustdoc` flags, `--test-args`, and worker-emitted capture manifests against strict allowlists so untrusted inputs or proc-macros can never bypass the sandbox or trigger arbitrary local execution.
6. **Fail-open local fallback:** Any unsupported driver flag (e.g., `cargo clippy --fix`, `--test-builder`, custom `--test-runtool`), missing worker `clippy` component, unmerged `should_panic` doctest, or out-of-tree doc include transparently falls back to existing local execution (with BwoB hydration + Option 1 shadow-taint healing).

### Non-Goals
- **Remote `cargo doc` HTML generation:** `cargo doc` only reads `.rmeta` (already materialized locally, never hydrates `.rlib`s) and writes thousands of HTML/JS/CSS files; keeping HTML generation local avoids large output transfers with minimal compute benefit.
- **Executing user doctest binaries inside Linux workers:** Doctests may read local files, inspect host env vars (`CARGO_BIN_EXE_*`, `CARGO_MANIFEST_DIR`), or target macOS Apple Silicon. Compilation + linking run remotely; test execution always stays local.
- **Remote `cargo clippy --fix`:** Automated source rewriting mutates local files in place and stays local.
- **Remote `miri` or custom third-party `RUSTC_WORKSPACE_WRAPPER` drivers:** Only official `clippy-driver` and `rustdoc` from matching rustup toolchains are offloaded.

---

## 2. Current State & Core Blockers

| Component | Current State | Core Blocker for M14 |
|---|---|---|
| **Cargo `clippy` invocation** | Dependencies compile remotely via `RUSTC_WRAPPER=shardc`; workspace crates run as `shardc <clippy-driver> <rustc> <args...>` and fall back locally. | Client driver probe rejects basenames `!= "rustc"` and `-V` output not starting with `"rustc "`; classifier rejects the shifted leading `<rustc>` positional arg. |
| **Clippy config & args** | Only `CARGO_MANIFEST_DIR` is packed into `src/`; `CLIPPY_*` env vars are not allowlisted or validated. | Workspace-root / ancestor `clippy.toml` (or `CLIPPY_CONF_DIR`, or symlinked `clippy.toml` escaping crate root) is missing from the sandbox; `cargo clippy -- -D ...` passes extra flags via **`__CLIPPY_HACKERY__`-delimited** `CLIPPY_ARGS` which must be parsed with a strict stateful lint allowlist before forwarding; `cargo clippy --fix` signals fix mode via `__CARGO_FIX_PLZ`. |
| **Worker toolchain components** | Workers install toolchains with `--profile minimal` (includes `rustc` + `rustdoc`, excludes `clippy`). | Workers neither discover `<sysroot>/bin/clippy-driver` nor advertise `clippy_supported` / `rustdoc_supported`, nor install the `clippy` component; macOS shadow-host selection and anonymized cluster status do not filter/preserve these flags. |
| **Action Key, Validator & Worker Execution** | Execution assumes `rustc`; validator allowlists `rustc` flags only; worker unconditionally injects `-Z threads` on nightly, `--remap-path-prefix` in non-sandboxed mode, single-shot `lld` boost, stderr-only link/compile fallback checks, and strict Darwin Mach-O validation on all non-library files. | No `DriverKind` discriminator (risking `clippy` ↔ `rustc` Action Cache collisions); `-Z threads` crashes `rustdoc` and `--remap-path-prefix` is unstable on `rustdoc` 1.88–1.95; `rustdoc --test` writes child compiler/linker diagnostics to **`stdout`** (breaking stderr-only missing-lib & compile-error fallback); unmerged `rustdoc` invokes the linker multiple times; Darwin Mach-O validation rejects manifest files; `emit/` is writable inside `bwrap`. |
| **`shardc-rustdoc` wrapper** | Installed only when BwoB is enabled; always hydrates `.rlib`s locally and spawns local `rustdoc`; client remote-execution plumbing lives privately inside the large `wrap` module. | Hydrates entire transitive `.rlib` closure into `./target` on `cargo test --doc` (and triggers Option 1 local shadow-taint rebuilds on macOS); does not spawn daemon or submit remote actions; requires a clean behavior-preserving refactor of shared client remote-execution helpers first. |
| **`rustdoc --test` mechanics (empirically verified on Rust 1.88 / 1.95 / 1.99.1 / nightly)** | `--test-runtool` is **stable** on Rust 1.88+ (zero `RUSTC_BOOTSTRAP=1`). `--no-run` and `--persist-doctests` require `-Z unstable-options` on all toolchains; `--merge-doctests` only exists on Rust 1.95+ and hard-errors on unmergeable doctests when set to `yes`. | Parallel unmerged `--test-runtool` calls race unless writing isolated per-invocation capture files; `--no-run --persist-doctests` persists `no_run` binaries indistinguishably from runnable binaries; merged doctests bake `--test-args` into the runner at compile time and require `RUSTDOC_DOCTEST_BIN_PATH` at runtime. |

---

## 3. Architecture & Component Contracts

```
Developer / CI (Linux or Apple Silicon macOS)
  ├── shardc cargo clippy
  │     └── RUSTC_WRAPPER=shardc, RUSTC_WORKSPACE_WRAPPER=clippy-driver
  │           ├── Non-workspace deps ──► Remote rustc (existing)
  │           └── Workspace crates   ──► DriverKind::Clippy
  │                                        ├── Discover & stage clippy.toml (CLIPPY_CONF_DIR / ancestors / symlinks)
  │                                        ├── Stateful validation of __CLIPPY_HACKERY__-delimited CLIPPY_ARGS
  │                                        └── Remote Linux bwrap worker (<sysroot>/bin/clippy-driver)
  │                                              └── Returns .rmeta + .d + lint JSON/stderr (AC cached)
  │
  └── shardc cargo test --doc
        └── RUSTDOC=shardc-rustdoc
              ├── cargo doc (no --test) ──► Local rustdoc (reads .rmeta only, zero .rlib hydration)
              └── cargo test --doc      ──► DriverKind::RustdocTest
                    ├── Client builds remote action (CAS .rlib stubs, shadow .so on Mac, sysroot)
                    ├── Remote Linux bwrap worker (<sysroot>/bin/rustdoc --test --test-runtool ...)
                    │     ├── Compiles & links doctest binary(ies) via WorkerNativeLibc / VirtualSysroot
                    │     ├── Verifies compile_fail & no_run doctests remotely (NEVER executes user code)
                    │     ├── Per-invocation capture files ──► consolidated manifest + runnable executables
                    │     └── Caches executables + compile report in AC (ClientVirtualSysroot mode)
                    └── Client downloads ONLY doctest executable(s) (ZERO .rlib hydration!)
                          ├── Validates manifest against ActionResult outputs & safe path rules
                          ├── macOS: ad-hoc codesign Mach-O executable(s)
                          └── Executes locally with --test-run-directory, CARGO_* env, RUSTDOC_DOCTEST_BIN_PATH
```

### 3.1 Driver Identity, Protocol, Capability Routing & Action Key Isolation
- **Additive `DriverKind` enum** on `ExecuteRequest`:
  - `DRIVER_KIND_RUSTC` (default `0`): unchanged wire and Action Key encoding — 100% backward-compatible with existing Action Cache entries.
  - `DRIVER_KIND_CLIPPY` (`1`): metadata-only `clippy-driver` invocation.
  - `DRIVER_KIND_RUSTDOC_TEST` (`2`): `rustdoc --test` remote compile+link invocation.
- **Typed `RustdocMergeMode` enum** on `ExecuteRequest` (used only when `driver_kind == DRIVER_KIND_RUSTDOC_TEST`):
  - `RUSTDOC_MERGE_DEFAULT` (default `0`): run `rustdoc` with its toolchain/edition default (Edition 2024 auto-merges; Edition ≤ 2021 runs unmerged) with **zero** `RUSTC_BOOTSTRAP=1` and **zero** `-Z unstable-options`.
  - `RUSTDOC_MERGE_FORCE_MERGED` (`1`): worker attempts `-Z unstable-options --merge-doctests=yes` (native on nightly, or with `RUSTC_BOOTSTRAP=1` on stable Rust 1.95+ when explicitly opted in by client config).
- **Action Key separation:** When `driver_kind != DRIVER_KIND_RUSTC`, both `driver_kind` and (for `RustdocTest`) `rustdoc_merge_mode` are hashed into the Action Key domain alongside toolchain identity, target triple, normalized args, normalized env, input manifest, and link mode. This guarantees `rustc`, `clippy-driver`, and `rustdoc` — as well as strict-stable vs bootstrap-merged `rustdoc` actions — never collide or poison one another in the Action Cache.
- **Worker capability advertising & routing:**
  - Toolchain discovery advertises `clippy_supported` (executable `clippy-driver` present in `<sysroot>/bin/`, introduced in M14a) and `rustdoc_supported` (executable `rustdoc` present in `<sysroot>/bin/`, introduced in **M14b-2** only once the worker implements `DRIVER_KIND_RUSTDOC_TEST` execution, avoiding mixed-version fleet misrouting).
  - `InstallToolchain` adds `require_clippy`; worker auto-install runs `rustup component add clippy --toolchain <spec>` when requested (subject to M11d's bounded auto-install policy, with `require_clippy` included in auto-install cooldown/quota keys so a recent `rustc` install never blocks a `clippy` component install), while cloud worker container images pre-install the `clippy` component.
  - Coordinator worker matching, wait queues, anonymized cluster-status deduplication, client capability summaries, and macOS shadow-worker host selection all preserve and filter by `clippy_supported` and `rustdoc_supported`.
- **Strict `DRIVER_KIND_RUSTC`-only gating & Coordinator driver invariants:**
  - Parallel frontend (`-Z threads`), CGU sharding, bitcode sharding, pipelined `.rmeta` streaming, `ExecuteShards`, and prewarm demand recording are all strictly gated to `DRIVER_KIND_RUSTC` (preventing `-Z threads` from crashing `rustdoc` and avoiding spurious prewarm/sharding behavior).
  - Coordinator enforces `link_mode == LINK_MODE_NONE` for `DRIVER_KIND_CLIPPY` and `link_mode != LINK_MODE_NONE` for `DRIVER_KIND_RUSTDOC_TEST`.
- **Non-retryable Worker → Coordinator fallback signal:**
  - When a worker detects a deterministic non-retryable local-fallback condition on a doctest action (such as an unmerged `should_panic` doctest or an unmergeable crate under `RUSTDOC_MERGE_FORCE_MERGED`), it reuses the existing `JobLinkFallback` worker-to-coordinator message with empty `missing_native_libs` and an explicit reason string (zero new proto variants; Coordinator already short-circuits retries and immediately advises local fallback without caching).

### 3.2 Remote `clippy-driver` Contract
- **Client detection & probing:**
  - Recognizes `clippy-driver` when the wrapped driver basename is `clippy-driver` (with or without Cargo's shifted leading `<path/to/rustc>` positional argument).
  - Probes both `clippy-driver -vV` (extracting canonical `rustc_release`, `commit_hash`, `host_triple`, `llvm_version`) and `clippy-driver -V` (verifying the banner starts with `"clippy "` and its short commit hash matches `-vV`'s `commit_hash`), storing entries in the driver probe cache keyed distinctly from `rustc`.
  - Strips the client's shifted `<path/to/rustc>` argument before normalization so no host path leaks into `normalized_args`.
  - Falls back locally if `__CARGO_FIX_PLZ` is set in the environment (how `cargo clippy --fix` / `cargo fix` signals fix mode), if `--fix` is present in `shardc cargo clippy`, if `--emit` requests linking (`link` / `bin` / `cdylib`), or if no compatible worker advertises `clippy_supported`.
- **Clippy configuration file fidelity (`clippy.toml` / `.clippy.toml`):**
  - Client resolves Clippy's exact config search order: `CLIPPY_CONF_DIR` if set, otherwise walking upward from `CARGO_MANIFEST_DIR` to workspace root / ancestor directories.
  - If a config file is found inside `CARGO_MANIFEST_DIR` and is a regular file (or symlink resolving inside `CARGO_MANIFEST_DIR`), it is already packed in `src/` and `CLIPPY_CONF_DIR` is pinned to `/__shardc__/src` so the worker never walks above `/__shardc__/src`.
  - If a config file is found outside `CARGO_MANIFEST_DIR` (e.g., workspace root `clippy.toml`, explicit `CLIPPY_CONF_DIR`, or a symlink inside `CARGO_MANIFEST_DIR` whose target resolves outside `CARGO_MANIFEST_DIR`), the client resolves and packs that file into a dedicated read-only sandbox mount (`clippy_conf/clippy.toml` or `clippy_conf/.clippy.toml` — regular file only, no symlinks or tree bundles, permitted by Coordinator/Sandbox validation solely for `DRIVER_KIND_CLIPPY`), sets `CLIPPY_CONF_DIR=/__shardc__/clippy_conf`, and registers `clippy_conf` in client path rewriting so config parse errors map back to the real host path.
  - If no config file exists anywhere along the search chain, `CLIPPY_CONF_DIR` is omitted.
- **`CLIPPY_ARGS` & Clippy env security contract:**
  - `cargo-clippy` forwards extra arguments after `--` via `CLIPPY_ARGS` delimited by **`__CLIPPY_HACKERY__`** (ignoring empty leading/trailing segments).
  - Both client and Coordinator split `CLIPPY_ARGS` on `__CLIPPY_HACKERY__` and enforce a **stateful pair-parser allowlist**:
    - Standalone boolean flags allowed: `--no-deps`.
    - Lint-level flags (`-A`, `-W`, `-D`, `-F`, `--allow`, `--warn`, `--deny`, `--forbid`, `--force-warn`): must be followed by a lint identifier token (or attached as `-D<lint>` / `--deny=<lint>`) that **never starts with `-`** and matches `[A-Za-z0-9_:]+` (with `-` allowed only after the first character for lint names like `clippy::eq-op`).
    - `--cap-lints`: value (next token or `=val`) must be strictly one of `allow`, `warn`, `deny`, `forbid`.
    - Any other token (e.g. `-C`, `-Z`, `-L`, `-o`, `@rsp`, `--rustc`, `--fix`, unknown options) causes client local fallback and Coordinator `INVALID_ARGUMENT` rejection.
  - Coordinator strictly validates `CLIPPY_CONF_DIR` to be either `/__shardc__/src` or `/__shardc__/clippy_conf`, validates `CLIPPY_DISABLE_DOCS_LINKS` to `0`/`1`/`true`/`false`, and **rejects all `CLIPPY_*` env vars** whenever `driver_kind != DRIVER_KIND_CLIPPY`. (`CARGO_PKG_RUST_VERSION` for MSRV lints is already allowlisted via `CARGO_PKG_*`.)
- **Worker execution:**
  - Executes `<sysroot>/bin/clippy-driver` directly inside `bwrap` (and `WorkerSandboxMode::None` for local tests) with `<normalized_args>` and validated `normalized_env`, mounting `clippy_conf/` read-only when present in the manifest.
  - Returns `.rmeta` + `.d` + stderr/JSON lint diagnostics; reuses existing path rewriting so diagnostic spans point to real local paths.
  - **macOS support:** Works out of the box via M13a Dual-Host Proc-Macro Shadowing (`--target aarch64-apple-darwin` + shadow `.so`s) because no Mach-O linking occurs.

### 3.3 Remote `rustdoc --test` Compilation & Local Execution Contract
- **Wrapper activation & toolchain probing:**
  - `shardc cargo` installs the `shardc-rustdoc` wrapper whenever either BwoB **or** `client.remote_rustdoc_tests` is enabled (not gated exclusively on BwoB).
  - Non-test invocations (`cargo doc`, `--version`, `--help`) stay fast-path local (zero `.rlib` hydration, zero daemon spawn).
  - Test invocations (`--test` present) connect/spawn the client daemon, probe `rustdoc -vV` directly (never running `rustdoc --print sysroot`, which fails without `-Z unstable-options`, and storing the result in a distinct `rustdoc` driver probe cache entry), and classify eligibility for `DRIVER_KIND_RUSTDOC_TEST`.
- **Universal capture mechanism — Stable `--test-runtool` (zero `RUSTC_BOOTSTRAP=1` required!):**
  - On the worker (both inside `bwrap` and in `WorkerSandboxMode::None`, mirroring `shardc-lld-driver`), the executor mounts/symlinks a trusted capture entrypoint (`shardc-doctest-capture`) and injects `--test-runtool <capture_bin>` plus an isolated capture staging directory via worker-private env.
  - Because **`--test-runtool` is stable on Rust 1.88+**, `rustdoc --test` runs natively without `--no-run` or `RUSTC_BOOTSTRAP=1`:
    - `ignore` tests are skipped without calling the capture tool.
    - `no_run` tests are compiled to verify syntax/types and **never** passed to the capture tool (guaranteeing `no_run` code is **never** captured or executed locally!).
    - `compile_fail` tests are compiled and verified on the worker; their pass/fail status and diagnostics remain in `rustdoc`'s output.
    - For every **runnable** compiled test binary — a **single merged `libtest` binary** on Rust 2024 edition (default), or individual binaries for unmerged doctests — `rustdoc` invokes `shardc-doctest-capture <rust_out> <args...>`.
  - **Concurrency-safe capture, sandbox isolation & host-side manifest consolidation:**
    - Because `rustdoc` executes unmerged doctests concurrently across multiple threads, each `shardc-doctest-capture` invocation creates its own unique atomic entry under the worker's capture staging directory (e.g., PID + timestamp/atomic counter, written to a temp file and atomically renamed into place), copies `<rust_out>` into it, and exits `0` — writing **no** untrusted metadata or runner argv from inside the sandbox.
    - **Sandbox-to-`emit/` isolation against untrusted proc-macros:** During `rustdoc --test`, `emit/` is left unmounted inside `bwrap` (and wiped/recreated on the host after `rustdoc` exits before consolidation) so an untrusted proc-macro `.so` executing during compilation can never plant extra outputs, symlinks, or a forged manifest into `ActionResult.outputs`.
    - **After `rustdoc` exits**, the host worker executor reads capture staging strictly via confined regular-file opens (rejecting symlinks), enforces bounded executable count and binary size caps, validates every captured binary's ELF (`DT_NEEDED`) or Darwin ARM64 Mach-O header, detects merged vs standalone binaries host-side by checking the validated binary's `.rodata` for rustdoc's merged-runner markers (`RUSTDOC_DOCTEST_BIN_PATH` and `No rustdoc doctest environment variable provided`, empirically verified across Rust 1.88–1.100 even under `-C strip=symbols`), deterministically sorts entries into `emit/doctests/<n>/rust_out`, and writes a single canonical `emit/doctest-manifest.json` (always created — even when 0 runnable doctests were captured, e.g. empty / all-`ignore` / all-`no_run` / all-`compile_fail` / `--list` runs!). The manifest carries **no arbitrary runner argv** (standalone doctests take 0 args; merged binaries bake `--test-args` at compile time), eliminating runner-arg injection from the sandbox to the developer's host.
- **Optional Edition ≤ 2021 merged-doctest acceleration (`RUSTDOC_MERGE_FORCE_MERGED`):**
  - On **nightly** toolchains (native `-Z unstable-options`) or on **stable Rust 1.95+** when the user explicitly opts into `client.remote_rustdoc_merge_bootstrap = true` (default `false`, per Resolved Decision #1): when the worker runs `rustdoc` under `RUSTDOC_MERGE_FORCE_MERGED`, the worker itself injects `-Z unstable-options --merge-doctests=yes` (and `RUSTC_BOOTSTRAP=1` on stable) **still paired with `--test-runtool <capture_bin>`** (NOT `--no-run --persist-doctests`, so `no_run` binaries are still never captured!).
  - If a crate contains an unmergeable doctest (e.g., `#![no_std]` or custom crate attributes) where `--merge-doctests=yes` emits a hard merge error, the worker clears the capture staging directory, drops any worker-injected `RUSTC_BOOTSTRAP=1` and `--merge-doctests=yes`, and transparently retries once in default mode (or returns a non-retryable local fallback) so the user's build never fails solely due to merge forcing.
- **Handling unmerged `should_panic` & structured/special `--test-args` safely:**
  - If an unmerged doctest is marked `should_panic` (or `should_panic(expected = "...")`), `shardc-doctest-capture` exiting `0` causes `rustdoc` to print `Test executable succeeded, but it's marked \`should_panic\`` and exit non-zero. The worker detects this marker and returns a non-retryable local fallback (`unmerged_should_panic_doctest`, never cached) so local `rustdoc` runs with exact `expected = "..."` semantics.
  - All merged doctests (Edition 2024 default, or Edition ≤ 2021 under `RUSTDOC_MERGE_FORCE_MERGED`) handle `should_panic` and `should_panic(expected = "...")` **inside** the single merged `libtest` binary and never trigger this fallback.
  - If `--test-args` requests structured, serialized, or uncaptured runner modes (`--format=json`, `--format=terse`, `--list`, `--quiet`, `--test-threads`, `--nocapture`, `--show-output`) on an **unmerged** (Edition ≤ 2021 without merge) invocation, the client falls back locally (on merged Edition 2024 binaries, all of those work natively inside the merged `libtest` runner!).
- **Inputs, path remapping, linking, stdout diagnostics & path fidelity:**
  - **Inputs:** Reuses transitive DAG dep resolution (passing CAS digests for BwoB `.rlib` stubs — zero local hydration!), crate source bundle, `OUT_DIR`, and M13a shadow proc-macro `.so`s for macOS clients.
  - **No `--remap-path-prefix` injection on `rustdoc`:** Because `rustdoc --remap-path-prefix` is unstable on Rust 1.88–1.95 (stabilized in 1.98+) and `--remap-path-scope` remains unstable on 1.99.1, neither the client nor the worker (including `WorkerSandboxMode::None`) injects `--remap-path-prefix` for `DRIVER_KIND_RUSTDOC_TEST`. Instead, the client passes crate source paths relative to `/__shardc__/src` (matching Cargo's relative `src/lib.rs`) so doctest display names stay clean without `--remap-path-prefix` and avoid false canonical-source path-leak triggers. Client-supplied `--remap-path-scope` falls back locally, and client-supplied `--remap-path-prefix` is only offloaded when the toolchain supports it (falling back locally on older toolchains).
  - **Doc-comment `env!()` & out-of-tree `include_str!`:** Extends the client's `.rs` `env!()` scanner to also scan `///` and `//!` doc comments so compile-time `env!("CARGO_BIN_EXE_*")` / `env!("CARGO_MANIFEST_DIR")` inside doctests are discovered proactively (forwarding referenced `CARGO_BIN_EXE_*` or triggering local/real-manifest handling as needed). For out-of-tree doc includes like `#[doc = include_str!("../README.md")]` (which sit outside the crate directory mounted in `bwrap`), `should_fallback_on_compile_error` inspects **both `stdout` and `stderr`** on `DRIVER_KIND_RUSTDOC_TEST` (since `rustdoc --test` prints child compiler errors to `stdout`) so missing external includes cleanly fall back locally.
  - **Linking:** Reuses `LinkMode::WorkerNativeLibc` (Linux matching glibc) and `LinkMode::ClientVirtualSysroot` (Linux ELF stubs + `rust-lld`, or macOS `aarch64-apple-darwin` `.tbd` SDK + `rust-lld -flavor darwin`).
    - Worker injects `-C linker=/__shardc__/bin/shardc-lld-driver` (which `rustdoc` forwards to its internal `rustc` links).
    - Worker's `lld` boost IPC listener accepts **multiple** linker invocations per job (supporting unmerged `rustdoc --test` linking N binaries in one job).
    - Reactive missing-lib detection inspects **both `stdout` and `stderr`** on `DRIVER_KIND_RUSTDOC_TEST` (excluding `compile_fail` blocks) so missing native libs trigger the existing `LinkFallbackEvent` + reactive sysroot retry loop!
  - **Darwin Mach-O & debuginfo rules:**
    - Darwin's worker output validator exempts `doctest-manifest.json` from Mach-O header checks, validates every declared executable in `doctests/*/rust_out`, and permits 0 executables when the manifest is empty.
    - On Darwin `aarch64-apple-darwin`, remote `rustdoc --test` forces `-C debuginfo=0` by default (ephemeral test binaries need no `.dSYM`); if the user explicitly passes `-C debuginfo=...` (non-zero), it falls back locally rather than attempting `.dSYM` extraction inside `shardc-doctest-capture`.
- **Action Cache contract (matching `shardc`'s existing linked-binary rules):**
  - **`ClientVirtualSysroot` linked doctests** (Linux virtual sysroot and macOS Darwin sysroot): cached in the Action Cache (subject to `client.cache_linked_binaries` and `coordinator.max_cached_binary_bytes`), storing ONLY the compiled doctest executables, `doctest-manifest.json`, and compile-time `rustdoc` output.
  - **`WorkerNativeLibc` linked doctests:** bypass the Action Cache (consistent with existing `WorkerNativeLibc` non-proc-macro linked-binary policy), while still compiling remotely with zero local `.rlib` hydration.
  - **`--test-args`:** Because `rustdoc` bakes `--test-args` into the merged runner at compile time, validated `--test-args` are included in `normalized_args` (and thus the Action Key). Runtime-only settings (`--test-run-directory`, unreferenced `CARGO_BIN_EXE_*`, `CARGO_TARGET_TMPDIR`, `LD_LIBRARY_PATH` / `DYLD_FALLBACK_LIBRARY_PATH`) are excluded from the compile Action Key and applied locally at execution time.
  - **Test execution is NEVER cached:** Even on an Action Cache hit, the client always downloads and executes the cached executable(s) locally so stateful/impure doctests always reflect live host state.
- **Local execution & output composition contract (Client):**
  - Client downloads ONLY the executable(s) and `doctest-manifest.json` into a private temporary directory (cleaned up on drop) — **never touching or hydrating `.rlib` stubs in `./target`**.
  - **Untrusted manifest validation (client-side defense-in-depth before executing):** Rejects any manifest whose executable paths escape `doctests/<n>/rust_out`, reference paths absent from `ActionResult.outputs`, or exceed the bounded executable count cap.
  - On macOS, client ad-hoc `codesign --force --sign -`s each downloaded Mach-O executable before running it.
  - Execution working directory is set to `--test-run-directory` (or `cwd`), with the caller's full local environment (`CARGO_MANIFEST_DIR`, `CARGO_BIN_EXE_*`, `LD_LIBRARY_PATH` / `DYLD_FALLBACK_LIBRARY_PATH`, etc.).
  - **Unified output & exit-code composition (handles merged-only, standalone-only, AND mixed crates containing both merged + standalone + `compile_fail`):**
    - If the worker reported a compile error (non-zero exit from `rustdoc` other than `unmerged_should_panic`), client replays rewritten compiler output and exits with the worker's non-zero code without running any binary.
    - Otherwise, client runs ALL captured executables:
      - Every **merged** executable runs locally with `RUSTDOC_DOCTEST_BIN_PATH=<local_exe_path>` and inherited stdio (producing native `libtest` output, filtering, `should_panic(expected = "...")`, and its own exit status).
      - Every **standalone** executable runs locally (capturing stdout/stderr and exit status).
    - If **all** standalone executables exit `0` (including the 0-standalone case), client also replays the worker's captured `rustdoc` stdout (which contains `compile_fail` results for merged-only crates, and exact `test src/lib.rs - fn (line N) ... ok` / `ignore` / `no_run` / `compile_fail` summaries for standalone/mixed crates without duplicating merged output!).
    - If **any** standalone executable exits non-zero, client prints the failing standalone executable(s)' captured stdout/stderr + failure summary instead of the worker's optimistic `ok` standalone summary.
    - Final exit code is `0` iff **every** merged AND standalone executable exited `0`; otherwise the first non-zero exit code (or `101`).
- **Security & Coordinator validation for `DRIVER_KIND_RUSTDOC_TEST`:**
  - Uses the exact same `--target` security contract as `rustc`: client strips `--target` into `ExecuteRequest.target_triple`, Coordinator **forbids** `--target` in `normalized_args`, and worker re-injects `--target <req.target_triple>`.
  - Strict `rustdoc` flag allowlist on Coordinator: permits `--test`, `--crate-name`, `--crate-type`, `--edition`, `--extern`, `-L` / `--library-path`, `--cfg`, `--check-cfg`, `-C`/`--codegen` (same safe subset as `rustc`), lint flags (`-A`/`-W`/`-D`/`-F`/`--allow`/`--warn`/`--deny`/`--forbid`/`--force-warn`/`--cap-lints`), `--diagnostic-width`, `--error-format`, `--json`, `--color`, `--crate-version`, `--display-doctest-warnings`, `--remap-path-prefix` (only when supported by the requested toolchain), `--document-private-items`, `--document-hidden-items`, and strictly validated `--test-args` (allowlisted `libtest` flags such as `--nocapture`, `--show-output`, `--ignored`, `--include-ignored`, `--exact`, `--skip`, `--list`, `--quiet`, `--format`, `--color`, `--test-threads`, plus safe non-path filter tokens).
  - **Strictly forbids** client-supplied `-Z`, `--remap-path-scope`, `--persist-doctests`, `--no-run`, `--merge-doctests`, `--test-runtool`, `--test-runtool-arg`, `--test-builder`, `--test-builder-wrapper`, `--html-in-header`, `--html-before-content`, `--html-after-content`, `--markdown-css`, `--markdown-before-content`, `--markdown-after-content`, `--extend-css`, `--index-page`, `--target`, and any path escaping `/__shardc__/`. Only the worker itself injects `--test-runtool` (and `-Z unstable-options --merge-doctests=yes` when `rustdoc_merge_mode == RUSTDOC_MERGE_FORCE_MERGED`).

### 3.4 Observability, Telemetry & `shardc doctor`
- Telemetry records `crate_kind = "clippy"` (`offload_category = "remote_clippy"`) and `crate_kind = "rustdoc_test"` (`offload_category = "remote_rustdoc_test"`), with explicit fallback reasons (`clippy_fix_local`, `no_clippy_worker`, `unsupported_clippy_args`, `unmerged_should_panic_doctest`, `unsupported_rustdoc_flag`, etc.).
- `shardc doctor` reports cluster `clippy` component readiness alongside `rustc` / `lld` / `clang` / `dsymutil` checks.

---

## 4. Key Decisions and Trade-Offs

| ID | Decision | Choice | Rejected Alternatives & Why |
|---|---|---|---|
| **D14-1** | Driver discrimination in protocol & Action Key | Additive `DriverKind` (`Rustc = 0`, `Clippy = 1`, `RustdocTest = 2`) and `RustdocMergeMode` enums hashed into Action Key when `!= Rustc`. | Separate gRPC RPCs for clippy/rustdoc (duplicates streaming, CAS upload, sysroot linking, shadow proc-macro, and cancellation machinery); or encoding driver inside `rustc_release` string (fragile, breaks toolchain matching & telemetry). |
| **D14-2** | `clippy.toml` ancestor & symlink discovery | Client resolves Clippy's exact `CLIPPY_CONF_DIR` / ancestor search (plus out-of-crate symlinks) and stages any out-of-crate config file into a dedicated RO `clippy_conf/` mount, pinning `CLIPPY_CONF_DIR` and registering path rewriting. | Packing entire workspace root for every crate (bloats Action Keys and breaks cache sharing across sibling edits); or ignoring ancestor/symlinked `clippy.toml` (silently drops workspace lint configuration!). |
| **D14-3** | `CLIPPY_ARGS` forwarding | Split on `__CLIPPY_HACKERY__` and enforce a stateful lint-flag pair parser on both client and Coordinator; validate `CLIPPY_CONF_DIR` strictly to `/__shardc__/src` or `/__shardc__/clippy_conf`; reject all `CLIPPY_*` when `driver_kind != Clippy`. | Splitting on `\x1f` (wrong delimiter — breaks `cargo clippy -- -D warnings`); flat regex allowlist (matches `-C`/`-Z`/`--sysroot` — sandbox bypass); or forwarding opaque `CLIPPY_ARGS` unchecked. |
| **D14-4** | `rustdoc --test` binary capture strategy | **Universal primary:** Stable `--test-runtool` capture with per-invocation atomic capture files consolidated post-run by the worker (works on stable Rust 1.88+ with zero `RUSTC_BOOTSTRAP=1`, never captures `no_run`/`ignore`, native 1-binary merged doctests on Edition 2024). **Optional acceleration:** Typed `RUSTDOC_MERGE_FORCE_MERGED` mode (worker injects `-Z unstable-options --merge-doctests=yes` on nightly or opted-in stable Rust 1.95+, still using `--test-runtool`, with automatic fallback if unmergeable). | Pure `--no-run --persist-doctests` (requires `RUSTC_BOOTSTRAP=1` on stable, persists `no_run` binaries indistinguishably from runnable tests, and loses `should_panic` metadata on Edition ≤ 2021); unconditional `--merge-doctests=yes` (missing on Rust 1.88–1.93 and hard-errors on unmergeable doctests); or executing doctests inside `bwrap` (breaks host filesystem/env/network tests and impossible on macOS). |
| **D14-5** | Unmerged `should_panic`, mixed crates & standalone `--test-args` | On unmerged doctests, detect `Test executable succeeded, but it's marked should_panic` and return non-retryable `JobLinkFallback`; in mixed crates run all merged + standalone binaries and combine output/exit codes; replay worker standalone stdout only when all standalone binaries pass; fall back locally for unmerged `--format=json`/`--format=terse`/`--list`/`--quiet`/`--test-threads`/`--nocapture`/`--show-output`. | Guessing `exit_code != 0` locally (silently breaks `should_panic(expected = "...")` substring assertions); letting worker `ok` output mask a local standalone failure; or silently ignoring `--test-threads=1`/`--nocapture` on Edition ≤ 2021. |
| **D14-6** | Action Cache for doctest binaries | Cache compiled doctest executables + compile-time report on `ClientVirtualSysroot` links (mirroring existing `rustc` linked-binary rules; `WorkerNativeLibc` bypasses AC), and **always execute** binaries locally on cache hits. | Caching test pass/fail results (unsound for impure/stateful doctests); or caching `WorkerNativeLibc` binaries (violates cross-glibc portability guarantee). |
| **D14-7** | `--test-builder-wrapper` rejected | Offload full `rustdoc --test` compile+link as one remote action rather than running local `rustdoc` with `--test-builder-wrapper shardc`. | `--test-builder-wrapper` still requires `-Z unstable-options` on stable, spawns N sequential remote RPCs per crate while local `rustdoc` holds temp files/stdin, and still forces local `.rmeta`/source loading. |
| **D14-8** | `cargo doc` HTML & `clippy --fix` stay local | Keep `cargo doc` (non-`--test`) and `cargo clippy --fix` (`__CARGO_FIX_PLZ`) local. | Offloading HTML generation ships tens of MB of HTML while local `cargo doc` already avoids `.rlib` hydration; `--fix` mutates local source files in place. |

---

## 5. Resolved Product & Design Decisions

1. **Edition ≤ 2021 merged doctests on stable Rust 1.95+ (M14b) — Resolved (Option A):**
   - Strict stable default: `client.remote_rustdoc_merge_bootstrap = false` by default (pure stable `--test-runtool` capture with zero `RUSTC_BOOTSTRAP=1`; falls back locally only on unmerged `should_panic` or special `--test-args`). Teams on Edition ≤ 2021 (Rust 1.95+) can opt into `remote_rustdoc_merge_bootstrap = true` for 1-binary `--merge-doctests=yes`.
2. **Default-on toggles & non-BwoB `shardc-rustdoc` wrapper — Resolved:**
   - Both `client.remote_clippy` and `client.remote_rustdoc_tests` default to **`true`** (with config/env opt-out). `shardc cargo` installs `shardc-rustdoc` whenever either BwoB or `remote_rustdoc_tests` is enabled.
3. **Worker `clippy` component policy — Resolved:**
   - Pre-install `clippy` in the worker container image (`deploy/Dockerfile.worker`) AND support bounded auto-install of `clippy` via `InstallToolchain { require_clippy: true }` (reusing M11d's per-tenant rate limiter and LRU eviction).
4. **Milestone order — Resolved:**
   - Confirmed: **`M14a`** (`clippy-driver`, Linux + macOS) → **`M14b-1`** (behavior-preserving `wrap` helper extraction) + **`M14b-2`** (Coordinator + Worker `rustdoc --test` backend, parallelizable) → **`M14b-3`** (Client `shardc-rustdoc` + local runner + Linux E2E) → **`M14c`** (macOS Apple Silicon `rustdoc --test` + `doctor` / telemetry polish).

---

## 6. Milestones (In Order)

### M14a — Remote `clippy-driver` Offloading (Linux + macOS)
- **Delivers:** Full remote execution and Action Cache sharing for `shardc cargo clippy` across Linux and Apple Silicon macOS (reusing M13a shadow proc-macros).
- **What works when done:**
  - `DriverKind` (and `RustdocMergeMode`) in protocol + isolated Action Keys (`clippy` never collides with `rustc`), plus strict `DRIVER_KIND_RUSTC`-only gating for sharding, pipelining, `-Z threads`, `ExecuteShards`, and prewarm miss recording, and Coordinator `link_mode` enforcement.
  - Workers discover `clippy-driver`, advertise `clippy_supported`, pre-install `clippy` in the worker container image, and support `InstallToolchain { require_clippy: true }` (keyed distinctly in auto-install cooldown/quota trackers).
  - Coordinator matching, anonymized cluster status, client capabilities, and macOS shadow-host selection filter/preserve `clippy_supported`.
  - Client probes `clippy-driver` (`-vV` + `-V` lockstep), strips Cargo's shifted `rustc` arg, discovers & mounts ancestor/symlinked/`CLIPPY_CONF_DIR` `clippy.toml`/`.clippy.toml` with path rewriting, validates `__CLIPPY_HACKERY__`-delimited `CLIPPY_ARGS` with the stateful lint parser, executes remotely, and replays exact lint JSON/stderr diagnostics.
  - `cargo clippy --fix` (`__CARGO_FIX_PLZ`), unsupported flags, or clusters without `clippy` fall back cleanly to local execution.
  - Real E2E test suite verifying remote `clippy-driver` lints, Action Cache hits, workspace-root & symlinked `clippy.toml`, `CLIPPY_ARGS` (`-D warnings` + rejected unsafe flag), and zero `.rlib` hydration.
- **Depends on:** Current `main` (`3726667`, M13a shadow proc-macros, M11d bounded auto-install).
- **Out of scope:** Remote `rustdoc --test` and `rustdoc_supported` worker advertisement (M14b-2/M14b-3/M14c), `shardc doctor` clippy checks (M14c).

### M14b-1 — Behavior-Preserving Extraction of Shared Client Remote-Execution Helpers
- **Delivers:** A clean, compiler-verified internal client API shared between the `rustc`/`clippy-driver` wrapper and the upcoming `shardc-rustdoc` wrapper (respecting the hard refactor boundary before building M14b-3 on top of it).
- **What works when done:**
  - Shared client remote-execution plumbing (daemon connection/spawn, transitive dep collection & source bundling, virtual sysroot setup, reactive missing-lib retry, and CAS output download) is cleanly factored out with live callers in the existing `rustc`/`clippy-driver` pipeline and zero behavioral change.
  - All existing unit tests, E2E suites, and clippy pass unchanged.
- **Depends on:** M14a.
- **Out of scope:** Any new `rustdoc` remote execution behavior or doc-comment `env!()` scanning (M14b-2, M14b-3).

### M14b-2 — Coordinator & Worker `rustdoc --test` Backend
- **Delivers:** Full server-side and sandboxed worker support for advertising, validating, compiling, linking, and capturing `DRIVER_KIND_RUSTDOC_TEST` actions without executing user doctests in the sandbox.
- **What works when done:**
  - Workers discover `rustdoc` and advertise `rustdoc_supported` (plumbed through Coordinator matching, anonymized status, client capabilities, and macOS shadow-host selection).
  - Strict Coordinator `rustdoc` arg + `--test-args` allowlist validator (enforcing the `--target` contract and forbidding client-supplied `-Z`/`--remap-path-scope`/runtool/HTML-injection flags).
  - Worker `shardc-doctest-capture` `--test-runtool` mode (supporting both `bwrap` and non-sandboxed test mode, with no `--remap-path-prefix` injection and `emit/` isolated from untrusted proc-macros) using lock-free per-invocation capture files consolidated host-side into a validated, arg-free `doctest-manifest.json` (including 0-executable crates).
  - Optional `RUSTDOC_MERGE_FORCE_MERGED` handling with clean capture-staging reset + `RUSTC_BOOTSTRAP=1` drop on unmergeable retry, non-retryable `JobLinkFallback` on unmerged `should_panic`, multi-invocation `lld` boost IPC listener, and `stdout` + `stderr` missing-lib detection.
  - Worker & Coordinator unit/integration tests covering capture concurrency, manifest/sandbox security boundaries, unmerged `should_panic` fallback, and validator rules.
- **Depends on:** M14a (can be drafted/implemented in parallel with M14b-1!).
- **Out of scope:** Client `shardc-rustdoc` submission and local execution runner (M14b-3), macOS Darwin doctest linking (M14c).

### M14b-3 — Client `shardc-rustdoc` Remote Execution, Local Runner & Linux E2E
- **Delivers:** End-to-end remote compilation, linking, Action Caching (`ClientVirtualSysroot`), and local execution of `shardc cargo test --doc` on Linux with **zero `.rlib` hydration** of `./target`.
- **What works when done:**
  - `shardc cargo` installs `shardc-rustdoc` whenever BwoB or `remote_rustdoc_tests` is enabled; `cargo doc` stays fast-path local.
  - Client classifies `rustdoc --test`, strips `--target`, scans `///`/`//!` doc comments for compile-time `env!()`, submits `DRIVER_KIND_RUSTDOC_TEST`, inspects `stdout` + `stderr` for compile-error fallback (e.g., `include_str!("../README.md")`), validates the returned manifest against `ActionResult.outputs`, downloads ONLY doctest executables to a temp dir, and executes them locally (`RUSTDOC_DOCTEST_BIN_PATH`, `--test-run-directory`, local `CARGO_*` env, merged + standalone output/exit-code composition, fresh local re-execution on Action Cache hits).
  - Real Linux E2E test suite verifying Edition 2024 merged doctests, Edition 2021 doctests, `should_panic(expected = "...")`, `compile_fail`, `no_run` (asserted never executed), `ignore`, `--test-args` filtering, Action Cache hits with fresh local re-execution, and **zero** `.rlib` hydration of `./target`.
- **Depends on:** M14b-1, M14b-2.
- **Out of scope:** Apple Silicon macOS `rustdoc --test` remote Mach-O linking (M14c), `shardc doctor` & telemetry polish (M14c).

### M14c — Cross-OS macOS Remote `rustdoc --test`, `shardc doctor` & Telemetry Polish
- **Delivers:** Apple Silicon macOS remote `rustdoc --test` compilation + Mach-O linking (zero `.rlib` hydration and zero Option 1 shadow-taint rebuilds for `cargo test --doc` on Macs!) plus full `doctor` and telemetry coverage for M14.
- **What works when done:**
  - macOS `aarch64-apple-darwin` `rustdoc --test` remote linking via M13b Darwin `ClientVirtualSysroot` + `rust-lld -flavor darwin` + M13a shadow proc-macros + `-C debuginfo=0` default (falling back locally on explicit non-zero debuginfo) + local ad-hoc `codesign` on returned Mach-O doctest executables.
  - Exemption of `doctest-manifest.json` and 0-executable doctest crates from Darwin's Mach-O executable header/presence checks.
  - `shardc doctor` cluster readiness check for `clippy` component coverage.
  - Telemetry spans and offload/fallback breakdowns for `remote_clippy` and `remote_rustdoc_test`.
  - Real E2E tests covering Darwin Mach-O doctest linking, 0-executable crates, `doctor` checks, and telemetry persistence.
- **Depends on:** M14a, M14b-3, M13a/b/d.
- **Out of scope:** Remote `cargo doc` HTML generation, `cargo clippy --fix`, `miri`.
