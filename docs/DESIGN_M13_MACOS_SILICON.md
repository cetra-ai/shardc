# Design Doc — M13: Apple Silicon (`aarch64-apple-darwin`) Builds on Linux Workers

> **Status:** Approved (Cold-Reviewed ×2; All Open Questions Resolved)  
> **Baseline:** `origin/main` (`c64b55c`)  
> **Scope:** Open-source core (`cetra-ai/shardc`) — client, coordinator, and Linux `bwrap` worker

---

## 1. Goals and Non-Goals

### Goals
1. **Zero macOS cloud hardware required:** Enable Apple Silicon (`aarch64-apple-darwin`) developers to offload **~90–95%+ of their Rust, C/C++/Objective-C, and final Mach-O linking work** onto existing Linux (`x86_64` / `aarch64`) `bwrap`-sandboxed workers.
2. **Unlock proc-macro consumers on Linux workers:** Eliminate the current `requires_host_abi` fallback that forces every crate depending on `serde`, `tokio`, `clap`, `thiserror`, `tracing`, etc. to compile locally on the Mac.
3. **Preserve full Build-without-the-Bytes (BwoB) on macOS:** Link final Apple Silicon Mach-O executables (`bin` and `--test`) remotely on Linux workers so Mac clients download only the final binary (~10 MB compressed) instead of hundreds of megabytes of intermediate `.rlib`s, and run native M-series binaries seamlessly after staged local ad-hoc code signing.
4. **Offload heavy C/C++/Objective-C crates (`libsqlite3-sys`, `zstd-sys`, `lz4-sys`, `ring`'s C TUs, Cocoa `.m` shims):** Extend the `cc`/`cxx` wrapper from local-only caching to remote cross-compilation via Linux `clang --target=aarch64-apple-darwin` without uploading macOS SDK headers or breaking on APFS-vs-Linux case sensitivity.
5. **Respect Apple's macOS SDK license & multi-tenant isolation:** Never ship, host, or share Apple's macOS SDK across tenants. Each Mac client uploads its own locally extracted `.tbd` linker stubs into its strictly tenant-private CAS namespace protected by `cas-visibility.db` Proof-of-Possession.
6. **Fail-open local fallback invariant:** Any unsupported crate, Apple-only framework/tool, host-OS-sensitive proc-macro, debuginfo mode, or linker/compiler edge case transparently falls back to the Mac's native Apple toolchain — a build must never fail remotely when it would succeed locally.

### Non-Goals
- **Running `shardc worker` on hosted macOS hardware** (AWS EC2 Mac, Scaleway Mac, MacStadium): Apple's 24-hour minimum billing, ~10–50× higher cost per core, and 2-VM-per-host virtualization cap make hosted Macs economically and operationally unsuited for elastic multi-tenant bursting. (Native macOS workers can remain an optional future single-tenant Enterprise offering outside M13.)
- **Intel macOS (`x86_64-apple-darwin`), fat/universal Mach-O binaries, or iOS (`aarch64-apple-ios`) targets:** Focus strictly on single-arch Apple Silicon macOS (`aarch64-apple-darwin`) first; universal multi-`-arch` builds fall back locally.
- **Remote linking of macOS `proc-macro`, `dylib`, or `cdylib` crate types:** M13b scopes remote Mach-O linking strictly to `bin` and `--test` executables; macOS `.dylib` targets remain local on the Mac (avoiding unsigned BwoB `.dylib` hydration complexity).
- **Apple-proprietary build tools & external build systems:** `swiftc`, `xcrun metal` GPU shaders, Xcode `.xib`/`.storyboard` compilation, App Store notarization, Developer ID signing, `.s`/`.S` assembly, and `cmake`/`autotools` builds that bypass `cc-rs` remain local on the user's Mac.
- **Remote execution of `build.rs` scripts:** `build.rs` stays local on the Mac (fast, probes local Homebrew/Xcode/env); C/C++/Obj-C compilations *spawned by* `build.rs` via `cc-rs` are intercepted and offloaded remotely.
- **Cross-OS bitcode CGU sharding in the initial milestones:** Mach-O bitcode sharding is deferred to M13d because the current bitcode sharding pipeline validates ELF objects.

---

## 2. Current State & Core Blockers

At baseline `c64b55c`, `shardc` already has substantial cross-target plumbing, but **four concrete gaps** prevent real-world Apple Silicon builds from accelerating cleanly on Linux workers:

| Build Component | Share of Typical Build | Status Today on Linux-Only Workers | Blocker |
|---|---:|---|---|
| Pure Rust `.rlib` / `.rmeta` *(no proc-macro deps)* | ~40–45% | **Works remotely today** (`requires_host_abi = false`, Linux worker with `aarch64-apple-darwin` stdlib). | Cloud workers must pre-install `aarch64-apple-darwin` stdlib (tenants cannot auto-install toolchains), and `path_leak` only scans ELF objects (misses canonical path leaks inside Mach-O `.rlib` `.rcgu.o` members). |
| Rust crates *using* proc-macros (`serde`, `tokio`, `clap`, …) | ~40–45% | **Falls back locally** (`no_matching_host_worker`). | Linux workers cannot `dlopen` Mach-O `.dylib`s; `DagStore` lacks durable Build Recipes to shadow-compile proc-macro subtrees for Linux; shadow `.so` linking requires `LinkMode::WorkerNativeLibc` + `glibc` routing contracts. |
| Final binaries (`bin`) & tests (`--test`) | ~5–10% + **BwoB!** | **Falls back locally** (`ineligible_remote_link_target`), forcing full `.rlib` hydration. | `ClientVirtualSysroot`, `lld-driver`, OS runtime lib lists, native-lib DAG propagation, and validator rules are hardcoded to Linux ELF/`glibc`; `supports_sysroot_lld_linking` conflates GNU `ld.lld` with Darwin-capable `rust-lld`; macOS defaults to `split-debuginfo=unpacked`; arm64 Mach-O outputs require ad-hoc `codesign`. |
| C / C++ / Obj-C crates (`cc` / `cxx`) | ~5–10% | **Local compile only** (`c_action_cache` lookup exists, no remote execution). | No worker C/C++/Obj-C execution RPC or `clang` in worker image; `cc` wrapper rejects `-isysroot` and `.m`/`.mm`, and its cache key (`shardc-cc-key-v1`) hashes local Apple Clang identity rather than remote worker `clang` identity. |

---

## 3. Architecture & Component Contracts

```text
  Apple Silicon Mac (aarch64-apple-darwin)
   │  • Local: Cargo orchestration, build.rs, fast `clang -E` preprocess,
   │           staged `codesign --force --sign -` before atomic persist,
   │           one-time extraction of local SDK `.tbd` stubs (+ `tapi stubify`
   │           for external Homebrew `.dylib`s)
   │
   ▼  TLS 1.3 gRPC (Tenant-Private CAS + Partitioned Action Caches)
  Coordinator (Linux, multi-tenant)
   │  • `cas-visibility.db` Proof-of-Possession: Mac SDK `.tbd` TreeBundle is
   │    strictly tenant-private (zero cross-tenant visibility or redistribution)
   │  • Multi-tenant AC isolation (unchanged from M9a-2): Tenants write ONLY
   │    to their own `tenant_id` namespace; ONLY `AuthRole::Prewarmer` writes
   │    to `PUBLIC_NAMESPACE` (zero cross-tenant cache poisoning)
   │  • Separate server-computed `shardc-cc-remote-v1` cache key for ExecuteC
   │  • Strict server-side allowlists for Darwin linker & remote clang flags
   │
   ▼  Private VPC / LAN
  Linux `bwrap` Workers (x86_64 / aarch64, e.g. AWS c8a / c8i)
   │  • Pre-installed: `aarch64-apple-darwin` rustup stdlib, `rust-lld`
   │    (advertises `supports_darwin_lld_linking`), LLVM 19+ `clang`/`clang++`
   │    on glibc-2.36 base image (and `llvm-ar` in M13d)
   │  • All 4 job types execute inside identical `bwrap` + cgroup v2 sandboxes:
   │      1. Pure Rust `--target aarch64-apple-darwin` → Mach-O `.rlib`/`.rmeta`
   │      2. Shadow proc-macro subtree (`--target <worker_host>`) → Linux `.so`
   │      3. Mach-O `bin`/`--test` link (`rust-lld -flavor darwin -syslibroot`)
   │      4. Preprocessed C/C++/Obj-C (`clang --target=aarch64-apple-darwin -c`)
```

---

### 3.1 Dual-Host Proc-Macro Shadowing (Unlocking ~90% Rust Offload)

#### Problem
When Cargo on macOS compiles a crate `A` that uses a proc-macro `M` (e.g., `serde_derive`), Cargo first compiles `M`'s dependencies (`proc-macro2`, `quote`, `syn`) and `M` itself for the Mac host (`aarch64-apple-darwin`), producing `libM.dylib`. When `A` is later compiled on a Linux worker (`x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`), Linux `rustc` cannot `dlopen` a Mach-O `.dylib`.

#### Contract: Durable Recipes, Lazy Recursive Shadowing, and `glibc`-Sound Routing
1. **Durable Host-Target Recipe Recording (Client `DagStore`):**
   - Whenever the Mac client compiles a host-target crate (`target_triple == client_host_triple`, `rlib` or `proc-macro`) — whether remotely or locally — it durably persists a compact **Build Recipe** in `DagStore` on disk, indexed by **both** the emitted `.rlib` and `.rmeta` digests (and `.dylib` digest for proc-macros) so Cargo's pipelined `--extern foo=.../libfoo.rmeta` invocations and builds across daemon restarts resolve reliably.
   - A Build Recipe captures: normalized `rustc` args (keeping Cargo's `-C metadata` / `-C extra-filename` intact for sound multi-version crate disambiguation), normalized env vars, the local source root / `manifest_dir` and `OUT_DIR` paths (alongside optional `TreeBundle` digests/fingerprints), and the ordered direct `--extern` dependency digests. Recording local paths ensures lazy shadow builds can pack and upload `src`/`OUT_DIR` on demand even for locally compiled macOS proc-macros or after CAS eviction/restart (failing open to local if the on-disk directory changed or vanished).
   - Recording is passive and cheap; **no shadow builds are triggered eagerly** for ordinary macOS library crates that are never depended on by a proc-macro.
2. **Deterministic Worker Host-Triple Selection & Shadow Environment Rewriting:**
   - The client selects one deterministic target Linux worker host triple from the cluster's online worker capabilities (preferring `x86_64-unknown-linux-gnu` when available, otherwise `aarch64-unknown-linux-gnu`) and keys its durable shadow mapping cache by `(macos_artifact_digest, worker_host_triple)`.
   - When rewriting a host Build Recipe to compile for `worker_host_triple`:
     - All host/target-derived `CARGO_CFG_*` env vars (such as `CARGO_CFG_TARGET_OS`, `CARGO_CFG_TARGET_ARCH`, `CARGO_CFG_TARGET_VENDOR`, `CARGO_CFG_TARGET_ENV`, `CARGO_CFG_TARGET_FAMILY`, `CARGO_CFG_TARGET_ABI`, `CARGO_CFG_TARGET_FEATURE`, `CARGO_CFG_TARGET_POINTER_WIDTH`, `CARGO_CFG_TARGET_ENDIAN`, `CARGO_CFG_UNIX`, `CARGO_CFG_MACOS`) are stripped and replaced with canonical values synthesized for `worker_host_triple` (`linux` / `gnu` / `x86_64` or `aarch64`) so `env!("CARGO_CFG_*")` never disagrees with `cfg!(target_os = "linux")`.
     - Any proc-macro subtree crate that carries non-portable macOS-specific `--cfg` flags (e.g., Darwin/Apple-specific cfgs emitted by a `build.rs`) or links external non-OS native libraries (`-l` native deps) is declined from shadowing rather than producing a mismatched build.
     - Portable `rustc`-version `--cfg` flags (such as those emitted by `proc-macro2`, `quote`, `syn`, `serde_derive` probing the shared `rustc` release) pass through cleanly; if a shadow build fails to compile on Linux for any reason, it fails open to local macOS compilation.
3. **Lazy Bottom-Up Resolution, `LinkMode::WorkerNativeLibc` & `glibc` Contract:**
   - When target crate `A` (`--target aarch64-apple-darwin`) declares `--extern M=<path>/libM.dylib`, the client walks `M`'s Build Recipe DAG bottom-up (`proc-macro2` → `quote` → `syn` → `M`), dispatching any unmapped nodes with **both** `host_triple = worker_host_triple` and `target_triple = worker_host_triple` (satisfying `WorkerNativeLibc`'s `host_triple == target_triple` invariant):
     - Intermediate `.rlib` shadow dependencies compile with `LinkMode::None` and persist both their shadow `.rlib` and `.rmeta` digests in the shadow mapping cache. If an intermediate shadow crate (or an outer proc-macro `M1` in a nested proc-macro chain such as `sqlx-macros` → `serde` → `serde_derive`) itself consumes a substituted shadow `.so`, that shadow request sets `requires_host_abi = true` and `min_worker_glibc = max(shadow_so.linked_glibc)`.
     - The proc-macro crate `M` itself links on a Linux worker using **`LinkMode::WorkerNativeLibc`**, staging the **full transitive closure** of shadow `.rlib`s into `deps/` and setting `max_worker_glibc` to the **minimum `glibc_version`** reported across eligible online workers of `worker_host_triple` (plus `min_worker_glibc` if `M` uses nested shadow `.so`s). This guarantees the Coordinator's `glibc_at_most` / `glibc_at_least` matchers succeed, the resulting `.so` can be `dlopen`ed on every Linux worker in that pool, and the shadow `.so` stays Action-Cache eligible.
     - The client persists **`(linux_so_digest, linked_glibc)`** (sourced from the shadow build's `ActionResult.linked_glibc`) in its shadow mapping cache.
4. **Wire Substitution & Sound Cache Scoping:**
   - When dispatching downstream crate `A` (`--target aarch64-apple-darwin`) to a Linux worker:
     - The client sets `host_triple = worker_host_triple` (`requires_host_abi = true`), swaps `--extern M=.../libM.dylib` → `.../libM.so` with the shadow `.so` digest in `input_manifest`, and sets **`min_worker_glibc = max(shadow_so.linked_glibc)`** across all substituted shadow `.so` inputs (without requiring a local macOS `client_glibc`!).
     - **Cache sharing reality (respecting M9a-2 tenant isolation):** Within a single tenant/org, once any Mac developer or macOS CI job builds a shadow proc-macro `.so` and downstream `aarch64-apple-darwin` `.rlib`s, subsequent Mac builds in that tenant hit the tenant's private Action Cache immediately. Cross-tenant sharing in `PUBLIC_NAMESPACE` is populated strictly by `AuthRole::Prewarmer` (regular tenants never write to `PUBLIC_NAMESPACE`). Because shadow builds intentionally preserve Cargo's `-C metadata` for disambiguation soundness (D13-2), a Linux-hosted prewarmer warms `--target aarch64-apple-darwin` cross-builds cleanly, while host-mode macOS `PUBLIC_NAMESPACE` prewarming requires either a macOS prewarmer client or future `-C metadata` normalization (deferred beyond M13a; see §5).
5. **Mach-O Path-Leak Scanning in M13a:**
   - Because remotely compiled `aarch64-apple-darwin` `.rlib`s are `ar` archives containing **Mach-O 64-bit** `.rcgu.o` members (little-endian `MH_MAGIC_64` `0xfeedfacf`, on-disk bytes `[0xcf, 0xfa, 0xed, 0xfe]`), `path_leak` scanning is extended in M13a to inspect Mach-O read-only/data sections (`__TEXT,__cstring`, `__TEXT,__const`, `__DATA_CONST,__const`, `__DATA,__const`, `__DATA,__data`) alongside ELF sections so `/__shardc__` canonical path leaks inside macOS `.rlib`s are caught and retried from day one.
6. **Negative Caching & Fail-Open Fallback:**
   - Any proc-macro whose shadow build is declined or fails is negative-cached for the session so all downstream crates depending on it immediately fall back locally on the Mac with zero repeated round-trips.
7. **Shadow-Taint Tracking & Lazy Local Rebuild on Local Fallback:**
   - Because `rustc` embeds a proc-macro's Strict Version Hash (`SVH`) into the `.rmeta` of every crate that invokes or re-exports it, any `.rlib`/`.rmeta` compiled remotely on Linux against a shadow `.so` (`SVH_LINUX`) — and any downstream `.rlib`/`.rmeta` depending on it transitively — cannot be loaded by local macOS `rustc` (which only sees macOS `.dylib` with `SVH_MAC != SVH_LINUX`, failing with `E0463` / `E0460`).
   - Whenever a remote `.rlib`/`.rmeta` is compiled using a shadow `.so` or any shadow-tainted input, the client marks its digest with a private (`0o600`) `<digest>.taint.json` sidecar in `DagStore` capturing the crate's pre-expanded local `rustc` invocation (`rustc_path`, `raw_args`, `cwd`, `emit_root`, filtered `client_env`), and propagates taint transitively across `DagStore` resolution.
   - On the remote happy path (~95% of crates), there is zero overhead. Whenever a crate runs locally on macOS (`rustc`, `clippy-driver`, `rustdoc`, `proc-macro`, `cdylib`, `LinkFallback`, or `shardc hydrate`), pre-local hydration discovers any shadow-tainted ancestors in the transitive closure, hydrates only non-tainted BwoB stubs, and lazily rebuilds *only* the tainted `.rlib`/`.rmeta` crates locally on the Mac in locked bottom-up topological order — atomically replacing them on disk while preserving `mtime` (so Cargo fingerprints stay intact) and recording clean untainted DAG metadata.
   - If a subsequent remote compile encounters `E0460` / `E0463` after a sibling local crate rebuilt an upstream tainted `.rlib`, `shardc` transparently falls back locally (where Option 1 heals any remaining tainted ancestors).

---

### 3.2 macOS Virtual Sysroot & Remote Mach-O Linking (`ld64.lld` + Full BwoB)

#### Scope
Remote Mach-O linking in M13b applies strictly to **`bin` and `--test`** executables targeting `aarch64-apple-darwin`. macOS `proc-macro` `.dylib`, `dylib`, and `cdylib` crate types remain local on the Mac.

#### Contract: Two-Mount Private Darwin `.tbd` Virtual Sysroot
To stay well within `TreeBundle`'s 256 MiB uncompressed extraction ceiling even when projects link large external static archives, the Darwin Virtual Sysroot separates the static SDK tree from per-crate external libraries:
1. **Base SDK `.tbd` Bundle (`sysroot/sdk` — extracted once per SDK version on Mac):**
   - Located via `xcrun --show-sdk-path`, with SDK version probed from `xcrun --show-sdk-version` / `SDKSettings.json` and minimum deployment target from `MACOSX_DEPLOYMENT_TARGET` (defaulting to the host macOS major version).
   - Extracts **only** `.tbd` text-based definition stubs required by `ld64.lld`:
     - `usr/lib/**` (including `usr/lib/system/*.tbd`),
     - `System/Library/Frameworks/**` (including nested `SubFrameworks/*.tbd`),
     - and any re-exported `System/Library/PrivateFrameworks/**/*.tbd` referenced by public `.tbd` `reexported-libraries` / `re-exports` entries.
   - Zero Apple binaries and zero `.h` headers are packed (~10–25 MiB zstd-compressed).
   - **Minimum SDK floor:** Targets **macOS 13+ Ventura / Xcode CLT 15+** (`.tbd` v4/v5); older macOS 11/12 SDKs fall back cleanly to local linking.
   - **Upload frequency & CAS quota:** Extracted and uploaded **once per SDK version** (~10–25 MiB zstd-compressed, counting normally against `max_private_cas_bytes`); subsequent builds send only the 32-byte BLAKE3 digest (0 bytes re-uploaded, refreshing LRU access time on every use).
   - **Strict `TreeBundle` Symlink Normalization:** Before packing, all internal SDK symlinks (e.g., `Foo.framework/Versions/Current -> A`, `Foo.framework/Foo.tbd -> Versions/Current/Foo.tbd`) are lexically normalized to canonical relative targets with no `.` segments or upward escapes; any symlink pointing to an excluded file (headers, binaries, resources) is pruned, and directory/symlink prefix collisions are resolved canonically so every bundle passes `TreeBundle`'s strict symlink and no-prefix-collision validators.
2. **External Library Bundle (`sysroot/ext` — per-crate augmented libs, optional):**
   - Tracks target-aware Darwin standard OS runtime libraries (`System`, `iconv`, `resolv`, `objc`) separately from Linux runtime libraries (`c`, `m`, `dl`, `pthread`, `rt`, `util`, `gcc_s`) so OS libs are resolved from `sysroot/sdk` rather than misclassified as external dylibs.
   - Extends native-lib DAG tracking (`NativeLibKind`) with a **`Framework`** variant so `-L framework=` and `-l framework=` flags propagate transitively across upstream `.rlib`s (`core-foundation-sys`, `security-framework-sys`, etc.).
   - For external non-SDK `.dylib` files (e.g., `/opt/homebrew/lib/libfoo.dylib`), and for in-target `.dylib`s emitted into `OUT_DIR` by `build.rs`: converts them locally on the Mac into minimal `.tbd` interface stubs via Apple's native **`tapi stubify`** (cached by file fingerprint; if `tapi stubify` rejects an unusual or universal `.dylib`, falls back cleanly to local Mac linking).
   - Copies external `.a` static archives verbatim within the existing `bwob_max_external_static_bytes` cap.
3. **Manifest Layout, Flavor-Generalized `SysrootMetadata` & Worker Capability:**
   - **Manifest & `metadata.json` placement:** Because `sysroot/sdk` is immutable per SDK version and `sysroot/ext` is optional per crate while `SysrootMetadata` holds per-build fields (`min_macos_version`, `ext_dirs`, `framework_dirs`), Coordinator and worker manifest validation generalize `LinkMode::ClientVirtualSysroot` to accept **either** the existing Linux single-mount `TreeBundle` `"sysroot"` (containing `metadata.json`) **or** the mutually exclusive Darwin layout: `TreeBundle` `"sysroot/sdk"` + regular `InputFile` `"sysroot/metadata.json"` + optional `TreeBundle` `"sysroot/ext"`.
   - `SysrootMetadata` becomes flavor-tagged (`linux` vs. `darwin`): Linux retains `client_glibc`, `pt_interp`, `has_pie_crt`; Darwin carries `sdk_version`, `min_macos_version`, `arch = "arm64"`, `ext_dirs`, `framework_dirs` — with **`client_glibc = None`** and **`ActionResult.linked_glibc = None`** (eliminating Linux-only `glibc` panics/assumptions across client, coordinator, and worker). Workers strictly verify that `SysrootMetadata.flavor` matches `req.target_triple` to prevent cross-flavor spoofing.
   - Workers explicitly probe and advertise **`supports_darwin_lld_linking`** (true only when `rust-lld` or `ld64.lld` is present — never plain GNU `/usr/bin/ld.lld`), and the Coordinator requires `supports_darwin_lld_linking` when scheduling Darwin `ClientVirtualSysroot` links.
4. **Darwin `lld-driver` & Strict Security Allowlist:**
   - When `SysrootMetadata.flavor == "darwin"`, `shardc-lld-driver` invokes `rust-lld -flavor darwin` (or `ld64.lld`) with:
     - `-arch arm64 -platform_version macos <min_ver> <sdk_ver> -syslibroot /__shardc__/sysroot/sdk`
     - Sandbox-confined `-L` / `-F` search paths (strictly inside `/__shardc__/` or `<rustc_sysroot>/lib/rustlib`),
     - Validated Darwin link flags (using stateful cross-arg validation for paired two-token flags and allowing `-L framework=` / `-l framework=` for Darwin `ClientVirtualSysroot` links): `-framework <name>`, `-weak_framework <name>`, `-l<name>`, `-dead_strip`, `-ObjC`, `-undefined dynamic_lookup` (when explicitly requested), and `-rpath <val>` where `<val>` is validated to allow `@rpath/...`, `@loader_path/...`, or `@executable_path/...` **strictly as the value argument following `-rpath`**.
   - **Response-file injection defense (critical for `@loader_path` / `@rpath` / `@executable_path`):** Because LLVM `lld::macho::link` expands `@<path>` response files across all argv tokens before option parsing, `shardc-lld-driver` MUST (a) skip its own `@`-expansion for validated `-rpath` values AND (b) spawn `rust-lld -flavor darwin` with **`current_dir` set to an empty worker-owned directory** (absolutizing relative object/output paths first), guaranteeing neither the driver nor `lld` can ever resolve `@rpath/...`, `@loader_path/...`, or `@executable_path/...` against tenant-controlled files.
   - **Explicitly forbidden from client `-C link-arg` (triggering safe local fallback):** `-syslibroot`, `-F <host_path>`, `-exported_symbols_list`, `-reexported_symbols_list`, `-order_file`, `-sectcreate`, `-filelist`, `-dylib`, `-install_name`, leading `@` raw tokens, or any token containing raw host filesystem paths (preventing arbitrary file reads inside the worker sandbox).
   - Parses `ld64.lld`'s missing-library and missing-framework diagnostics (`library not found for -l...`, `framework not found ...`) into the existing reactive `LinkFallbackEvent` retry loop so missing Homebrew libs trigger augmented-sysroot retry before local fallback.
   - Worker verifies the output is a single-arch 64-bit little-endian Mach-O (`[0xcf, 0xfa, 0xed, 0xfe]`, rejecting fat/universal `0xcafebabe`) and runs the Mach-O `path_leak` check before returning.
5. **Handling `split-debuginfo` on macOS (Approved — Option B):**
   - On `aarch64-apple-darwin`, Mach-O executables never embed DWARF inline; Cargo defaults debug builds (`cargo build`, `cargo test`) to `-C split-debuginfo=unpacked` (leaving `N_OSO` paths to hundreds of `.rcgu.o` files on disk, which breaks BwoB if linked remotely).
   - **M13b-2 Contract:** Remote Mach-O linking is enabled **only** when debug info is disabled (`debuginfo=0`, e.g., `--release` builds, or `-C split-debuginfo=off` with no DWARF). Debug builds with debuginfo enabled fall back locally on the Mac so `lldb` and panic line numbers never silently disappear.
   - **M13d Extension:** Linux workers install `llvm-dsymutil` and support `-C split-debuginfo=packed`, returning the final binary plus its portable `.dSYM` bundle so debug builds (`cargo build` / `cargo test`) also gain full remote BwoB linking *with* intact `lldb` & backtrace line numbers.
6. **Atomic Staged Ad-Hoc Code Signing (`codesign`):**
   - The remotely linked Mach-O binary stored in tenant-private CAS is the canonical `ld64.lld` output (deterministic, no local timestamp churn).
   - On the Mac client, after downloading the binary into a temporary staging file beside the destination path, the client runs **`codesign --force --sign - <staged_tmp>`** (~5–15 ms) and **only after signing succeeds** atomically renames (`persist`) the signed binary into `target/...` — guaranteeing Cargo never observes a half-written or unsigned Apple Silicon executable.

---

### 3.3 Remote C / C++ / Objective-C Cross-Compilation (`clang`)

#### Contract: Preprocessed-Input Remote `clang` Execution + Dedicated Remote Cache Key
1. **Why Preprocessed Input (Not Raw Source + Uploaded SDK Headers):**
   - Running Apple `clang -E` locally on the Mac (~5–20 ms per translation unit) expands all Apple SDK `.h` headers, Homebrew `/opt/homebrew/include` headers, `OUT_DIR` generated headers, and `-D` macros natively on macOS's case-insensitive APFS filesystem.
   - Dispatching the single normalized preprocessed translation unit (`.i` / `.ii` / `.mi` / `.mii`) to a Linux worker running **`clang --target=aarch64-apple-darwin<darwin_ver> -x <lang>-cpp-output -c`**:
     - Eliminates uploading 50–150 MiB of Apple SDK headers (smaller CAS footprint, zero SDK header redistribution).
     - Eliminates header dependency crawling and APFS-vs-ext4 `#include` case mismatch failures.
2. **macOS `cc`/`cxx` Wrapper Enhancements & Flag Translation:**
   - Resolve macOS `/usr/bin/cc` / `/usr/bin/c++` `xcrun` shims via `xcrun --find clang` / `xcrun --find clang++` before keying `cc_probe_cache.json` (fixing stale probe caches across `xcode-select` or Command Line Tools updates).
   - Accept `-isysroot <path>` / `SDKROOT` (used during local `-E` preprocessing, stripped from remote post-preprocess flags) and Objective-C / Objective-C++ inputs (`.m`, `.mm`, `-x objective-c`, `-x objective-c++`).
   - Translate macOS `-arch arm64` + `-mmacosx-version-min=<ver>` / `-mtargetos=macos<ver>` / `MACOSX_DEPLOYMENT_TARGET` into a canonical target + deployment target triple (`aarch64-apple-darwin` + `<macos_ver>`) matching `ld64.lld`'s `-platform_version` so `LC_BUILD_VERSION` stays consistent across Rust and C `.o` objects.
   - Immediately pass through locally on: universal multi-`-arch` builds (`-arch arm64 -arch x86_64`), assembly (`.s`/`.S`), PCH (`-include-pch`), Clang modules (`-fmodules*`), response files (`@file`), or `__DATE__`/`__TIME__`/`__TIMESTAMP__` macros.
3. **Separate Remote Cache Key (`shardc-cc-remote-v1` — Zero Poisoning with Local `shardc-cc-key-v1`):**
   - Existing `shardc-cc-key-v1` hashes the **local** compiler's `CompilerIdentity` (local Apple Clang banner/defines) and raw `SDKROOT` path — it MUST remain strictly for local-compiler cache lookups/stores and MUST NOT be shared with remote Linux `clang` execution.
   - Remote `ExecuteC` uses a **distinct Coordinator-computed cache key (`shardc-cc-remote-v1`)** hashing: protocol version, **executing Linux worker's `clang` identity/version**, target triple, normalized deployment target (excluding raw local `SDKROOT` path), language mode, allowlisted post-preprocess flags, and `BLAKE3(normalized_preprocessed)`.
   - Stored strictly in tenant-private `c_action_cache(tenant_id, cache_key)` (never `"public"`).
4. **Worker Execution, Sandbox & Dialect Fallback:**
   - Linux worker container installs upstream **`clang`** (LLVM 19+, installed via `apt.llvm.org` or standalone tarball on the existing `debian:bookworm-slim` base image to preserve the worker fleet's glibc 2.36 floor for `WorkerNativeLibc`), and advertises `(clang_version, supported_c_targets, supported_c_languages)` during worker registration. (`cc-rs` runs `ar` locally to pack `.o` files into `.a`; `llvm-ar` is added only in M13d for Mach-O bitcode `.rlib` repacking.)
   - `ExecuteC` runs strictly inside **`bwrap` + cgroup v2** (zero network, RO `/usr`, RW `/__shardc__/emit`, CPU/RAM/PID/FSIZE caps) with a strict server-side allowlist on codegen/dialect flags (forbidding `-fplugin`, `--config`, `@rsp`, path flags, etc.).
   - Worker verifies the output is a valid Mach-O `.o` object (for Darwin targets) and runs `path_leak` scanning.
   - If remote Linux `clang` exits non-zero (e.g., an Apple-Clang-specific preprocessor builtin or dialect divergence), `shardc-cc` **transparently falls back to local Apple `clang`** so no valid build ever breaks.
   - *Bonus:* The same `ExecuteC` RPC also enables remote C/C++ execution for Linux clients (completing `M8c-2`).

---

### 3.4 Multi-Tenant Security & Apple Licensing Boundaries

1. **Zero Apple SDK Redistribution:**
   - Cluster operators never bundle, pre-upload, or serve Apple's macOS SDK in `"public"` CAS.
   - Each Mac client extracts `.tbd` stubs from its own legally installed Apple CLT / Xcode and uploads them into its tenant-private namespace.
   - `cas-visibility.db` Proof-of-Possession guarantees Tenant B cannot reference, download, or probe Tenant A's SDK bundle without independently possessing and uploading the identical bytes.
2. **Strict Multi-Tenant Action Cache Isolation (Unchanged M9a-2 Invariant):**
   - Regular tenants (`AuthRole::Tenant`) write **exclusively** to their own `tenant_id` namespace across `action_cache` and `c_action_cache` — zero cross-tenant cache poisoning via shadow proc-macros or remote C builds.
   - Cross-tenant cache sharing in `PUBLIC_NAMESPACE` is populated strictly by the trusted **`AuthRole::Prewarmer`** role (M13d, scoped to `--target aarch64-apple-darwin` cross-builds unless a macOS prewarmer or metadata normalization is added later).
   - Tenant-linked Mach-O binaries (referencing private SDK `.tbd` bundles) and all remote `ExecuteC` macOS `c_action_cache` entries (as well as all `AuthRole::Tenant` writes) remain strictly tenant-private.
3. **Hardened Sandbox & Validator Boundaries:**
   - All shadow proc-macros, `clang`, and `ld64.lld` run inside `bwrap` (`--unshare-all --cap-drop ALL --clearenv`) + cgroup v2 limits.
   - Darwin linker and `ExecuteC` server-side allowlists strictly forbid host path reads (`-exported_symbols_list`, `-order_file`, `-sectcreate`, `-filelist`, `-syslibroot`, `-fplugin`, `--config`) and leading `@` response-file tokens, and `shardc-lld-driver` spawns `rust-lld -flavor darwin` in an empty worker-owned `current_dir` so `@rpath` / `@loader_path` / `@executable_path` values can never expand tenant files as response files.

---

### 3.5 Observability, Diagnostics & Graceful Degradation

- **`shardc doctor` on macOS:** Verifies local SDK `.tbd` availability (`xcrun --show-sdk-path`), `tapi stubify`, `codesign`, `xcrun --find clang`, and queries the cluster for online workers advertising `aarch64-apple-darwin` Rust stdlib, `supports_darwin_lld_linking`, and `clang` `ExecuteC` support.
- **Telemetry:** Build telemetry (`M10b`) records macOS remote offload vs. fallback categories (pure Rust, shadow proc-macro, remote Mach-O link, remote C/Obj-C, local fallback reasons) for `/dashboard` visibility.
- **Unconditional Fallback Invariant:** Any failure in shadow proc-macros, remote Mach-O linking, or remote `clang` compilation transparently retries locally using the Mac's native Apple toolchain.

---

## 4. Key Decisions and Trade-Offs

| ID | Decision | Choice | Rejected Alternatives & Why |
|---|---|---|---|
| **D13-1** | **Compute fleet OS for Mac builds** | **100% Linux workers** (`c8a`/`c8i` Spot) cross-compiling for `aarch64-apple-darwin` | Hosted macOS workers (AWS EC2 Mac \$900/mo / Scaleway €149/mo for 10 cores): mandatory 24h billing lock-in breaks elastic autoscaling, ~10–50× cost per core, and Apple's 2-VM-per-host limit blocks scalable multi-tenant sandboxing. |
| **D13-2** | **Proc-macro execution on Linux** | **Durable Build Recipes + lazy recursive Dual-Host Shadow Compilation** (`LinkMode::WorkerNativeLibc` with `max_worker_glibc`/`min_worker_glibc` contract, synthesized Linux `CARGO_CFG_*`, `-C metadata` preserved) + **shadow-taint tracking & lazy local bottom-up rebuild** on local macOS fallbacks | (a) Local fallback for all proc-macro consumers: drops offload from ~95% to ~45%. (b) Rewriting/stripping Cargo's `-C metadata` to alias unrelated Linux AC entries: high risk of diamond multi-version collisions. (c) Binary-patching `SVH_LINUX` → `SVH_MAC` in `.rmeta`: unstable internal rustc format + DefId ICE risk. (d) Eager parallel local rebuild on Mac: wastes Mac CPU/battery on the 95% remote happy path. |
| **D13-3** | **Remote Mach-O linking scope & linker** | **`rust-lld -flavor darwin` (`ld64.lld`)** for **`bin` and `--test` only**, with two-mount private `.tbd` sysroot (`sysroot/sdk` + `sysroot/ext`) | (a) Local linking only: breaks BwoB on cold builds (~100–600 MB `.rlib` download + local `target/` bloat). (b) Bundling Apple SDK on cluster: violates Apple's Xcode EULA. (c) Linking `.dylib`/`cdylib`/`proc-macro` remotely: adds unsigned `MRSTUB01` `.dylib` hydration risk for minimal gain. |
| **D13-4** | **Apple Silicon code signing** | **Staged client-side `codesign --force --sign -`** before atomic `persist` (CAS stores canonical linker output) | (a) Linker-only signing on Linux: LLVM `ld64.lld` ad-hoc signatures can drift from macOS AMFI expectations. (b) Post-persist signing: leaves an unsigned binary window visible to Cargo if interrupted. |
| **D13-5** | **C / C++ / Obj-C input & cache key model** | **Local `clang -E` preprocess → remote Linux `clang --target=aarch64-apple-darwin -c`**, keyed by a **dedicated server-computed `shardc-cc-remote-v1`** (including worker `clang` identity) | (a) Uploading full Apple SDK `.h` headers + raw source trees: 50–150 MiB upload, APFS case-sensitivity breakage, include-tree crawling. (b) Reusing local `shardc-cc-key-v1`: mixes local Apple Clang identity with remote Linux Clang outputs, causing cache poisoning. |
| **D13-6** | **External macOS `.dylib` stubbing** | **Apple's native `tapi stubify`** (ships with macOS CLT), failing open to local linking on unsupported/universal `.dylib`s | (a) Uploading full Homebrew `.dylib` binaries: wastes bandwidth/quota. (b) Writing a custom Mach-O export-trie `.tbd` serializer in M13b: unnecessary complexity when `tapi stubify` is pre-installed on every Mac dev machine. |
| **D13-7** | **Multi-tenant cache isolation** | **Preserve M9a-2 strictly:** tenants write only to `tenant_id`; only `Prewarmer` writes to `PUBLIC_NAMESPACE`; linked Mach-O binaries & `c_action_cache` remain strictly tenant-private | Allowing cross-tenant AC writes for shadow proc-macros: violates M9a-2 anti-poisoning security boundary. |
| **D13-8** | **Refactor boundary for M13b** | **Split M13b into M13b-1 (behavior-preserving Linux/Darwin abstraction refactor) and M13b-2 (Darwin sysroot & Mach-O linking feature)** | Stacking Darwin linking on top of an in-place refactor of 2k–23k LOC client, coordinator, and worker remote-link modules in one plan violates the hard refactor boundary. |

---

## 5. Resolved Product & Design Decisions

All open questions were resolved with the user prior to planning:

1. **Debug builds & `split-debuginfo` (M13b → M13d):** **Option B** — M13b-2 remotely links `--release` / `debuginfo=0` Mach-O builds only (debug builds link locally so `lldb`/backtrace line numbers never silently disappear); M13d adds Linux `llvm-dsymutil` (`-C split-debuginfo=packed`) to deliver full remote BwoB linking *with* `.dSYM` bundles for debug builds.
2. **Remote `clang` dialect fallback UX (M13c):** Silent automatic fallback to local Apple `clang` (logged in verbose/telemetry output) whenever upstream Linux Clang rejects an Apple-specific extension.
3. **Minimum macOS SDK floor (M13b):** macOS 13+ Ventura / Xcode CLT 15+ (`.tbd` v4/v5); older macOS 11/12 SDKs fall back locally.
4. **Private CAS quota & upload frequency for SDK `.tbd` bundle:** Counts normally against `max_private_cas_bytes` (no special exemption); uploaded once per SDK version (~10–25 MiB compressed) and reused by BLAKE3 hash with LRU refresh on all subsequent builds.
5. **Milestone execution & parallelization:** Start with **M13a**, then run **M13b-1** and **M13c** in parallel (both depend on M13a and touch disjoint subsystems), followed by **M13b-2** and **M13d**.
6. **Public `crates.io` pre-warming for Mac host-mode builds:** Deferred until post-M13 traction.
7. **Shadow proc-macro SVH mismatch on local macOS fallback:** **Option 1** — Track `shadow_tainted` `.rlib`/`.rmeta` artifacts (with transitive propagation) in `DagStore` via private `<digest>.taint.json` sidecars, and lazily rebuild only the tainted `.rlib`/`.rmeta` ancestors locally in bottom-up topological order whenever a downstream crate runs locally on macOS (zero overhead on the remote happy path).

---

## 6. Milestones (In Order)

Each milestone is sized to one cohesive 3–6 phase plan and respects refactor boundaries:

### **M13a — Dual-Host Proc-Macro Shadowing & Mach-O Path-Leak Scanning**
- **Delivers:** Durable host-target Build Recipes in `DagStore` (indexed by `.rlib`, `.rmeta`, and `.dylib` digests), lazy recursive Linux shadow compilation with `CARGO_CFG_*` synthesis and `LinkMode::WorkerNativeLibc` + `max_worker_glibc`/`min_worker_glibc` routing, wire `.dylib` → `.so` substitution, session negative-caching & fail-open local fallback, Mach-O 64-bit `path_leak` scanning for `.rlib` `.rcgu.o` members, and pre-installed `aarch64-apple-darwin` stdlib in the Linux worker image.
- **What works when done:** ~90% of a real Apple Silicon Rust workspace (including `serde`, `tokio`, `clap`, `axum`, `reqwest`) compiles remotely across Linux workers (with final linking still running locally on the Mac).
- **Depends on:** Baseline `origin/main` (`c64b55c`).
- **Out of scope:** Remote Mach-O linking (M13b), remote C/C++/Obj-C execution (M13c), Mach-O bitcode sharding (M13d).

### **M13b-1 — Behavior-Preserving Remote-Link & Sysroot Abstraction Refactor**
- **Delivers:** Generalized `ClientVirtualSysroot` manifest layout accepting Linux single-mount `"sysroot"` OR mutually exclusive Darwin two-mount `"sysroot/sdk"` + `"sysroot/metadata.json"` + optional `"sysroot/ext"`; flavor-tagged `SysrootMetadata` (`linux` vs. `darwin`) with worker flavor-vs-target verification and decoupling from Linux-only `glibc`/`pt_interp`/CRT assumptions; distinct `supports_darwin_lld_linking` worker capability probe (`rust-lld` / `ld64.lld` vs. GNU `ld.lld`); target-aware OS runtime library tables; `Framework` native-lib DAG propagation; and stateful Darwin linker flag allowlist validation boundaries.
- **What works when done:** All existing Linux remote-link, BwoB, and multi-tenant tests pass identically with zero behavioral regression, establishing clean compiled contracts for M13b-2.
- **Depends on:** M13a.
- **Out of scope:** macOS `.tbd` extraction, `tapi stubify`, Darwin `lld-driver` execution, and client-side `codesign` (M13b-2).

### **M13b-2 — macOS Virtual Sysroot & Remote Mach-O Linking (`ld64.lld` + Full BwoB for Release/No-Debuginfo)**
- **Delivers:** Mac client extraction of the two-mount private Darwin `.tbd` Virtual Sysroot (`sysroot/sdk` for macOS 13+ / CLT 15+ with canonical symlink normalization/pruning + `sysroot/ext` with `tapi stubify` external `.dylib` stubs and bounded `.a` archives), Darwin-flavor `shardc-lld-driver` (`rust-lld -flavor darwin` in an empty worker `cwd`) with reactive missing-library/framework retry, Mach-O output validation & `path_leak` checks, `debuginfo=0`-only remote link gating (Option B), and staged atomic client-side `codesign --force --sign -`.
- **What works when done:** Full **BwoB** on Apple Silicon Macs for `--release` / `debuginfo=0` `bin` and `--test` executables — Mac downloads only the final linked binary (~0 GB local `target/` bloat), ad-hoc signs it atomically, and executes it natively, while debug builds link locally with full `lldb` line info.
- **Depends on:** M13b-1.
- **Out of scope:** `dylib`/`cdylib`/`proc-macro` remote linking, debug-build `.dSYM` remote linking (M13d), remote C/C++/Obj-C execution (M13c).

### **M13c — Remote C / C++ / Objective-C Cross-Compilation (`clang`)** *(parallelizable with M13b-1 / M13b-2 after M13a)*
- **Delivers:** `xcrun --find` compiler identity fix on macOS, `shardc-cc`/`shardc-cxx` support for `-isysroot`, `.m`/`.mm` Objective-C/Obj-C++, and `-arch arm64`/deployment-target translation (passing universal builds, assembly, PCH, and modules through locally), preprocessed-input `ExecuteC` worker RPC running upstream LLVM 19+ `clang`/`clang++` inside `bwrap` + cgroup v2 (installed on the existing `debian:bookworm-slim` base image to preserve glibc 2.36), dedicated server-computed `shardc-cc-remote-v1` tenant-private cache key, Mach-O `.o` output & `path_leak` validation, and transparent local fallback on dialect/compile errors. *(Also unlocks remote C/C++ execution for Linux clients.)*
- **What works when done:** Heavy C/C++/Obj-C dependencies (`libsqlite3-sys`, `zstd-sys`, `lz4-sys`, `ring`'s C TUs, Cocoa `.m` shims) compile remotely on Linux workers into Apple Silicon Mach-O `.o` objects.
- **Depends on:** M13a (reuses Mach-O `path_leak` scanning; independent of M13b).
- **Out of scope:** `.s`/`.S` assembly, `cmake`/`autotools` bypassing `CC`/`CXX`, `swiftc`, Metal shaders.

### **M13d — Debug `.dSYM` Remote Linking, Diagnostics, Pre-Warmer & Mach-O Bitcode Sharding**
- **Delivers:** Linux `llvm-dsymutil` integration (`-C split-debuginfo=packed`) returning portable `.dSYM` bundles so macOS debug builds (`cargo build` / `cargo test`) get full remote BwoB linking *with* intact `lldb` & backtrace line numbers; `shardc doctor` macOS readiness diagnostics; Mac offload/fallback telemetry breakdown for `/dashboard`; `llvm-ar` + Mach-O object validation & bitcode CGU sharding for `aarch64-apple-darwin`; and Linux `AuthRole::Prewarmer` support for warming `--target aarch64-apple-darwin` cross-build entries in `PUBLIC_NAMESPACE`.
- **Depends on:** M13a, M13b-2, M13c.
- **Out of scope:** Hosted macOS worker pools, Intel macOS / iOS targets, host-mode macOS `PUBLIC_NAMESPACE` pre-warming (unless a macOS prewarmer client or `-C metadata` normalization is opted in).
