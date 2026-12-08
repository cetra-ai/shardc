# Plan: Milestone 7e-1a — Cross-Arch Bitcode Engine, Proto Contracts, Toolchain Probing & Action-Key Analysis

## Summary

Milestone 7e-1a builds the verified, compiled foundation for cross-architecture LLVM bitcode CGU sharding across **both stable (`1.99.1+`) and nightly Rust** (with zero `rustc-dev`, `rustc_private`, `llvm-tools`, or `clang` dependencies, grounded in [docs/SPIKE_M7E0.md](SPIKE_M7E0.md)): Phase 7e1a.1 delivers the standalone `src/worker/bitcode.rs` engine (`$SYSROOT/lib/libLLVM.so.*` standard LLVM C API `dlopen` runtime, hybrid `zstd -1` inline codec, ThinLTO `embed-bitcode<thinlto>` + in-memory ELF `.llvm.lto` → `.llvmbc` section rewrite, deterministic `ar rcsD` `.rlib` member replacement, and synchronous-init Linux `inotify` `.rcgu.bc` watcher, verified on both `x86_64` and `aarch64`); Phase 7e1a.2 adds the additive proto3 contracts, `CoordinatorConfig.enable_bitcode_sharding`, toolchain discovery probing, `BitcodeShardingAnalysis` + dedicated secondary Action Cache key, and lifts the client nightly-only `allow_cgu_sharding` gate while keeping all existing M5a-2 / cluster tests compiling and green.

## Prerequisites

- Base commit: `main` at `3c675b0` (includes M7a, M7b, `MANY_RUSTS_TRACE_FILE`, M7c-1a, and M7c-1b).
- Completed M7e-0 Feasibility Spike report ([docs/SPIKE_M7E0.md](SPIKE_M7E0.md)): verified all 26 LLVM C API symbols in `$SYSROOT/lib/libLLVM.so.*` on both stable `1.99.1` and nightly `1.102.0-nightly`, verified `embed-bitcode<thinlto>` + `.llvm.lto` → `.llvmbc` passes downstream `-C lto=no/thin/fat`, and verified GNU `ar` (`ar rcsD`) on all three VMs (`precision-5770-vm`, `big-server-vm`, `macbook-m4-vm`).
- Remote build/test hosts: `big-server-vm` (`x86_64`, use `RUSTC_WRAPPER="" ~/.cargo/bin/cargo` to bypass kache shim) and `macbook-m4-vm` (`aarch64` cross-arch verification). Never run `cargo` locally on `ragnarok`.
- No new external crate dependencies are required (`libc`, `zstd`, `blake3`, `tempfile`, `tokio`, `prost`, `tonic` are already in `Cargo.toml`).

## Read First

- [docs/DESIGN_COLD_BUILDS.md](DESIGN_COLD_BUILDS.md) — §3.4 (M7e), §4 (D5, D6), §6 (Milestone 7e-1a)
- [docs/SPIKE_M7E0.md](SPIKE_M7E0.md) — empirical LLVM C API, `embed-bitcode<thinlto>`, cadence, and transport findings
- [proto/many_rusts.proto](../proto/many_rusts.proto) — `ToolchainInfo` (`:11–20`), `GetActionResultRequest` (`:180–187`), `ShardSpec`/`WorkerToCoordinator`/`CoordinatorToWorker`/`AssignJob` (`:355–460`)
- [src/config.rs](../src/config.rs) — `CoordinatorConfig` (`:75–117`), `Config::load_with_env` (`:158–375`)
- [src/action_key.rs](../src/action_key.rs) — `CguShardingAnalysis`, `analyze_cgu_sharding`, `compute_sharded_action_key` (`:169–362`)
- [src/worker/toolchain.rs](../src/worker/toolchain.rs) — `DiscoveredToolchain` (`:10–16`), `probe_rustc_binary` (`:96–154`), `merge_into_existing` (`:158–175`)
- [src/worker/runner.rs](../src/worker/runner.rs) — `aggregate_toolchain_infos` (`:566–605`), startup (`:845–860`), inbound dispatch loop (`:1211–1491`)
- [src/client/wrap.rs](../src/client/wrap.rs) — `should_allow_cgu_sharding` (`:368–376`, `:1643`, `:7473–7505`), `status` badge (`:2590–2606`), `GetActionResult` (`:5374–5384`)
- [src/client/daemon.rs](../src/client/daemon.rs) — `GetActionResult` (`:3658–3670`)

## What It Is, and What It Is Not

**What works when done:**
- Self-contained `src/worker/bitcode.rs` engine compiles raw LLVM bitcode to ELF `.o` (including cross-arch `aarch64` host → `x86_64` ELF `.o` with ThinLTO `.llvmbc` on `macbook-m4-vm`), repacks `.rlib`s deterministically via `ar rcsD` passing downstream `-C lto=no`, `-C lto=thin`, and `-C lto=fat`, and watches `.rcgu.bc` files via synchronous-init Linux `inotify` (with clean non-Linux compilation stubs).
- Workers probe `$SYSROOT/lib/libLLVM.so.*` at toolchain discovery time and advertise `bitcode_sharding_supported = true` + `llvm_targets` (respecting `enable_cgu_sharding = false`).
- Additive proto3 contracts (`ToolchainInfo`, `GetActionResultRequest.bitcode_action_key`, `BitcodeShardSpec`, `BitcodeCguEmit`, `BitcodeCguTask`, `BitcodeCguDone`, `BitcodeCguResult`), `CoordinatorConfig.enable_bitcode_sharding` (`MANY_RUSTS_COORDINATOR_ENABLE_BITCODE_SHARDING`), `analyze_bitcode_sharding` + `compute_bitcode_sharded_action_key`, and client `should_allow_cgu_sharding` + `, bc-shard` status badge are compiled and tested across the entire workspace.

**What is out of scope:**
- Coordinator dynamic CGU broker, worker Shard 0 / remote `BitcodeCguTask` execution, and end-to-end bitcode sharding tests → **M7e-1b** (drafted immediately after M7e-1a compiles and merges).
- Remote-linked `bin`/`test` bitcode sharding via `ClientVirtualSysroot` → **M7e-2**.

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D5** | Unlock `aarch64` workers for `x86_64` proc-macro graphs via cross-arch LLVM bitcode CGU sharding (`M7e`), dropping emulated `x86_64` runners (`M7d`). |
| **D6** | M7e-0 spike settled **Refined Candidate A**: standard LLVM C API in `$SYSROOT/lib/libLLVM.so.*` (works on stable + nightly, zero `rustc-dev`), `--emit=llvm-bc -C linker-plugin-lto -C no-prepopulate-passes -C lto=no -C embed-bitcode=yes` on Shard 0, `embed-bitcode<thinlto>` + `.llvm.lto` → `.llvmbc` rewrite, dynamic post-frontend dispatch, hybrid inline `<= 512 KiB` compressed / CAS otherwise, gated to optimized Linux ELF builds (`opt-level != 0`). |

User answers recorded in `docs/DESIGN_COLD_BUILDS.md` §5 (#4): M7e bitcode sharding approved.

## Versions

No new external crate dependencies are added in Milestone 7e-1a.

## Phase Dependency Graph

```text
  Phase 7e1a.1 (src/worker/bitcode.rs, src/worker/mod.rs)
         │
         ▼
  Phase 7e1a.2 (proto/many_rusts.proto, src/config.rs, src/worker/bitcode.rs,
                src/action_key.rs, src/worker/toolchain.rs, src/worker/runner.rs,
                src/coordinator/{state,service}.rs, src/client/{cargo_cmd,daemon,wrap}.rs,
                9 E2E test files)
```

---

## Phase 7e1a.1 — Standalone `src/worker/bitcode.rs` Engine (`libLLVM.so` C API, ELF `.llvmbc`, `.rlib` Repack & `inotify`)

### Goal
Build the self-contained, zero-new-dependency LLVM bitcode compilation, inline zstd helper, ELF `.llvm.lto` → `.llvmbc` section rewrite, deterministic `.rlib` CGU member replacement, and synchronous-init Linux `inotify` `.rcgu.bc` directory watcher module in `src/worker/bitcode.rs` (with `#[cfg(not(target_os = "linux"))]` stubs for cross-platform compilation).

### Edit
- `src/worker/bitcode.rs` (new)
- `src/worker/mod.rs`

### Contracts

In `src/worker/mod.rs`: add `pub mod bitcode;`.

In `src/worker/bitcode.rs`:
```rust
pub const BITCODE_INLINE_MAX_COMPRESSED_BYTES: usize = 512 * 1024;
pub const BITCODE_INLINE_MAX_RAW_BYTES: usize = 16 * 1024 * 1024;
pub const LLVM_BITCODE_MAGIC: [u8; 4] = [0x42, 0x43, 0xc0, 0xde]; // "BC\xc0\xde"
pub const BITCODE_ZSTD_LEVEL: i32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlvmLibProbe {
    pub llvm_lib_path: PathBuf,
    pub llvm_targets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcodeCodeGenSpec {
    /// "1", "2", "3", "s", or "z"
    pub opt_level: String,
    /// Empty string means target default CPU.
    pub target_cpu: String,
    /// Empty string means target default features (comma-separated if multiple `-C target-feature`).
    pub target_features: String,
    /// LLVMRelocMode: 0=Default, 1=Static, 2=PIC (Linux ELF default), 3=DynamicNoPic, 4=ROPI, 5=RWPI, 6=ROPI_RWPI
    pub reloc_model: u32,
    /// LLVMCodeModel: 0=Default, 2=Tiny, 3=Small, 4=Kernel, 5=Medium, 6=Large
    pub code_model: u32,
    /// When true, run `,embed-bitcode<thinlto>` and rewrite `.llvm.lto` -> `.llvmbc`.
    pub embed_bitcode: bool,
}

impl Default for BitcodeCodeGenSpec {
    fn default() -> Self {
        Self {
            opt_level: "2".to_string(),
            target_cpu: String::new(),
            target_features: String::new(),
            reloc_model: 2, // PIC
            code_model: 0,  // Default
            embed_bitcode: true,
        }
    }
}

/// Returns true iff `bytes` begins with raw LLVM bitcode magic (`42 43 c0 de`).
pub fn is_llvm_bitcode_bytes(bytes: &[u8]) -> bool;

/// Compresses a non-empty `.bc` or `.o` payload at `BITCODE_ZSTD_LEVEL` (`1`).
/// Rejects empty (`0`-byte) payloads with an error so `zstd_inline.is_empty()` unambiguously means "in CAS".
/// Short-circuits `Ok(None)` when `raw.len() > BITCODE_INLINE_MAX_RAW_BYTES` before running zstd.
/// Returns `Ok(Some(zstd_bytes))` iff `zstd_bytes.len() <= BITCODE_INLINE_MAX_COMPRESSED_BYTES`;
/// otherwise `Ok(None)` (caller uses CAS).
pub fn compress_bitcode_inline(raw: &[u8]) -> anyhow::Result<Option<Vec<u8>>>;

/// Decompresses an inline zstd-compressed `.bc` or `.o` payload (`0 < raw_len <= BITCODE_INLINE_MAX_RAW_BYTES`,
/// `0 < zstd_data.len() <= BITCODE_INLINE_MAX_COMPRESSED_BYTES`) via `zstd::bulk::decompress`,
/// verifying exact output length == `raw_len`.
/// (Does NOT use `crate::cas::decompress_chunk`, which rejects payloads > 1 MiB `CHUNK_SIZE_BYTES`!)
pub fn decompress_bitcode_inline(zstd_data: &[u8], raw_len: usize) -> anyhow::Result<Vec<u8>>;

/// Extracts and normalizes the canonical LLVM target arch from a Rust target triple:
/// - `"x86_64"` (or `"x86_64h"` etc.) -> `"x86_64"`
/// - `"i386" | "i586" | "i686" | "x86"` -> `"x86"`
/// - `"aarch64"` (or `"aarch64_be"` etc.) -> `"aarch64"`
/// - prefix `"arm"` or `"thumb"` -> `"arm"`
/// - prefix `"riscv64"` -> `"riscv64"`
/// - prefix `"riscv32"` -> `"riscv32"`
/// - prefix `"wasm32"` -> `"wasm32"`
/// - prefix `"wasm64"` -> `"wasm64"`
/// - otherwise the raw first `'-'`-delimited component.
pub fn target_arch_from_triple(triple: &str) -> &str;

/// Scans `<sysroot>/lib` (sorted deterministically by filename) for a real ELF `libLLVM.so.*`
/// shared library (skipping linker scripts via `crate::elf::is_elf_file`, continuing to the next
/// candidate if `load_or_get_runtime` fails), loads/caches `Arc<LlvmRuntime>` keyed by
/// canonicalized `llvm_lib_path`, requires `!llvm_targets.is_empty()` (returning `None` if 0 target
/// families resolved), and returns `Some(LlvmLibProbe)`. On non-Linux targets returns `None`.
pub fn probe_llvm_lib_for_toolchain(sysroot: &Path) -> Option<LlvmLibProbe>;

/// Compiles raw LLVM bitcode bytes (`bc_bytes`, non-empty) into an ELF relocatable object (`.o`)
/// using the cached `LlvmRuntime` at `llvm_lib_path` (lazy-loading via the same cache helper if
/// not already probed) and `spec`. On non-Linux targets returns `Err(...)`.
pub fn compile_bc_to_obj(
    llvm_lib_path: &Path,
    bc_bytes: &[u8],
    spec: &BitcodeCodeGenSpec,
) -> anyhow::Result<Vec<u8>>;

/// In-memory ELF64 / ELF32 section rewrite: finds `.llvm.lto` in `.shstrtab`, rewrites it in place
/// to `.llvmbc`, and sets `sh_type = SHT_PROGBITS (1)`, `sh_flags |= SHF_EXCLUDE (0x8000_0000)`,
/// `sh_addralign = 1`. Returns `Ok(true)` if rewritten, `Ok(false)` if `.llvm.lto` was absent.
pub fn rename_llvm_lto_to_llvmbc(obj_bytes: &mut [u8]) -> anyhow::Result<bool>;

/// Lists member names of an archive via `ar t <rlib_path>` (asserting exit status 0 with stderr context).
pub fn list_rlib_members(rlib_path: &Path) -> anyhow::Result<Vec<String>>;

/// Extracts a single named member from `<rlib_path>` via `ar p <rlib_path> <member_name>`
/// (validating `member_name` is non-empty, single-component with no `'/'`, `".."`, or leading `'-'`,
/// and asserting exit status 0 with stderr context).
pub fn extract_rlib_member(rlib_path: &Path, member_name: &str) -> anyhow::Result<Vec<u8>>;

/// Replaces `.rcgu.o` members in `rlib_path` deterministically via `ar rcsD` and verifies zero
/// `*.rcgu.o` members start with `LLVM_BITCODE_MAGIC` (`42 43 c0 de`).
pub fn repack_rlib_with_objects(
    rlib_path: &Path,
    replacements: &HashMap<String, PathBuf>,
) -> anyhow::Result<()>;

/// Synchronously initializes Linux `inotify` (`IN_NONBLOCK | IN_CLOEXEC`), adds watch on `dir`
/// (`IN_CLOSE_WRITE | IN_MOVED_TO`), performs the initial `read_dir` scan synchronously (eliminating
/// startup races against `rustc` opening `.rcgu.bc` files), and then spawns a blocking poll task
/// emitting deduplicated `*.rcgu.bc` `PathBuf`s to `tx`. On non-Linux targets returns a no-op `JoinHandle`.
pub fn spawn_rcgu_bc_watcher(
    dir: PathBuf,
    stop: Arc<AtomicBool>,
    tx: tokio::sync::mpsc::UnboundedSender<PathBuf>,
) -> anyhow::Result<tokio::task::JoinHandle<()>>;
```

#### Exact LLVM C API FFI Contract (`#[cfg(target_os = "linux")]`)
Every unsafe call inside `unsafe fn` uses explicit `unsafe {}` blocks (Rust 2024 edition). `LlvmRuntime` (annotated `#[allow(non_snake_case)]` or using snake_case field names so `clippy --all-targets -- -D warnings` passes cleanly) stores only resolved `extern "C" fn(...)` pointers + `llvm_targets: Vec<String>` (never calling `dlclose`, so omitting the raw `*mut c_void` handle makes `LlvmRuntime` naturally `Send + Sync` with zero `unsafe impl`!).

Process-wide cache: `static LLVM_RUNTIMES: OnceLock<Mutex<HashMap<PathBuf, Arc<LlvmRuntime>>>> = OnceLock::new();` keyed strictly by canonicalized `llvm_lib_path` (`fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())`).
Inside `load_or_get_runtime(llvm_lib_path: &Path) -> anyhow::Result<Arc<LlvmRuntime>>` (called by both `probe_llvm_lib_for_toolchain` and `compile_bc_to_obj`):
1. Canonicalize `llvm_lib_path`, lock `LLVM_RUNTIMES`; if present, return `Ok(Arc::clone(rt))`.
2. Call `libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL)`. Resolve all **26 required symbols** via `libc::dlsym` (if any required symbol is missing, call `libc::dlclose(handle)` before returning `Err`!) with exact C signatures:
   ```rust
   type LLVMBool = libc::c_int;
   // Context & MemoryBuffer & Bitcode
   LLVMContextCreate: unsafe extern "C" fn() -> *mut c_void,
   LLVMContextDispose: unsafe extern "C" fn(ctx: *mut c_void),
   LLVMCreateMemoryBufferWithMemoryRangeCopy: unsafe extern "C" fn(input_data: *const c_char, input_len: usize, buf_name: *const c_char) -> *mut c_void,
   LLVMDisposeMemoryBuffer: unsafe extern "C" fn(mem_buf: *mut c_void),
   // Returns 0 on success, non-zero on error; does NOT consume mem_buf.
   LLVMParseBitcodeInContext2: unsafe extern "C" fn(ctx: *mut c_void, mem_buf: *mut c_void, out_module: *mut *mut c_void) -> LLVMBool,
   LLVMDisposeModule: unsafe extern "C" fn(m: *mut c_void),
   // Borrowed pointer owned by module (must NOT call LLVMDisposeMessage); check non-null & non-empty.
   LLVMGetTarget: unsafe extern "C" fn(m: *mut c_void) -> *const c_char,
   // Target & TargetMachine
   // Returns 0 on success, non-zero on error; out_err freed with LLVMDisposeMessage.
   LLVMGetTargetFromTriple: unsafe extern "C" fn(triple: *const c_char, out_target: *mut *mut c_void, out_err: *mut *mut c_char) -> LLVMBool,
   LLVMCreateTargetMachineOptions: unsafe extern "C" fn() -> *mut c_void,
   LLVMDisposeTargetMachineOptions: unsafe extern "C" fn(opts: *mut c_void),
   LLVMTargetMachineOptionsSetCPU: unsafe extern "C" fn(opts: *mut c_void, cpu: *const c_char),
   LLVMTargetMachineOptionsSetFeatures: unsafe extern "C" fn(opts: *mut c_void, features: *const c_char),
   LLVMTargetMachineOptionsSetCodeGenOptLevel: unsafe extern "C" fn(opts: *mut c_void, level: u32),
   LLVMTargetMachineOptionsSetRelocMode: unsafe extern "C" fn(opts: *mut c_void, reloc: u32),
   LLVMTargetMachineOptionsSetCodeModel: unsafe extern "C" fn(opts: *mut c_void, model: u32),
   LLVMCreateTargetMachineWithOptions: unsafe extern "C" fn(target: *mut c_void, triple: *const c_char, opts: *mut c_void) -> *mut c_void,
   LLVMDisposeTargetMachine: unsafe extern "C" fn(tm: *mut c_void),
   // New Pass Manager
   LLVMCreatePassBuilderOptions: unsafe extern "C" fn() -> *mut c_void,
   LLVMDisposePassBuilderOptions: unsafe extern "C" fn(opts: *mut c_void),
   // Returns NULL on success, non-null LLVMErrorRef on error.
   // Pass non-null err to LLVMGetErrorMessage(err) (which CONSUMES err) -> *mut c_char freed via LLVMDisposeErrorMessage!
   LLVMRunPasses: unsafe extern "C" fn(m: *mut c_void, passes: *const c_char, tm: *mut c_void, opts: *mut c_void) -> *mut c_void,
   // Emit object: codegen = 1 (LLVMObjectFile). error_message PRECEDES out_mem_buf!
   // Returns 0 on success, non-zero on error; free error_message with LLVMDisposeMessage.
   LLVMTargetMachineEmitToMemoryBuffer: unsafe extern "C" fn(tm: *mut c_void, m: *mut c_void, codegen: u32, error_message: *mut *mut c_char, out_mem_buf: *mut *mut c_void) -> LLVMBool,
   LLVMDisposeMessage: unsafe extern "C" fn(msg: *mut c_char),
   LLVMGetBufferStart: unsafe extern "C" fn(mem_buf: *mut c_void) -> *const c_char,
   LLVMGetBufferSize: unsafe extern "C" fn(mem_buf: *mut c_void) -> usize,
   LLVMGetErrorMessage: unsafe extern "C" fn(err: *mut c_void) -> *mut c_char,
   LLVMDisposeErrorMessage: unsafe extern "C" fn(err_msg: *mut c_char),
   ```
3. **Target initialization (eliminates LLVM `TargetRegistry` data races):** While still holding the `LLVM_RUNTIMES` mutex, probe and immediately invoke all 5 target-init symbols (`unsafe extern "C" fn()`) for each supported target family:
   - `"X86"` (`LLVMInitializeX86TargetInfo`, `LLVMInitializeX86Target`, `LLVMInitializeX86TargetMC`, `LLVMInitializeX86AsmPrinter`, `LLVMInitializeX86AsmParser`) → adds `"x86_64"`, `"x86"`
   - `"AArch64"` (`LLVMInitializeAArch64TargetInfo`, `LLVMInitializeAArch64Target`, `LLVMInitializeAArch64TargetMC`, `LLVMInitializeAArch64AsmPrinter`, `LLVMInitializeAArch64AsmParser`) → adds `"aarch64"`
   - `"ARM"` (`LLVMInitializeARMTargetInfo`, `LLVMInitializeARMTarget`, `LLVMInitializeARMTargetMC`, `LLVMInitializeARMAsmPrinter`, `LLVMInitializeARMAsmParser`) → adds `"arm"`
   - `"RISCV"` (`LLVMInitializeRISCVTargetInfo`, `LLVMInitializeRISCVTarget`, `LLVMInitializeRISCVTargetMC`, `LLVMInitializeRISCVAsmPrinter`, `LLVMInitializeRISCVAsmParser`) → adds `"riscv64"`, `"riscv32"`
   - `"WebAssembly"` (`LLVMInitializeWebAssemblyTargetInfo`, `LLVMInitializeWebAssemblyTarget`, `LLVMInitializeWebAssemblyTargetMC`, `LLVMInitializeWebAssemblyAsmPrinter`, `LLVMInitializeWebAssemblyAsmParser`) → adds `"wasm32"`, `"wasm64"`
4. **Validation, FFI null/UB guards, RAII drop ordering & post-emit `.llvmbc` rewrite inside `compile_bc_to_obj`:**
   - Validate `!bc_bytes.is_empty()`, `spec.reloc_model <= 6`, `spec.code_model == 0 || (2..=6).contains(&spec.code_model)`, and `opt_level` mapping `"1" => ("default<O1>", 1)`, `"2" => ("default<O2>", 2)`, `"3" => ("default<O3>", 3)`, `"s" => ("default<Os>", 2)`, `"z" => ("default<Oz>", 2)` (rejecting any other value before calling FFI).
   - Use `.cast::<libc::c_char>()` (NEVER `as *const i8`) when passing byte pointers to LLVM C API so both `aarch64` (`c_char = u8`) and `x86_64` (`c_char = i8`) compile cleanly!
   - Guard **every** FFI return pointer for NULL before use: `LLVMContextCreate`, `LLVMCreateMemoryBufferWithMemoryRangeCopy`, `LLVMCreateTargetMachineOptions`, `LLVMCreateTargetMachineWithOptions` (returns NULL on unsupported triple/CPU/options), `LLVMCreatePassBuilderOptions`, `LLVMGetTarget` (check non-null and non-empty), `LLVMGetErrorMessage` (check non-null before `CStr::from_ptr` and `LLVMDisposeErrorMessage`), `out_err` (initialize to `ptr::null_mut()` and only call `LLVMDisposeMessage` if non-null), and `out_mem_buf` (`out_mem_buf.is_null()`).
   - Before copying output bytes with `std::slice::from_raw_parts(start.cast::<u8>(), len)`, explicitly guard `len == 0 || start.is_null()` returning `Err(anyhow::anyhow!("LLVM emitted empty object buffer"))` (avoiding UB on null/0 slice).
   - Declare `ctx` guard **FIRST**, then `in_mem_buf` guard, then `module` guard (so `LLVMDisposeModule(module)` ALWAYS runs strictly BEFORE `LLVMContextDispose(ctx)` on every exit path!), then `tm_opts`, `tm`, `pb_opts`, `out_mem_buf` guards.
   - Append `",embed-bitcode<thinlto>"` to the pass pipeline when `spec.embed_bitcode == true`.
   - After copying emitted bytes into `mut obj_bytes: Vec<u8>`, if `spec.embed_bitcode == true`, call `rename_llvm_lto_to_llvmbc(&mut obj_bytes)?` (tolerating `Ok(false)` only when LLVM emitted no `.llvm.lto` section, or returning any ELF rewrite `Err`).

#### Exact `rename_llvm_lto_to_llvmbc` Contract
- Validate ELF magic `\x7fELF`, `ei_class` (`1` ELF32 / `2` ELF64), `ei_data` (`1` LE / `2` BE).
- Guard `e_shoff == 0` → `Ok(false)` (never read section 0 at offset 0).
- Validate `e_shentsize >= min_shdr` (`64` for ELF64, `40` for ELF32).
- When `e_shnum == 0 || e_shstrndx == 0xffff`, verify `e_shoff + e_shentsize <= obj_bytes.len()` before reading section 0; resolve `shnum` (`if e_shnum == 0 { sh0.sh_size }` else `e_shnum`) and `shstrndx` (`if e_shstrndx == 0xffff { sh0.sh_link }` else `e_shstrndx`); if `shnum == 0 || shstrndx == 0` (`SHN_UNDEF`) return `Ok(false)`; validate `shstrndx < shnum` and full section table bounds.
- Locate `.shstrtab` slice `[strtab_off..strtab_end]`. Scan section headers `1..shnum` for NUL-terminated name `b".llvm.lto"`. If absent, return `Ok(false)`.
- Scan **all** other sections `0..shnum` (skipping `target_idx`): require each section's `sh_name` to be NUL-terminated inside `.shstrtab` (returning `Err` if unterminated), and check its full span `[other_off..=other_nul]` for ANY overlap with `[name_off..name_off + 10]` (handling both prefix tail-merged names like `"foo.llvm.lto"` and suffix overlaps like `".lto"` or `name_off == 0`); if overlapped, return `Err(anyhow::anyhow!("cannot rename tail-merged .llvm.lto section in place"))`.
- Overwrite `[name_off..name_off + 10]` with `b".llvmbc\0\0\0"`, set `sh_type = 1` (`SHT_PROGBITS`), `sh_flags |= 0x8000_0000` (`SHF_EXCLUDE`), `sh_addralign = 1`, return `Ok(true)`.

#### Exact `repack_rlib_with_objects` Contract
- Normalize `parent = rlib_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))`.
- Call `existing_members = list_rlib_members(rlib_path)?` into a `HashSet<String>`.
- Validate every key in `replacements` is a single normal filename (no `'/'`, no `".."`, does not start with `'-'`) and exists in `existing_members` (preventing stray member insertion or flag injection into `ar`).
- Copy `rlib_path` to `let tmp_rlib_path = NamedTempFile::new_in(parent)?.into_temp_path();` (closing the fd before GNU `ar` renames over it while preserving atomic `TempPath::persist` and automatic cleanup on error).
- If `!replacements.is_empty()`: create `stage_dir = TempDir::new_in(parent)?`, sort replacement keys deterministically, hard-link or copy each compiled `.o` into `stage_dir.path().join(&member_name)`, and run `ar rcsD <tmp_rlib_path> <staged_paths...>` asserting exit code 0.
- **Unconditional bitcode-leak verification (even if `replacements.is_empty()`):** call `list_rlib_members(&tmp_rlib_path)?`, and for every member ending in `".rcgu.o"`, call `extract_rlib_member(&tmp_rlib_path, &member)?` and bail if `is_llvm_bitcode_bytes(&bytes)`.
- If `!replacements.is_empty()`, atomically `tmp_rlib_path.persist(rlib_path)?`.

#### Exact `spawn_rcgu_bc_watcher` Contract (`#[cfg(target_os = "linux")]`)
- **Synchronously before spawning:**
  1. `fd = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC)` wrapped immediately in `std::os::fd::OwnedFd`.
  2. `libc::inotify_add_watch(fd.as_raw_fd(), c_dir.as_ptr(), libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO)`.
  3. Initial `std::fs::read_dir(&dir)` scan recording and sending any pre-existing regular `*.rcgu.bc` files (ignoring directories/non-files) into `seen: HashSet<String>` + `tx`.
- **Inside `tokio::task::spawn_blocking`:**
  - Allocate a read buffer of `>= 8192` bytes (`> sizeof(inotify_event) + NAME_MAX + 1`, avoiding `EINVAL`).
  - Loop while `!stop.load(Ordering::Acquire)` and `!tx.is_closed()`: poll `fd` via `libc::poll` with `50 ms` timeout (retrying `EINTR`), drain all ready `read(fd, &mut buf)` chunks until `EAGAIN`/`EWOULDBLOCK`, parse each `libc::inotify_event` via `std::ptr::read_unaligned` with checked bounds (`off + hdr_size + ev.len <= n`):
    - If `ev.mask & libc::IN_Q_OVERFLOW != 0`: re-scan `dir` via `read_dir`.
    - Ignore directory events (`ev.mask & libc::IN_ISDIR != 0`).
    - Slice name bytes at the **first** `0u8` byte (`name_bytes.split(|&b| b == 0).next()`), match `.ends_with(".rcgu.bc")`, deduplicate via `seen`, send `dir.join(name)` to `tx`.
  - After `stop` becomes `true` (and `!tx.is_closed()`): loop non-blocking `read(fd)` until `EAGAIN`/`EWOULDBLOCK` (including `IN_Q_OVERFLOW` re-scan) so events closed right before `stop` are never lost.

### Steps
1. Create `src/worker/bitcode.rs` implementing all contracts above (with `#[cfg(not(target_os = "linux"))]` stubs).
2. Export `pub mod bitcode;` in `src/worker/mod.rs`.
3. Add unit tests in `src/worker/bitcode.rs`.

### Tests
- In `src/worker/bitcode.rs`:
  - `probe_host_rustc_llvm_lib_and_compile_bc_with_embed_bitcode_and_repack_rlib` (`#[cfg(target_os = "linux")]`):
    - Discovers host `rustc --print sysroot`, calls `probe_llvm_lib_for_toolchain(&sysroot)`, asserts `Some(probe)` containing `"x86_64"` and `"aarch64"`.
    - Compiles a crate with **two `pub mod` submodules** containing `#[inline(never)]` functions (so `rustc -C codegen-units=2` reliably emits multiple `.rcgu.bc` CGUs) using `rustc --crate-type rlib -C opt-level=2 -C codegen-units=2 --emit=dep-info,metadata,link --emit=llvm-bc -C linker-plugin-lto -C no-prepopulate-passes -C lto=no -C embed-bitcode=yes`.
    - Compiles every `.rcgu.bc` via `compile_bc_to_obj(..., embed_bitcode: true)`, verifies `crate::elf::is_elf_bytes(&obj)` and `.llvmbc` ELF section header (`SHT_PROGBITS` + `SHF_EXCLUDE`, `.llvm.lto` absent).
    - Maps each `.rcgu.o` member from `list_rlib_members(&rlib_path)` to its compiled `.o` (matching verbatim member stem, `strip_prefix("lib")`, or suffix after first `'.'`), calls `repack_rlib_with_objects` on the `.rlib`, then links and runs a downstream binary on the host under **all 3 LTO modes**: `-C lto=no`, `-C lto=thin`, and `-C lto=fat`.
  - `compile_x86_64_bc_on_current_host_emits_valid_x86_64_elf` (`#[cfg(target_os = "linux")]`):
    - Self-contained (requires NO `x86_64-unknown-linux-gnu` `rust-std` on `aarch64`): in `#[cfg(test)]`, re-`dlopen`s `probe.llvm_lib_path` to resolve `LLVMModuleCreateWithNameInContext`, `LLVMSetTarget`, `LLVMInt32TypeInContext`, `LLVMFunctionType`, `LLVMAddFunction`, `LLVMAppendBasicBlockInContext`, `LLVMCreateBuilderInContext`, `LLVMDisposeBuilder`, `LLVMPositionBuilderAtEnd`, `LLVMConstInt`, `LLVMBuildRet`, and `LLVMWriteBitcodeToMemoryBuffer`, builds a minimal 1-function `x86_64-unknown-linux-gnu` bitcode module (`i32 f() { ret 42; }`, disposing the temporary `LLVMMemoryBufferRef` via `LLVMDisposeMemoryBuffer`), compiles it with `compile_bc_to_obj(..., embed_bitcode: true)`, and asserts the emitted ELF header has `e_machine == 62` (`EM_X86_64`) and an ELF section header named `.llvmbc` with `SHT_PROGBITS` + `SHF_EXCLUDE`! (Passes identically on both `big-server-vm` `x86_64` AND `macbook-m4-vm` `aarch64`!)
  - `bitcode_inline_zstd_handles_over_1mib_raw_and_rejects_empty`: tests a `2 MiB` compressible payload (`> CHUNK_SIZE_BYTES`, compresses `< 512 KiB`) round-tripping through `compress_bitcode_inline` + `decompress_bitcode_inline`, rejects `0`-byte input in `compress_bitcode_inline`, and rejects empty / oversized compressed buffers in `decompress_bitcode_inline`.
  - `rename_llvm_lto_to_llvmbc_edge_and_error_cases`: tests tail-merged prefix (`"foo.llvm.lto"`) and suffix (`".lto"`) overlap rejection, `e_shoff == 0` → `Ok(false)`, `SHN_XINDEX` (`e_shnum == 0` / `e_shstrndx == 0xffff`), ELF32 + big-endian rewrite, and truncated/invalid ELF → `Err`.
  - `repack_rlib_validation_and_bitcode_leak_guard` (`#[cfg(target_os = "linux")]`): tests `extract_rlib_member` and `repack_rlib_with_objects` rejecting flag-injection (`"-x"`), path-traversal (`"../x"`, `"a/b"`), and unknown member keys, and rejecting an unreplaced bitcode `*.rcgu.o` member even when `replacements.is_empty()`.
  - `target_arch_from_triple_normalizes_all_families`: verifies all 8 canonical families (`x86_64`, `x86`, `aarch64`, `arm`, `riscv64`, `riscv32`, `wasm32`, `wasm64`) plus unknown-arch fallback.
  - `inotify_rcgu_bc_watcher_detects_existing_and_newly_closed_files` (`#[cfg(target_os = "linux")]`): verifies `spawn_rcgu_bc_watcher` emits both pre-existing and newly closed `*.rcgu.bc` files while ignoring directories, `<crate>.bc`, and `.rmeta`, and exits promptly on `stop = true`.

### Done When
- On `big-server-vm` (`x86_64`, `RUSTC_WRAPPER="" ~/.cargo/bin/cargo`): `cargo test --lib worker::bitcode::tests` and `cargo clippy --all-targets -- -D warnings` pass.
- On `macbook-m4-vm` (`aarch64`): `cargo test --lib worker::bitcode::tests` passes.

### Commit
`feat(m7e-1a): add libLLVM.so bitcode compiler, ELF llvmbc rewriter, and rlib repacker`

---

## Phase 7e1a.2 — Additive Protobuf Contracts, Config Flag, Toolchain Probing & `BitcodeShardingAnalysis`

### Goal
Add additive proto3 fields/messages for cross-arch bitcode sharding, `CoordinatorConfig.enable_bitcode_sharding`, `BitcodeCodeGenSpec` proto conversions, `libLLVM.so` toolchain discovery, `analyze_bitcode_sharding` + `compute_bitcode_sharded_action_key` (keeping M5a-2 analysis untouched), and lift the client's nightly-only `allow_cgu_sharding` gate so stable toolchains participate cleanly while updating all 9 E2E test files cleanly.

### Edit
- `proto/many_rusts.proto`
- `src/config.rs`
- `src/worker/bitcode.rs` (only `to_proto` / `try_from_proto` helpers)
- `src/action_key.rs`
- `src/worker/toolchain.rs`
- `src/worker/runner.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/client/cargo_cmd.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`
- `tests/m2b_daemon_cargo_e2e.rs`
- `tests/m3_cluster_e2e.rs`
- `tests/m4a_perf_pipelining_e2e.rs`
- `tests/m4a2_sched_opt_e2e.rs`
- `tests/m4b_cross_compile_e2e.rs`
- `tests/m5a2_remote_rlib_sharding_e2e.rs`
- `tests/m5b_client_assembler_e2e.rs`
- `tests/m6a1_tree_bundles_e2e.rs`
- `tests/m7b_speed_ranking_and_timings_e2e.rs`

### Contracts

In `proto/many_rusts.proto` (keep `PROTOCOL_VERSION = 1`; strictly additive proto3):
1. `ToolchainInfo` (`:11–20`):
   ```protobuf
   bool bitcode_sharding_supported = 9;
   repeated string llvm_targets = 10;
   ```
2. `GetActionResultRequest` (`:180–187`):
   ```protobuf
   optional string bitcode_action_key = 6;
   ```
3. New bitcode sharding messages + extensions on `AssignJob`, `WorkerToCoordinator`, `CoordinatorToWorker`:
   ```protobuf
   message BitcodeCodeGenSpecProto {
     string opt_level = 1;
     string target_cpu = 2;
     string target_features = 3;
     uint32 reloc_model = 4;
     uint32 code_model = 5;
     bool embed_bitcode = 6;
   }

   message BitcodeShardSpec {
     string parent_job_id = 1; // always equals AssignJob.job_id
     BitcodeCodeGenSpecProto codegen_spec = 2;
     uint32 explicit_codegen_units = 3; // 0 means unset (Shard 0 injects -C codegen-units=16)
   }

   message BitcodeCguEmit {
     string parent_job_id = 1;
     string cgu_id = 2;             // .rcgu.bc filename stem (reconciled to verbatim .rlib member name on Shard 0)
     string bc_digest = 3;          // BLAKE3 of raw .bc
     uint64 bc_raw_size = 4;
     bytes bc_zstd_inline = 5;      // non-empty iff inline; empty means stored in CAS
   }

   message BitcodeCguTask {
     string task_id = 1;
     string parent_job_id = 2;
     string cgu_id = 3;
     string rustc_commit_hash = 4;
     string llvm_version = 5;
     string target_triple = 6;
     BitcodeCodeGenSpecProto codegen_spec = 7;
     string bc_digest = 8;
     uint64 bc_raw_size = 9;
     bytes bc_zstd_inline = 10;
   }

   message BitcodeCguDone {
     string task_id = 1;
     string parent_job_id = 2;
     string cgu_id = 3;
     bool ok = 4;
     string error = 5;
     string obj_digest = 6;         // BLAKE3 of raw .o
     uint64 obj_raw_size = 7;
     bytes obj_zstd_inline = 8;     // non-empty iff inline; empty means stored in CAS
     uint64 duration_ms = 9;
   }

   message BitcodeCguResult {
     string parent_job_id = 1;
     string cgu_id = 2;
     bool compile_locally = 3;      // true if no remote worker succeeded; Shard 0 runs compile_bc_to_obj locally
     string obj_digest = 4;
     uint64 obj_raw_size = 5;
     bytes obj_zstd_inline = 6;
   }
   ```
   - `AssignJob` (`:431–436`): add `optional BitcodeShardSpec bitcode_shard_spec = 5;`.
   - `WorkerToCoordinator.msg` (`:413–423`): add `BitcodeCguEmit bitcode_cgu_emit = 10;` and `BitcodeCguDone bitcode_cgu_done = 11;`.
   - `CoordinatorToWorker.msg` (`:448–455`): add `BitcodeCguTask bitcode_cgu_task = 7;` and `BitcodeCguResult bitcode_cgu_result = 8;`.

In `src/config.rs`:
- Add `pub enable_bitcode_sharding: bool` (default `true`) to `CoordinatorConfig` (`:75–117`).
- In `Config::load_with_env`: parse `MANY_RUSTS_COORDINATOR_ENABLE_BITCODE_SHARDING` via `parse_env_bool` (matching the existing `MANY_RUSTS_COORDINATOR_*` prefix at `src/config.rs:216–268`).

In `src/worker/bitcode.rs`:
- Add `impl BitcodeCodeGenSpec`:
  - `pub fn to_proto(&self) -> crate::proto::BitcodeCodeGenSpecProto`
  - `pub fn try_from_proto(proto: &crate::proto::BitcodeCodeGenSpecProto) -> anyhow::Result<Self>`: validates `opt_level` in `["1", "2", "3", "s", "z"]`, `reloc_model <= 6`, `code_model == 0 || (2..=6).contains(&code_model)`.

In `src/action_key.rs`:
- Keep `analyze_cgu_sharding` and `compute_sharded_action_key` 100% untouched.
- Add:
  ```rust
  pub const BITCODE_SHARDED_DOMAIN: &str = "many-rusts-action-key-v2-bitcode-sharded";

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct BitcodeShardingAnalysis {
      pub eligible: bool,
      pub codegen_spec: crate::worker::bitcode::BitcodeCodeGenSpec,
      pub explicit_codegen_units: Option<u32>,
  }

  pub fn analyze_bitcode_sharding(req: &ExecuteRequest) -> BitcodeShardingAnalysis;
  pub fn compute_bitcode_sharded_action_key(req: &ExecuteRequest) -> Option<String>;
  ```
- Exact eligibility rules in `analyze_bitcode_sharding(req)`:
  - Requires `req.allow_cgu_sharding == true`, `req.link_mode == LinkMode::None as i32`, `req.target_triple.contains("-linux-")` (Linux ELF targets only), `!req.rustc_commit_hash.is_empty() && req.rustc_commit_hash != "unknown"`, `!req.llvm_version.is_empty() && req.llvm_version != "unknown"`. (Works on BOTH stable and nightly!)
  - Parses `-C`/`--codegen` (normalizing `key = raw_key.replace('_', "-")` identically to `analyze_cgu_sharding` at `src/action_key.rs:210`!), `-O`, `--test`, `--crate-type`, `--emit` stopping at `"--"`:
    - `opt-level`: last-flag-wins (`opt_val` present), must be in `["1", "2", "3", "s", "z"]` (rejects `"0"` per M7e-0).
    - `crate_type`: non-empty, all `"lib"` or `"rlib"`.
    - `emit`: empty OR contains `"link"` and excludes `"asm" | "llvm-ir" | "llvm-bc" | "obj"` and any `'='`.
    - `codegen-units`: last-flag-wins, not `Some(0 | 1)`.
    - `lto`: last-flag-wins, absent or `is_off_value`.
    - `linker-plugin-lto`, `save-temps`, `instrument-coverage`: boolean `opt_val.is_none_or(|v| !is_off_value(v))` (last-flag-wins; rejects if `true`).
    - `llvm-args`, `profile-generate`, `profile-use`: sticky reject whenever present (since custom LLVM passes / PGO instrumentation cannot be mirrored by `BitcodeCodeGenSpec`).
    - `split-debuginfo`: last-flag-wins (`opt_val.map(|v| v.to_ascii_lowercase())`); rejects if `Some("unpacked")`.
    - `target-cpu`: last-flag-wins; bare `-C target-cpu` (no `=val`) or value `"native"` (case-insensitive) sets invalid/rejects.
    - `target-feature`: **accumulates** non-empty `opt_val` fragments with commas (ignoring bare `-C target-feature` or empty `-C target-feature=`, so no leading/trailing commas are ever produced; e.g. `-C target-feature=+avx2 -C target-feature=+fma` → `"+avx2,+fma"`).
    - `embed-bitcode`: last-flag-wins, defaults to `true`; `opt_val.is_none_or(|v| !is_off_value(v))`.
    - `relocation-model`: last-flag-wins (lowercased), defaults to `Ok(2)` (`PIC`); maps `"static"=>1`, `"pic"|"pie"=>2`, `"dynamic-no-pic"=>3`, `"ropi"=>4`, `"rwpi"=>5`, `"ropi-rwpi"=>6`, `"default"=>0`; bare flag or unrecognized value sets `Err(())` (can be overridden by a later valid flag; rejects if still `Err(())` at end).
    - `code-model`: last-flag-wins (lowercased), defaults to `Ok(0)` (`Default`); maps `"tiny"=>2`, `"small"=>3`, `"kernel"=>4`, `"medium"=>5`, `"large"=>6`; bare flag or unrecognized value sets `Err(())` (rejects if still `Err(())` at end).
- `compute_bitcode_sharded_action_key(req)`: if `!analyze_bitcode_sharding(req).eligible`, returns `None`; else uses the exact length-prefixed `write_str` encoding from `compute_sharded_action_key` (`src/action_key.rs:357–361`):
  ```rust
  let normal_key = compute_action_key(req);
  let mut hasher = blake3::Hasher::new();
  write_str(&mut hasher, BITCODE_SHARDED_DOMAIN);
  write_str(&mut hasher, &normal_key);
  Some(hasher.finalize().to_hex().to_string())
  ```

In `src/worker/toolchain.rs`:
- Add `pub llvm_lib_path: Option<PathBuf>` to `DiscoveredToolchain` (updating all 8 `DiscoveredToolchain` test literals at `:822, :837, :858, :983, :995, :1022, :1092, :1103`).
- In `probe_rustc_binary` (`:135`): call `let llvm_probe = crate::worker::bitcode::probe_llvm_lib_for_toolchain(&sysroot_path);`, setting `bitcode_sharding_supported: llvm_probe.is_some()`, `llvm_targets`, and `llvm_lib_path`.
- In `merge_into_existing` (`:158–175`): OR `bitcode_sharding_supported`, deduplicate-merge `llvm_targets`, and preserve `llvm_lib_path`.

In `src/worker/runner.rs`:
- Keep `aggregate_toolchain_infos` / `snapshot_toolchain_infos` signatures unchanged; update `aggregate_toolchain_infos` (`:566–605`) to OR `bitcode_sharding_supported` and deduplicate `llvm_targets` in BOTH the merge branch and the first-seen `else` branch (mirroring `target_triples`).
- In startup (`:849–857`) AND auto-install (`:1424`): when `!enable_cgu_sharding`, clear `tc.info.bitcode_sharding_supported = false; tc.info.llvm_targets.clear(); tc.llvm_lib_path = None;`.
- Update all `ToolchainInfo` and 11 `DiscoveredToolchain` (`:4031, :4038, :4112, :4383, :4464, :4480, :4496, :4533, :5364, :5445, :5519`) test literals and add temporary `tracing::debug!` arms for `BitcodeCguTask` / `BitcodeCguResult` in the inbound match loop (`:1212`).

In `src/coordinator/state.rs` & `src/coordinator/service.rs`:
- Update `ToolchainInfo`, `GetActionResultRequest`, and `AssignJob` literals; add temporary `tracing::debug!` arms for `BitcodeCguEmit` / `BitcodeCguDone` in `worker_session` (`:2856`).

In `src/client/cargo_cmd.rs`, `src/client/daemon.rs`, `src/client/wrap.rs`, and all **9** E2E test files (`m2b`, `m3`, `m4a`, `m4a2`, `m4b`, `m5a2`, `m5b`, `m6a1`, `m7b`):
- Update `ToolchainInfo`, `GetActionResultRequest`, and exhaustive `coordinator_to_worker::Msg` match arms (populating `bitcode_action_key: crate::action_key::compute_bitcode_sharded_action_key(&req)` at `src/client/daemon.rs:3658` and `src/client/wrap.rs:5374`; `None` in existing unit/E2E tests).
- In `tests/m5a2_remote_rlib_sharding_e2e.rs` (`:859, :1065, :1180, :1330, :1487`): set `cfg.coordinator.enable_bitcode_sharding = false;` so existing M5a-2 tests continue exercising M5a-2 plugin sharding once M7e-1b activates bitcode sharding.
- In `src/client/wrap.rs:368–376`: drop the unused `rustc_release: &str` parameter from `should_allow_cgu_sharding(client_cgu_sharding: bool, is_metadata_only: bool) -> bool` (returning `client_cgu_sharding && !is_metadata_only`), update its caller at `:1643`, rename & update existing test `wrap_allow_cgu_sharding_gates_on_config_nightly_and_compiled` (`:7473–7505`) to `wrap_allow_cgu_sharding_gates_on_config_and_compiled`, and display `, bc-shard` badge in `many-rusts status` (`:2590–2606`) when `tc.bitcode_sharding_supported` is true.

### Steps
1. Extend `proto/many_rusts.proto` and add `CoordinatorConfig.enable_bitcode_sharding` (+ unit test assertion for default `true`, TOML override, and `MANY_RUSTS_COORDINATOR_ENABLE_BITCODE_SHARDING` env override) in `src/config.rs`.
2. Add `BitcodeCodeGenSpec::{to_proto, try_from_proto}` (+ validation unit test) in `src/worker/bitcode.rs` and `BitcodeShardingAnalysis` / `analyze_bitcode_sharding` / `compute_bitcode_sharded_action_key` + unit tests in `src/action_key.rs`.
3. Wire `probe_llvm_lib_for_toolchain` into `src/worker/toolchain.rs` (plus `#[cfg(target_os = "linux")]` probe & merge tests) and `runner.rs` (`aggregate_toolchain_infos` + `!enable_cgu_sharding` clearing + aggregation unit test).
4. Update all `ToolchainInfo`, `DiscoveredToolchain`, `GetActionResultRequest`, `AssignJob`, and `coordinator_to_worker::Msg` sites across `src/` and all 9 E2E test files, set `enable_bitcode_sharding = false` in `tests/m5a2_remote_rlib_sharding_e2e.rs`, and update `should_allow_cgu_sharding` + `, bc-shard` status badge (+ badge unit test) in `src/client/wrap.rs`.

### Tests
- In `src/config.rs`:
  - Verify `coordinator.enable_bitcode_sharding` defaults to `true`, honors `[coordinator] enable_bitcode_sharding = false` in TOML, and honors `MANY_RUSTS_COORDINATOR_ENABLE_BITCODE_SHARDING=0`.
- In `src/worker/bitcode.rs`:
  - `bitcode_codegen_spec_proto_roundtrip_and_validation`: verifies `to_proto` / `try_from_proto` round-trip and rejects invalid `opt_level` (`"0"`, `"4"`), `reloc_model > 6`, and `code_model == 1` or `> 6`.
- In `src/action_key.rs`:
  - `bitcode_sharding_analysis_stable_nightly_opt_flags_and_exclusions`: verifies stable & nightly Linux ELF `-O1/-O2/-O3/-Os/-Oz` `rlib`s (including underscore spellings like `-C opt_level=2`, `-C embed_bitcode=no`, `-C target_feature=+avx2`) are eligible; rejects `-O0`, non-Linux targets (`aarch64-apple-darwin`, `x86_64-pc-windows-msvc`), `--test`, `-C linker-plugin-lto`, `-C save-temps`, `-C lto=thin`, `-C target-cpu=native`, `-C llvm-args=...`, `-C instrument-coverage` (while allowing `-C instrument-coverage=off`), `-C profile-generate`, `-C split-debuginfo=unpacked` (while allowing `-C split-debuginfo=off`), `cgu=1`, `link_mode != None`; verifies comma-accumulated `-C target-feature` (ignoring empty `-C target-feature=`), `embed_bitcode` default `true` and `false` on `-C embed-bitcode=no`, and `compute_bitcode_sharded_action_key` distinct from primary & M5a-2 keys.
- In `src/worker/toolchain.rs`:
  - Add `#[cfg(target_os = "linux")]` assertion in `toolchain_discover_finds_local_rustc` verifying `toolchains.iter().any(|tc| tc.info.bitcode_sharding_supported && !tc.info.llvm_targets.is_empty() && tc.llvm_lib_path.is_some())` (plus per-entry consistency whenever `tc.info.bitcode_sharding_supported` is true), plus a `merge_into_existing` test covering `bitcode_sharding_supported`, `llvm_targets`, and `llvm_lib_path`.
- In `src/worker/runner.rs`:
  - Verify `aggregate_toolchain_infos` ORs `bitcode_sharding_supported` and deduplicate-merges `llvm_targets`.
- In `src/client/wrap.rs`:
  - Rename & update `wrap_allow_cgu_sharding_gates_on_config_and_compiled`, and verify `, bc-shard` badge rendering in `format_cluster_status` (both `cgu-shard` + `bc-shard` together and `bc-shard` alone on stable).

### Done When
- `cargo test --lib config::tests` passes.
- `cargo test --lib action_key::tests` passes.
- `cargo test --lib worker::toolchain::tests` passes.
- `cargo test --lib client::wrap::tests::wrap_allow_cgu_sharding` passes.
- `cargo test` (full workspace suite on `big-server-vm`) and `cargo clippy --all-targets -- -D warnings` pass.

### Commit
`feat(m7e-1a): add bitcode sharding proto contracts, LLVM toolchain probing, and action-key analysis`
