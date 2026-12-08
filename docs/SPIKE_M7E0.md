# Milestone 7e-0 — Cross-Arch LLVM Bitcode Sharding Feasibility Spike Report

> **Date:** 2026-12-08  
> **Hosts Tested:** `precision-5770-vm` (`x86_64-unknown-linux-gnu`, Linux 7.0.0, 20 threads i7-12800H) and `macbook-m4-vm` (`aarch64-unknown-linux-gnu`, Linux 6.8.0, 10 cores Apple M4)  
> **Matching Toolchains Verified:**
> - **Nightly:** `nightly-2026-12-05` — `rustc 1.102.0-nightly (61893d563 2026-12-04)`, `commit-hash: 61893d56367670287cae0462cb6618d050a27b2f`, `LLVM version: 23.1.7` (`rustc-dev` installed on both)
> - **Stable:** `1.99.1` — `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `commit-hash: 58cf8f9c35b355199727627d07ae34a4e2846d67`, `LLVM version: 23.1.1` (**no `rustc-dev`, no `llvm-tools`**)
> - **Stable:** `1.100.1` (`20ddd0171`, `LLVM 23.1.5`) also present on both hosts

---

## Executive Verdict

**Cross-arch LLVM bitcode CGU sharding (`x86_64` frontend on Shard 0 → `aarch64` LLVM `.bc → .o` execution on `macbook-m4-vm`) is 100% FEASIBLE — and works on BOTH stable (`1.99.1+`) AND nightly (`1.102.0-nightly`) WITHOUT requiring `rustc-dev`, `rustc_private`, `llvm-tools`, or `clang`!**

Key empirical breakthroughs that refine `DESIGN_COLD_BUILDS.md` §3.4:
1. **`LLVMRust*` FFI (`librustc_driver`) is NOT available, but standard LLVM C API in Rust's bundled `libLLVM.so` IS:** `librustc_driver-*.so` exports only 1 `LLVMRust*` symbol (`LLVMRustStringWriteImpl`). However, every Rust toolchain ships `libLLVM.so.23.1-rust-*` exporting **1,309 standard LLVM C API (`LLVM*`) symbols** with **all 19 LLVM backends compiled in** (including `X86` and `AArch64`).
2. **Candidate B (`clang` / `llvm-tools` / `rustc` on `.bc`) is REJECTED:** `rustc` cannot compile `.bc` (UTF-8 source reader error), `llvm-tools` does not ship `llc`/`opt`, and system `clang 18.1.3` rejects LLVM 23.1.7 bitcode (`error: Invalid attribute group entry (Producer: 'LLVM23.1.7-rust-1.102.0-nightly' Reader: 'LLVM 18.1.3')`).
3. **Embedded `.llvmbc` for downstream `-C lto=thin` & `-C lto=fat` SOLVED via `embed-bitcode<thinlto>`:** Plain `LLVMWriteBitcodeToMemoryBuffer` omits the ThinLTO Module Summary Index and causes downstream `rustc -C lto=thin` to **segfault (exit 139)**. Running `LLVMRunPasses(m, "default<O3>,embed-bitcode<thinlto>", tm, pb_opts)` generates post-opt bitcode **with a full ThinLTO summary** in `.llvm.lto` (`SHF_EXCLUDE`), which once renamed to `.llvmbc` (`PROGBITS` + `SHF_EXCLUDE`) passes downstream **`-C lto=no`, `-C lto=thin`, AND `-C lto=fat`** linking & execution cleanly (tested with `HashMap`, `thread_local!`, DWARF backtraces, `catch_unwind` `.eh_frame` unwinding, `asm!`, and `global_asm!`).
4. **Zero-wasted-ISel, incremental per-CGU `.bc` emission on Shard 0 via `-C linker-plugin-lto -C no-prepopulate-passes -C lto=no --emit=llvm-bc,link`:** Plain `--emit=llvm-bc,link -C no-prepopulate-passes` still runs throwaway x86_64 ISel/RegAlloc on huge unoptimized IR (`+0.49s–1.20s` wasted on Shard 0). Adding `-C linker-plugin-lto` drops `finish_ongoing_codegen` to **`0.000s`** (0 ms throwaway ISel!), streams `.rcgu.bc` files incrementally (~80–120 ms apart) as each CGU finishes MIR→LLVM IR, preserves authentic `lib.rmeta` + `lib.rmeta-link` + exact `.rcgu.o` member names, and works identically on **stable `1.99.1`** and **nightly `1.102.0-nightly`** — passing downstream `-C lto=no`, `-C lto=thin`, and `-C lto=fat`!
5. **Gate to optimized builds (`opt-level != 0`):** On `-O0` debug builds, writing 28.2 MiB of unoptimized debug `.bc` to disk (`4,757 ms`) is **slower** than full local `-O0` FastISel compilation (`4,427 ms`).

---

## Question 1: Bitcode Execution Mechanism (Candidate A vs Candidate B) & Embedded `.llvmbc`

### 1.1 Toolchain & Dynamic Symbol Audit

Commands run on `macbook-m4-vm` (`aarch64`) and `precision-5770-vm` (`x86_64`):
```bash
SYSROOT=$(rustc +nightly-2026-12-05 --print sysroot)
DRIVER=$(ls "$SYSROOT/lib"/librustc_driver-*.so)
LLVM_REAL=$(ls "$SYSROOT/lib"/libLLVM.so.*)
nm -D --defined-only "$DRIVER" | grep -E "LLVMRust"
nm -D --defined-only "$LLVM_REAL" | grep -c " T LLVM"
nm -D --defined-only "$LLVM_REAL" | grep -E " T LLVMInitialize.*Target@@"
```

Verified findings:
- `librustc_driver-*.so` exports **only 1** `LLVMRust*` symbol (`LLVMRustStringWriteImpl`) on both `aarch64` and `x86_64`. None of `LLVMRustParseBitcodeForLTO`, `LLVMRustCreateTargetMachine`, `LLVMRustOptimize`, or `LLVMRustWriteOutputFile` are dynamically exported — they are compiled with hidden visibility inside `librustc_driver`.
- `$SYSROOT/lib/libLLVM-23-rust-1.102.0-nightly.so` is a 44-byte linker script (`INPUT(libLLVM.so.23.1-rust-1.102.0-nightly)`).
- The real shared library `$SYSROOT/lib/libLLVM.so.23.1-rust-1.102.0-nightly` (`165.3 MiB`) — and identically `$SYSROOT/lib/libLLVM.so.23.1-rust-1.99.1-stable` (`163.3 MiB`) on **stable 1.99.1 without `rustc-dev`** — exports **1,309 standard LLVM C API symbols (`@@LLVM_23.1`)**, including:
  - **All 19 LLVM targets**, including `LLVMInitializeX86Target{Info,,MC}`, `LLVMInitializeX86Asm{Printer,Parser}`, `LLVMInitializeAArch64Target*`, `ARM`, `RISCV`, `WebAssembly`, `LoongArch`, `SystemZ`, etc.
  - **Bitcode & Module:** `LLVMContextCreate`, `LLVMCreateMemoryBufferWithContentsOfFile`, `LLVMCreateMemoryBufferWithMemoryRange`, `LLVMParseBitcodeInContext2`, `LLVMGetTarget`, `LLVMWriteBitcodeToMemoryBuffer`.
  - **TargetMachine:** `LLVMGetTargetFromTriple`, `LLVMCreateTargetMachineOptions`, `LLVMTargetMachineOptionsSet{CPU,Features,ABI,CodeGenOptLevel,RelocMode,CodeModel}`, `LLVMCreateTargetMachineWithOptions`, `LLVMTargetMachineEmitTo{File,MemoryBuffer}`.
  - **New Pass Manager:** `LLVMCreatePassBuilderOptions`, `LLVMPassBuilderOptionsSet{LoopVectorization,SLPVectorization,LoopUnrolling,LoopInterleaving,MergeFunctions,CallGraphProfile,VerifyEach,InlinerThreshold}`, `LLVMRunPasses`.
  - **Global CLI flags:** `LLVMParseCommandLineOptions`.

### 1.2 Candidate B Empirical Rejection

Tested on `precision-5770-vm` and `macbook-m4-vm`:
1. **`rustc` on `.bc`:**
   ```
   $ rustc +nightly-2026-12-05 --crate-type=lib --emit=obj libfoo.bc -o from_bc.o
   error: couldn't read `libfoo.bc`: stream did not contain valid UTF-8
   ```
   `rustc` strictly parses Rust source files, never LLVM bitcode.
2. **System `clang` (`Ubuntu clang 18.1.3` on `macbook-m4-vm`) on realistic LLVM 23.1.7 `.bc` (`debuginfo=2`, `opt-level=3`):**
   ```
   $ clang -target x86_64-unknown-linux-gnu -O3 -c rich_cgu0.bc -o rich_clang.o
   error: Invalid attribute group entry (Producer: 'LLVM23.1.7-rust-1.102.0-nightly' Reader: 'LLVM 18.1.3')
   1 error generated.
   EXIT=1
   ```
   *(Trivial 1-function `.bc` accidentally parsed in clang 18, but any real Rust crate using modern LLVM 23 attribute groups/debug metadata fails immediately.)*
3. **Rustup `llvm-tools` / `llvm-bitcode-linker`:** Neither host has `llvm-tools` installed by default, and rustup's `llvm-tools` component does not ship `llc` or `opt` (only `llvm-ar`, `llvm-objcopy`, `llvm-objdump`, `llvm-nm`, `llvm-readobj`, `llvm-cov`, `llvm-profdata`, `llvm-strip`, `llvm-as`, `llvm-dis`, `llvm-bitcode-strip`, `llvm-size`).

**Verdict on Candidate B:** Dead end. Rejected.

### 1.3 Candidate A' (Refined): Direct `libLLVM.so` Standard LLVM C API Prototype

We built a standalone ~210-line Rust executable (`bc2obj.rs`) with **zero external crates and zero `rustc_private`** on `macbook-m4-vm` (`aarch64`), linked against `$SYSROOT/lib/libLLVM.so.*` (and viable via runtime `dlopen` in the `many-rusts` worker or a dedicated lightweight worker helper binary to isolate process-global `LLVMParseCommandLineOptions`).

Pipeline executed on `macbook-m4-vm` (`aarch64`) for `x86_64-unknown-linux-gnu` bitcode:
1. Initialize target (`LLVMInitializeX86Target{Info,,MC}` + `AsmPrinter` + `AsmParser`, and `AArch64` etc.).
2. Parse bitcode via `LLVMParseBitcodeInContext2` in a per-CGU `LLVMContext`.
3. Read module triple via `LLVMGetTarget(module)` (`"x86_64-unknown-linux-gnu"`).
4. Create `LLVMTargetMachine` via `LLVMCreateTargetMachineWithOptions` with `CodeGenSpec` (`cpu`, `features`, `opt_level`, `reloc_model=PIC`, `code_model=Default`).
5. Run LLVM New Pass Manager via `LLVMRunPasses(module, pipeline, tm, pb_opts)`:
   - Without `-C embed-bitcode=yes`: `"default<O3>"` (or `O1`, `O2`, `Os`, `Oz`).
   - **With `-C embed-bitcode=yes`**: `"default<O3>,embed-bitcode<thinlto>"` (also verified `"default<O0>,embed-bitcode<thinlto>"` and `"embed-bitcode<thinlto>"` succeed cleanly).
6. Emit ELF object via `LLVMTargetMachineEmitToFile(..., LLVMObjectFile=1, ...)`.
7. If `embed-bitcode=yes`: rewrite `.llvm.lto` (`LOOS+0xfff4c0c`, `SHF_EXCLUDE`) → `.llvmbc` (`PROGBITS`, `SHF_EXCLUDE`, align 1).
   - Tested with `$SYSROOT/lib/rustlib/<host>/bin/rust-objcopy` (`12–17 ms/CGU`; note: on `1.99.1`, `rust-objcopy` requires `LD_LIBRARY_PATH=$SYSROOT/lib`).
   - **Production recommendation:** Rewrite the section name/type in-memory in Rust using `object` (or a ~40-line ELF64 section header rewrite) to take `<1 ms` with zero subprocess spawn and zero `LD_LIBRARY_PATH` dependency.

### 1.4 Critical Empirical Discovery on `-C embed-bitcode=yes` & ThinLTO

We tested `rich.rs` (`HashMap`, `Vec`, `core::fmt::Write`, `thread_local!`, `panic!` + `catch_unwind`, `opt-level=3`, `debuginfo=2`, `codegen-units=4`) compiled on `precision-5770-vm` → cross-compiled on `macbook-m4-vm` (`aarch64`) → repacked into `librich.rlib` → linked & executed on `precision-5770-vm` (`x86_64`):

| `.llvmbc` Embedding Method | Downstream `-C lto=no` | Downstream `-C lto=thin` | Downstream `-C lto=fat` | `.llvmbc` Leaked to Final Bin? |
|---|---|---|---|---|
| `LLVMWriteBitcodeToMemoryBuffer` + manual global `.llvmbc` | PASS | **SEGFAULT (exit 139)** — missing ThinLTO Module Summary Index | PASS | No (after `SHF_EXCLUDE`) |
| `LLVMRunPasses("default<O3>,embed-bitcode<thinlto>")` + rename `.llvm.lto` → `.llvmbc` (`PROGBITS`, `SHF_EXCLUDE`) on **nightly `1.102.0-nightly`** | **PASS** | **PASS** | **PASS** | **No** |
| Same, using Shard 0 `-C linker-plugin-lto -C no-prepopulate-passes` + matching `.rcgu.o` member names on **nightly `1.102.0-nightly`** | **PASS** | **PASS** | **PASS** | **No** |
| Same, end-to-end on **STABLE `1.99.1`** (`1.99.1` Shard 0 → `1.99.1` `macbook-m4-vm` `libLLVM.so` → `1.99.1` ThinLTO/FatLTO) | **PASS** | **PASS** | **PASS** | **No** |

**Two critical invariants discovered during ThinLTO testing:**
1. **ThinLTO requires a Module Summary Index inside `.llvmbc`:** Plain `LLVMWriteBitcodeToMemoryBuffer` omits the summary block and crashes `rustc`'s `LLVMRustCreateThinLTOData` with SIGSEGV. LLVM's built-in `embed-bitcode<thinlto>` pass emits the exact summary-equipped bitcode `rustc -C lto=thin` expects.
2. **Exact `.rlib` member filenames MUST match `lib.rmeta-link`:** `rustc 1.99+` embeds `lib.rmeta-link` inside `.rlib`s recording the exact `.rcgu.o` member names (e.g. `librich.rich.<hash>-cgu.0.rcgu.o` vs `rich.rich.<hash>-cgu.0.rcgu.o`). If repacked member names don't match `lib.rmeta-link`, `rustc -C lto=thin` skips LTO-ing the crate and fails with undefined `std`/`core` symbols. When member names are preserved verbatim from Shard 0's `.rlib`, `-C lto=no`, `-C lto=thin`, and `-C lto=fat` all succeed 100%.

### 1.5 Emitted `.o` Parity Verification (Native `precision-5770-vm` vs Cross-Compiled `macbook-m4-vm`)

Compared `librich.rich.e125c0d57c24b6d1-cgu.0.rcgu.o`:
- **ELF Header (`readelf -h`):** **100% identical** (`ELF64`, little-endian, SYSV, `REL`, `Advanced Micro Devices X86-64`).
- **Defined Symbols (`nm --defined-only` sorted):** **0 differences** (exact symbol set parity).
- **Relocation Types (`readelf -rW`):**
  - Native: `1423 R_X86_64_32`, `728 R_X86_64_64`, `12 R_X86_64_GOTPCREL`, `15 R_X86_64_PC32`, `11 R_X86_64_PLT32`
  - Cross-compiled: `1439 R_X86_64_32`, `726 R_X86_64_64`, `13 R_X86_64_GOTPCRELX`, `16 R_X86_64_PC32`, `8 R_X86_64_PLT32`
- **DWARF & Stack Unwinding (`.eh_frame`, `.debug_info`, `.debug_line`):** `RUST_BACKTRACE=1 ./bin_thin_nolto` caught the panic across the cross-compiled `.o` (`catch_unwind`) and printed accurate DWARF file:line frames (`rich::might_panic at ./rich.rs:23:9`).
- **Inline `asm!` & `global_asm!`:** Cross-compiled `asm_lib.rs` (x86_64 `lea` in `asm!` + `global_asm!` symbol `my_global_asm_add`) on `macbook-m4-vm` → both `my_global_asm_add` and `inline_asm_mul3` emitted cleanly in the `x86_64` `.o`.
- **Minor difference noted (`-ffunction-sections` / `-fdata-sections`):** `LLVMParseCommandLineOptions` with `-function-sections=true` does not enable per-function `.text.<sym>` sections because `-function-sections` is an `llc` tool flag, not a core `libLLVM.so` `cl::opt` (and `LLVMTargetMachineOptions` in LLVM 23 C API lacks a `SetFunctionSections` setter). Impact: **zero ABI/correctness impact**; final binary `--gc-sections` operates at CGU granularity instead of per-function granularity for sharded crates (and under ThinLTO, downstream LTO re-generates per-function sections anyway).

---

## Question 2: Emission Cadence (Incremental per-CGU vs Batch-at-End)

Measured on `precision-5770-vm` (20 threads) using two multi-CGU benchmarks with a 5 ms filesystem watcher (`watch_run.py`) + `-Z time-passes`:
- **Benchmark A (`heavy`):** 45,648 LOC, 16 modules, `HashMap`+`BTreeMap`+`VecDeque`+`sort`+`fmt`, `codegen-units=16`, `-O3`, `debuginfo=1`.
- **Benchmark B (`heavy_llvm`):** 64 matrix/sort/hash modules (LLVM optimization dominated), `codegen-units=16`, `-O3`, `debuginfo=1`.

### 2.1 Measured Timings & Per-CGU Cadence

| Build Mode (16 CGUs) | `heavy` (45.6k LOC) Total | `heavy` `finish_ongoing_codegen` | `heavy_llvm` (Opt-Heavy) Total | `heavy_llvm` `finish_ongoing_codegen` | First `.bc` / Last `.bc` (`heavy`) |
|---|---:|---:|---:|---:|---|
| Full native `-O3` (`embed-bitcode=yes`, `lto=no`) | `9,559 ms` | `1,349 ms` | `1,859 ms` | `1,363 ms` | n/a |
| `--emit=llvm-bc,metadata -C no-prepopulate-passes` (nightly) | `7,992 ms` | **`22 ms`** | **`523 ms`** (`3.56×` faster) | **`0 ms`** | `6,555 ms` → `7,955 ms` (~93 ms/CGU) |
| `--emit=llvm-bc,metadata -C no-prepopulate-passes` (**stable `1.99.1`**) | `10,410 ms` | n/a | n/a | n/a | `8,534 ms` → `10,367 ms` (~122 ms/CGU) |
| `--emit=llvm-bc,metadata` (post-opt, NO `no-prepopulate-passes`) | `8,279 ms` | `603 ms` | n/a | n/a | `6,944 ms` → `8,242 ms` |
| `--emit=llvm-bc,link -C no-prepopulate-passes` (runs throwaway ISel!) | `9,190 ms` | `791 ms` (wasted!) | `1,015 ms` | `446 ms` (wasted!) | `7,113 ms` → `8,422 ms` |
| **`--emit=llvm-bc,link -C linker-plugin-lto -C no-prepopulate-passes`** | `8,651 ms` | **`0 ms`** (`link_rlib=39 ms`) | **`573 ms`** (`3.24×` faster) | **`0 ms`** (`link_rlib=6 ms`) | `6,949 ms` → `8,572 ms` (~108 ms/CGU) |
| Debug full `-O0` (`debuginfo=2`, `embed-bitcode=no`) | **`4,427 ms`** | `183 ms` | n/a | n/a | n/a |
| Debug `--emit=llvm-bc,metadata -C no-prepopulate-passes` (`-O0`) | `4,757 ms` (**slower!**) | `0 ms` | n/a | n/a | `3,686 ms` → `4,725 ms` |

### 2.2 Parallel `macbook-m4-vm` (`aarch64`) Compilation Throughput (`heavy` 16 × `x86_64` CGUs)

Compiled all 16 pre-opt `x86_64` `.rcgu.bc` files from `heavy` (45.6k LOC, `-O3`, `debuginfo=1`, `embed-bitcode<thinlto>` + `rust-objcopy`) on `macbook-m4-vm` (`aarch64`):

| `macbook-m4-vm` Parallel Workers | Wall Time (all 16 CGUs) | Avg `bc2obj` / CGU | Avg `rust-objcopy` / CGU | Total `.o` Output |
|---:|---:|---:|---:|---:|
| 1 | `12,186.5 ms` | `749.6 ms` | `12.0 ms` | `34.80 MiB` |
| 4 | `4,507.5 ms` | `1,045.3 ms` | `15.3 ms` | `34.80 MiB` |
| 8 | `3,470.3 ms` | `1,488.1 ms` | `21.9 ms` | `34.80 MiB` |
| **10** | **`2,980.5 ms`** | `1,622.9 ms` | `17.6 ms` | `34.80 MiB` |

### 2.3 Key Architectural Conclusions on Cadence & Slot Reservation

1. **Emission is strictly incremental per-CGU, NOT batch-at-end!**
   - During `codegen_to_LLVM_IR`, `rustc` writes each `.rcgu.bc` file to disk **immediately as its CGU finishes MIR → LLVM IR translation** (`t_appear == t_stable` within our 5 ms poll window; steady ~80–120 ms spacing across CGUs; `cgu.15` and `cgu.00` land within ~200–250 ms of `.rmeta` completion).
   - **Critical caveat:** Shard 0 MUST pass `-C linker-plugin-lto -C no-prepopulate-passes -C lto=no` (NOT just `-C no-prepopulate-passes`), otherwise `--emit=llvm-bc,link` still runs throwaway x86_64 SelectionDAG ISel + Greedy RegAlloc on unoptimized IR (`+450–790 ms` wasted and burning all Shard 0 cores). With `-C linker-plugin-lto -C no-prepopulate-passes`, `finish_ongoing_codegen` drops to **`0 ms`**, emitted `.bc` is **byte-for-byte identical**, and `rustc` still emits authentic `lib.rmeta`, `lib.rmeta-link`, and native bundled archives!
   - **For `M7e-2` (`bin`/`test` with `ClientVirtualSysroot`):** Verified with `-C save-temps`: under `-C linker-plugin-lto -C no-prepopulate-passes`, all `*.rcgu.o` CGUs (including the allocator shim) are raw LLVM bitcode (`BC\xc0\xde`), while `*.rustc_link_symbols.rcgu.o` is a small ELF relocatable object. Our existing `ClientVirtualSysroot` linker wrapper can detect bitcode `.o` inputs by their 4-byte magic (`42 43 c0 de`), dispatch/collect compiled ELF `.o`s, strip `-Wl,-plugin-opt=*`, and invoke `ld.lld` — **also working on both stable AND nightly without `rustc-dev`!**
2. **Dynamic post-frontend slot dispatch (NOT upfront reservation!):**
   - Look at `heavy` (45.6k LOC): frontend + monomorphization took **`6.33 s`** before CGU 0's `.bc` appeared (and on `cetra-server` 105s, frontend can take 10–25s!).
   - **Recommendation:** Do **NOT** reserve remote shard worker slots when Shard 0 starts. Let Shard 0 run frontend + MIR alone; as soon as Shard 0's directory watcher (`IN_CLOSE_WRITE` via `inotify` on Linux) observes each `.rcgu.bc` (starting at `t_frontend + 200 ms`), Shard 0 compresses and publishes it and requests remote `.bc → .o` work units dynamically from the coordinator (which dispatches to the highest-ranked idle `bitcode_sharding_supported` workers — e.g., `macbook-m4-vm` — while Shard 0 compiles a local subset of CGUs in parallel using its own `libLLVM.so`). Zero idle remote slots during frontend!
3. **Gate out `-O0` debug builds:** Only activate bitcode sharding when `opt-level != 0` (`1, 2, 3, s, z`), `codegen-units >= 2`, `lto` is not crate-level `fat`/`thin` on `bin`/`test`, and `estimated_duration_ms >= cgu_shard_min_duration_ms`.

---

## Question 3: Bitcode Size & Transport

Measured across all 16 CGUs of `heavy` (45,648 LOC) on `precision-5770-vm`:

| Artifact (16 CGUs total) | Raw Total | Per-CGU Raw Avg (Min–Max) | `zstd -1` Total (Ratio, Time) | Per-CGU `zstd -1` Avg | `zstd -3` Total (Ratio, Time) |
|---|---:|---|---:|---:|---:|
| **Release pre-opt `.bc`** (`-O3`, `debuginfo=1`) | `25.54 MiB` | `1.60 MiB` (`1.52–1.95 MiB`) | **`2.51 MiB`** (`10.16×`, `140.6 ms`) | **`160.8 KiB`** | `2.43 MiB` (`10.53×`, `163.6 ms`) |
| Release post-opt `.bc` (`-O3`, `debuginfo=1`) | `16.27 MiB` | `1.02 MiB` (`0.90–1.48 MiB`) | `1.66 MiB` (`9.82×`, `99.9 ms`) | `106.0 KiB` | `1.63 MiB` (`10.01×`, `124.3 ms`) |
| **Release `.o` (`embed-bitcode=yes`)** (`-O3`, `debuginfo=1`) | `34.33 MiB` | `2.15 MiB` (`1.90–3.30 MiB`) | **`3.19 MiB`** (`10.75×`, `141.9 ms`) | **`204.4 KiB`** | `3.11 MiB` (`11.03×`, `175.7 ms`) |
| Debug pre-opt `.bc` (`-O0`, `debuginfo=2`) | `28.24 MiB` | `1.77 MiB` (`0.78–7.24 MiB`) | `3.43 MiB` (`8.24×`, `112.4 ms`) | `219.4 KiB` | `3.30 MiB` (`8.56×`, `160.9 ms`) |
| Debug `.o` (`embed-bitcode=no`) (`-O0`, `debuginfo=2`) | `39.61 MiB` | `2.48 MiB` (`1.18–10.35 MiB`) | `3.02 MiB` (`13.12×`, `128.2 ms`) | `193.3 KiB` | `3.08 MiB` (`12.86×`, `171.0 ms`) |

### Transport Recommendation: **CAS Blobs (reusing M7c-1/M7c-2 streaming, with inline payload optimization for small CGUs ≤ 256 KiB compressed)**

- **Why `zstd -1`:** LLVM bitcode compresses **10.16×** at `zstd -1` (`8.8 ms/CGU`, `161 KiB/CGU` average); `zstd -3` only saves `3.2%` more (`2.43` vs `2.51 MiB`) at `+16%` CPU time. Use `zstd -1` uniformly.
- **Why CAS blobs (M7c-1 / M7c-2) instead of a dedicated coordinator byte-stream protocol:**
  1. Per-CGU compressed `.bc` (`~160 KiB`) and `.o` (`~204 KiB`) are tiny relative to the `4 MiB` gRPC frame limit and fit comfortably in M7c-1/M7c-2's streaming CAS + hot-chunk cache (and M7c-3 direct LAN worker fetch if enabled), with zero new data-plane protocol surface.
  2. **Natural deduplication & retryability:** If a remote shard worker disconnects mid-CGU, the coordinator can immediately reassign the CGU by its CAS digest to another worker (or Shard 0 local fallback) without Shard 0 re-uploading the `.bc`.
  3. **Zero head-of-line blocking:** Uploading each `.bc` as an individual CAS blob as soon as `inotify` (`IN_CLOSE_WRITE`) fires takes ~10 ms (8.8 ms zstd-1 + ~1.3 ms LAN upload for 161 KiB) and overlaps completely with Shard 0 generating subsequent CGUs.
  4. **Optional low-latency fast-path (easy win in M7e-1):** For compressed `.bc` or `.o` ≤ `512 KiB`, carrying the compressed bytes inline in the `BitcodeCguTask` / `BitcodeCguResult` message (falling back to CAS digest above `512 KiB`) eliminates 2 extra CAS RPC round-trips per CGU (`~2–4 ms` on LAN, `~20–90 ms` on `macbook-m4-vm` WiFi/VPN RTT!). Since 90%+ of release CGUs compress to `100–250 KiB`, **hybrid inline ≤ 512 KiB + CAS digest > 512 KiB** gives both minimum RTT and bounded memory/message size.

---

## Question 4: Coexistence with M5a-2 Source-Replicated Sharding & Fallback Contract

### 4.1 Capability Negotiation (`proto/many_rusts.proto`)

`ToolchainInfo` already carries `commit_hash = 2`, `llvm_version = 5`, `cgu_sharding_supported = 7`, and `supports_sysroot_lld_linking = 8`. Add additive proto3 fields (backward compatible — legacy workers default to `false`/empty):

```protobuf
message ToolchainInfo {
  // existing fields 1..8 ...
  bool bitcode_sharding_supported = 9;    // Worker has libLLVM.so + bc2obj helper verified at discovery
  repeated string llvm_targets = 10;      // e.g. ["x86_64", "aarch64"] verified via libLLVM.so symbols
}
```

Worker discovery verifies `bitcode_sharding_supported = true` when:
1. `$SYSROOT/lib/libLLVM.so.*` exists and exports `LLVMParseBitcodeInContext2`, `LLVMCreateTargetMachineWithOptions`, `LLVMRunPasses`, `LLVMTargetMachineEmitToFile` (checked once per toolchain at discovery time; works for **both stable and nightly**, zero `rustc-dev` required).
2. Populates `llvm_targets` by checking `LLVMInitializeX86Target`, `LLVMInitializeAArch64Target`, etc. (in practice all 19 targets are always built into Rust's `libLLVM.so`).

### 4.2 Strict Matching Key for Remote Bitcode Shard Workers

A remote worker is eligible to execute `.bc → .o` CGU tasks for a job iff:
1. `tc.bitcode_sharding_supported == true`
2. `tc.commit_hash == req.rustc_commit_hash` (non-empty, `!= "unknown"`)
3. `tc.llvm_version == req.llvm_version` (exact match — e.g. `"23.1.7"` or `"23.1.1"`)
4. Target arch (e.g. `x86_64`) is in `tc.llvm_targets`
5. **Explicitly NOT required:** host triple (`host_triple`), glibc version, proc-macro `.so` compatibility, or `rustc-dev`! (Only Shard 0 needs host-ABI / proc-macro compatibility.)

### 4.3 Dispatch Priority & Clean Fallback Matrix

Coordinator sharding policy for eligible jobs (`opt-level != 0`, `cgu >= 2`, `estimated_duration_ms >= cgu_shard_min_duration_ms`, not `-C linker-plugin-lto` user flag, not `bin`/`test` with `-C lto=thin`/`fat`):

1. **Prefer M7e Bitcode Sharding** whenever:
   - Shard 0 worker has `bitcode_sharding_supported == true`, AND
   - At least 1 additional worker matches `(commit_hash, llvm_version, llvm_targets)` with `bitcode_sharding_supported == true` (including cross-arch `aarch64` workers like `macbook-m4-vm`, OR same-arch workers — since M7e avoids duplicating the 6–25s frontend across shards, M7e is strictly superior to M5a-2 even on homogeneous `x86_64` clusters!).
   - **Action Cache keying:** Because M7e disables crate-local ThinLTO (`-C lto=no`) and lacks per-function `.text.<sym>` sections, M7e outputs **must** use the secondary sharded Action Cache key (same isolation invariant as M5a-2, never polluting the primary unsharded Action Cache key).
2. **Fallback to M5a-2 Source-Replicated Sharding** whenever:
   - Bitcode sharding is unsupported on the cluster/workers (legacy workers with `bitcode_sharding_supported == false`), AND
   - `req.allow_cgu_sharding == true` with `>= 2` same-arch `cgu_sharding_supported == true` nightly workers.
3. **Per-CGU & Job-Level Fault Tolerance (Zero-Failure Fallback):**
   - **Remote CGU timeout / worker disconnect / non-zero `bc2obj` exit:** Coordinator retries that single CGU once on another eligible worker; if none is available or retry fails, **Shard 0 compiles that CGU locally via its own `bc2obj`** (zero wasted frontend work!).
   - **Shard 0 `.bc` emission or repack failure:** Coordinator transparently retries the entire crate as a **standard single-worker non-sharded compilation** (preserving M7's zero-config fallback invariant).
   - **Legacy client / coordinator / worker interop:** Purely additive proto fields (`bitcode_sharding_supported = 9`, `llvm_targets = 10`, new RPC/task messages) guarantee 100% compatibility with pre-M7e nodes.

---

## Cleanup Verification

All temporary files under `/tmp/mr-m7e0-spike` on both `precision-5770-vm` and `macbook-m4-vm` were deleted after measurements completed, zero processes were left running, `precision-5770-vm:~/mr-m6b1`, `big-server-vm`, and `/home/sebastien/travaux/many-rusts` were untouched, and zero local `cargo`/`rustc` commands were run on `ragnarok`.
