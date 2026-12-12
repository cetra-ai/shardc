# Milestone 2 Plan: Path Fidelity & Runtime Canonical-Path Leak Detection

Fixes Bugs #10 (`pathfinding` `trybuild` universal `--remap-path-prefix`), #2 (`askama` workspace-relative `input_rs` via capability-negotiated `/__shardc__/ws[/<rel>]`), and #12 (`openssl-src`) / #8 (`rage` `rust-embed` debug) / #5 (`cxx` `scratch`) via a worker-side bounded-memory ELF/Unix-`ar` `.rodata`/`.data` canonical-path leak scanner and pipelined-safe client reactive retry/fallback.

## Prerequisites

- Base commit: `overnight-bugfixes` branch at `5daf452` (Milestone 1 merged and code-reviewed with 0 Blockers / 0 Majors).
- Build & test environment: NEVER compile or test `many-rusts` locally on `ragnarok`. All Cargo checks/tests run via `rsync` to `big-server-vm` under `flock /tmp/mr-big-build.lock` with `CARGO_TARGET_DIR=/home/sebastien/mr-m8a/target`, `touch`ing edited files after `rsync`, unsetting `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTUP_TOOLCHAIN`, `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER`, and prepending `/home/sebastien/.rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/bin:$HOME/.cargo/bin:$HOME/.local/bin` to `PATH`.

## Read first

- `docs/DESIGN_OVERNIGHT_BUGFIXES.md` — Part 2 (Milestone 2) and Decisions D4–D6.
- `proto/shardc.proto` — `ActionResult` (lines 58–66), `WorkerSummary` (lines 178–192), `WorkerRegister` (lines 398–416).
- `src/action_key.rs` — `CANONICAL_SRC_DIR`, `requested_manifest_dir_mount_from_env`, `requested_manifest_dir_mount` (lines 24–40).
- `src/coordinator/validate.rs` — `validate_normalized_env` (lines 841–875), `validate_real_manifest_dir_mount_path`.
- `src/coordinator/state.rs` — all `supports_manifest_dir_mount` sites (lines 520, 1266, 1380–1381, 1485, 1871, 1923, 2602, 3167, 3296–3355, 4492, 4624, 8685–8910).
- `src/worker/bwrap.rs` — `BwrapMountSpec`, `build_bwrap_rustc_command` (lines 18–38, 688–750).
- `src/worker/executor.rs` — `bwrap`/`non-ns` command setup (lines 2054–2195), output collection & `ActionResult` construction (lines 3130–3142, 3306–3318, 3725–3910).
- `src/worker/runner.rs` — `WorkerRegister` construction (lines 2125–2145).
- `src/client/daemon.rs` — `DaemonResponse::TreeBundleWorker`, `ClusterCapabilities`, `ClusterHostSnapshot::best_eligible_worker_speed`, `retry_without_tree_bundles` (lines 642–660, 962–1115, 4446–4480, 6500–6515, 9671–9711).
- `src/client/classify.rs` — `ClassifiedRemote` (lines 43–69), `--remap-path-prefix` handling (lines 767–784, 1186–1220).
- `src/client/env.rs` — `normalize_env_path_value`, `EnvDiscoveryOptions`, `can_use_real_manifest_dir_mount`, `CollectedEnvResult`, `collect_normalized_env_with_options` (lines 945–1182).
- `src/client/rewrite.rs` — `PathMapping`, `replacement_pairs` (lines 7–55).
- `src/client/wrap.rs` — `workspace_relative_src_remap_args`, `finalize_remote_normalized_args` (lines 5164–5235), `wrap_rustc` daemon & direct paths (lines 1850–1960, 2060–2480, 2750–2985, 3040–3160), `try_finalize_remote` (lines 4266–4410), `try_remote_execute` (lines 6585–7100), `materialize_remote_outputs` (lines 7438–7620).
- `src/client/hydrate.rs` — `format_hydration_reason` (lines 80–115).
- `tests/file_macro_parity_e2e.rs` (lines 645–681).

## What it is, and what it is not

- **In scope (Milestone 2):**
  - Zero-dependency bounded-memory ELF32/ELF64 + Unix `ar` `.rodata`/`.data`/`.data.rel.ro` canonical-path leak scanner (`src/path_leak.rs`) supporting ELF extended section numbering, `SHF_COMPRESSED` skipping, and 16 MiB-capped GNU `//` extended filename tables.
  - Proto3 additive fields `ActionResult.{embeds_canonical_src_path, embeds_canonical_out_path}`, `WorkerSummary.supports_workspace_layout = 14`, and `WorkerRegister.supports_workspace_layout = 16`, plumbed across Coordinator scheduling/grouping/auto-install and Daemon capability probing/speed ranking/retry guards.
  - Worker-side `/__shardc__/ws[/<rel>]` sandbox layout (both `bwrap` and `non-ns`) and output `.rodata` scanning (both `/__shardc__/{src,ws,out}` and non-ns `<sandbox_root_str>/{src,ws,out}`).
  - Client universal portable `--remap-path-prefix` for all canonical compiles (Bug #10) and capability-negotiated `/__shardc__/ws[/<rel>]` + relative `input_rs` (Bug #2), with full args/env/`PathMapping` rebuild on reactive retry across both daemon and direct paths.
  - Pipelined-safe (`uses_canonical_path_env_macro` deferral + carried `pipelined_emitted`) client reactive retry/fallback on `embeds_canonical_src_path` (including registry crates via `can_use_real_manifest_dir_mount_any_crate`, Bugs #12 & #8) and `embeds_canonical_out_path` (local fallback, Bug #5), plus human-readable hydration reasons and end-to-end verification tests.
- **Out of scope:**
  - Remote `bwrap` bind-mounting for arbitrary client `OUT_DIR` paths (D5: local fallback on `embeds_canonical_out_path`).
  - Mach-O / PE binary scanning or `lib.rmeta` scanning (Non-Goal).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| D4 | Streaming worker-side ELF/ar `.rodata`/`.data` scan (both `/__shardc__/...` and non-ns `<sandbox_root>/...`) + `ActionResult` flags, paired with universal `--remap-path-prefix` and pipelined-safe reactive retry. |
| D5 | Local fallback (`out_dir_path_baked_in_output`, `disable_shardable_fallback = true`) on `embeds_canonical_out_path` rather than a new `bwrap` `OUT_DIR` mount protocol. |
| D6 | Capability-negotiated (`supports_workspace_layout`) canonical `CARGO_MANIFEST_DIR = /__shardc__/ws[/<rel>]` + relative `input_rs` on both `bwrap` and `non-ns`, bypassing when user passes a source `--remap-path-prefix` or `preserve_manifest_env_paths` is active, and staying conservative (`false`) when `daemon_caps == None`. |

## Versions

No new dependencies. Pure Rust standard library (`std::os::unix::fs::FileExt` for positioned streaming reads).

## Dependency Graph

```text
Wave 1 (parallel):
  Phase 1 (src/path_leak.rs, src/lib.rs)                                ──┐
  Phase 2 (proto + action_key + validate + coord state/service            ├──► Merge
           + daemon caps + mechanical struct literal updates)           ──┘
                                                                          │
Wave 2 (parallel, after Wave 1 merges):                                   ▼
  Phase 3 (worker/bwrap.rs, worker/executor.rs, worker/runner.rs)       ──┐
  Phase 4 (client/classify.rs, client/env.rs, client/rewrite.rs,          ├──► Merge
           client/wrap.rs, tests/file_macro_parity_e2e.rs)              ──┘
                                                                          │
Wave 3 (after Wave 2 merges):                                             ▼
  Phase 5 (client/env.rs, client/wrap.rs, client/hydrate.rs,
           tests/path_leak_and_ws_layout_e2e.rs)
```

- **Wave 1 parallelism:** Phase 1 (`src/path_leak.rs`, `src/lib.rs`) and Phase 2 (`proto/shardc.proto` + coordinator/daemon/mechanical updates) have **zero overlapping files**.
- **Wave 2 parallelism:** Phase 2 keeps `supports_workspace_layout: false` in `src/worker/runner.rs`, and Phase 3 flips it to `true` alongside implementing the worker `/__shardc__/ws` mount + `.rodata` scan. Thus Phase 3 (`src/worker/*`) and Phase 4 (`src/client/*` + `tests/file_macro_parity_e2e.rs`) have **zero overlapping files** and both stay 100% green independently!
- **Wave 3:** Phase 5 wires client leak reaction & full E2E tests covering both `/__shardc__/ws` (live now that Phase 3 flipped `supports_workspace_layout: true`) and `.rodata` leak detection/retry/fallback.

---

## Phase 1: Bounded-Memory Streaming ELF & Unix-`ar` `.rodata`/`.data` Path-Leak Scanner

**Goal:** Implement a pure-Rust, zero-dependency, bounded-memory scanner (`src/path_leak.rs`) that detects canonical source or `OUT_DIR` paths embedded in `.rodata*`, `.data*`, or `.data.rel.ro*` sections of ELF binaries/objects/dylibs and Unix `ar` `.rlib` archives.

**Edit:**
- `src/path_leak.rs` (new)
- `src/lib.rs`

**Contracts:**

```rust
// src/lib.rs
pub mod path_leak;

// src/path_leak.rs
use std::fs::File;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CanonicalPathLeaks {
    pub embeds_src: bool,
    pub embeds_out: bool,
}

impl CanonicalPathLeaks {
    pub fn any(self) -> bool {
        self.embeds_src || self.embeds_out
    }

    pub fn both(self) -> bool {
        self.embeds_src && self.embeds_out
    }

    pub fn merge(&mut self, other: Self) {
        self.embeds_src |= other.embeds_src;
        self.embeds_out |= other.embeds_out;
    }
}

#[derive(Debug, Clone)]
pub struct PathLeakNeedles {
    pub src_needles: Vec<Vec<u8>>,
    pub out_needles: Vec<Vec<u8>>,
}

impl PathLeakNeedles {
    /// Needles for `linux-ns` (`bwrap`) workers:
    /// `src_needles = ["/__shardc__/src", "/__shardc__/ws"]`,
    /// `out_needles = ["/__shardc__/out"]`.
    pub fn canonical_bwrap() -> Self;

    /// Needles for `non-ns` workers (which pass `<sandbox_root_str>/...` in env):
    /// includes BOTH `<sandbox_root_str>/{src,ws,out}` (with trailing `/` stripped;
    /// skipped if the trimmed root is empty) AND `/__shardc__/{src,ws,out}` (deduplicated).
    pub fn for_non_ns_sandbox(sandbox_root_str: &str) -> Self;
}

/// Scans an in-memory ELF binary/object/dylib or Unix `ar` `.rlib` archive for
/// canonical-path needles in allocated `.rodata*` / `.data*` / `.data.rel.ro*` sections.
/// Non-ELF/non-ar bytes or malformed headers safely return `CanonicalPathLeaks::default()`.
pub fn scan_bytes_for_canonical_path_leaks(
    data: &[u8],
    needles: &PathLeakNeedles,
) -> CanonicalPathLeaks;

/// Scans an already-opened regular file (ELF or Unix `ar` `.rlib`) using bounded
/// positioned reads (`FileExt::read_at` / chunked 64 KiB buffer with `max_needle_len - 1`
/// overlap; never loads whole binaries or sections into RAM).
/// Non-ELF/non-ar files, I/O errors, or malformed headers safely return partial/no-leak
/// (`CanonicalPathLeaks`) without failing compilation.
pub fn scan_file_for_canonical_path_leaks(
    file: &File,
    file_len: u64,
    needles: &PathLeakNeedles,
) -> CanonicalPathLeaks;
```

**Steps:**

1. Export `pub mod path_leak;` in `src/lib.rs` (alphabetical order between `jobserver` and `prewarm`).
2. Implement an internal `trait RandomRead { fn len(&self) -> u64; fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> bool; }` implemented for `&[u8]` and `(&File, u64)` (using `std::os::unix::fs::FileExt::read_at` in a loop handling short reads / `Interrupted`, returning `false` on EOF/error). This lets ELF and `ar` parsing share one single implementation for both `scan_bytes_for_canonical_path_leaks` and `scan_file_for_canonical_path_leaks`!
3. Define section constants & caps:
   - `const CHUNK_SIZE: usize = 64 * 1024;` (64 KiB streaming window).
   - `const MAX_SHSTRTAB_BYTES: u64 = 16 * 1024 * 1024;` (16 MiB cap for `.shstrtab`).
   - `const MAX_AR_EXTENDED_NAMES_BYTES: u64 = 16 * 1024 * 1024;` (16 MiB cap for GNU `ar` `//` member).
   - `const MAX_SECTIONS: u64 = 1_000_000;` (defense against malformed huge `e_shnum`/`sh_size`).
   - `const SHT_PROGBITS: u32 = 1;`, `const SHF_ALLOC: u64 = 0x2;`, `const SHF_COMPRESSED: u64 = 0x800;`.
   - `const SHN_XINDEX: u16 = 0xffff;`.
   - `const AR_MAGIC: &[u8; 8] = b"!<arch>\n";`, `const ELF_MAGIC: &[u8; 4] = b"\x7fELF";`.
4. Implement `is_target_data_section_name(name: &[u8]) -> bool`:
   - Matches `name == b".rodata" || name.starts_with(b".rodata.") || name == b".data" || name.starts_with(b".data.")` (note: `.data.rel.ro` and `.data.rel.ro.*` are already covered by `starts_with(b".data.")`).
   - Explicitly does NOT match `.debug_*`, `.comment`, `.strtab`, `.dynstr`, `.shstrtab`, `.text`, `.note*`, or `.rustc`.
5. Implement `scan_elf_range(reader: &dyn RandomRead, base: u64, len: u64, needles: &PathLeakNeedles, out: &mut CanonicalPathLeaks)`:
   - Validate `len >= 16` and `ELF_MAGIC` at `base`.
   - Read `ei_class` (`1` = ELF32, requires `len >= 52`; `2` = ELF64, requires `len >= 64`) and `ei_data` (`1` = LSB little-endian, `2` = MSB big-endian); return on any other value or insufficient length.
   - Parse `e_shoff`, `e_shentsize`, `e_shnum`, `e_shstrndx` according to class & endianness.
   - If `e_shoff == 0`, return. Validate `e_shentsize >= min_shentsize` (`40` for ELF32, `64` for ELF64).
   - Support **ELF extended section numbering**:
     - If `e_shnum == 0` or `e_shstrndx == SHN_XINDEX`, read section header 0 at `base + e_shoff`:
       - If `e_shnum == 0`: `shnum = sh0.sh_size`.
       - If `e_shstrndx == SHN_XINDEX`: `shstrndx = sh0.sh_link as u64`.
   - Bounds-check `shnum > 0 && shnum <= MAX_SECTIONS`, `shstrndx < shnum`, and `e_shoff + shnum * e_shentsize <= len` (checked arithmetic).
   - Read section header `shstrndx` to locate `.shstrtab` (`sh_offset`, `sh_size`); validate `sh_size <= MAX_SHSTRTAB_BYTES` and within `len`, then read `.shstrtab` into a `Vec<u8>`.
   - Iterate section headers `0..shnum` (stopping early when `out.both()`):
     - Require `sh_type == SHT_PROGBITS`, `(sh_flags & SHF_ALLOC) != 0`, `(sh_flags & SHF_COMPRESSED) == 0`, `sh_size > 0`, and `sh_offset + sh_size <= len`.
     - Look up NUL-terminated section name at `sh_name` in `.shstrtab`; require `is_target_data_section_name(name)`.
     - Call `scan_range_streaming(reader, base + sh_offset, sh_size, needles, out)`.
6. Implement `scan_ar_archive(reader: &dyn RandomRead, needles: &PathLeakNeedles, out: &mut CanonicalPathLeaks)`:
   - Verify `AR_MAGIC` at offset `0`.
   - Walk members starting at `offset = 8`:
     - While `offset + 60 <= reader.len() && !out.both()`:
       - Read 60-byte `ar` header; check trailing magic `hdr[58..60] == *b"\x60\n"` (break if malformed).
       - Parse decimal `size` from ASCII-trimmed `hdr[48..58]` (break if invalid or overflows `reader.len()`).
       - `data_start = offset + 60`, `data_end = data_start + size` (checked; break if `> reader.len()`).
       - Resolve member name from `hdr[0..16]`:
         - If `name_field == b"//              "` (GNU extended filename table): if `size <= MAX_AR_EXTENDED_NAMES_BYTES`, read into `ext_names: Vec<u8>`; advance `offset = data_end + (size & 1)` and `continue`.
         - If `name_field == b"/               "` or `name_field.starts_with(b"/SYM64/")` (symbol tables): skip.
         - If `name_field.starts_with(b"/")` followed by decimal offset: look up name in `ext_names` up to `'/'` or `'\n'`.
         - If `name_field.starts_with(b"#1/")` followed by decimal BSD extended name length `n`: cap `n <= 4096`, use `size.checked_sub(n)` (skip/break if out of range), read `n` bytes at `data_start`, trim trailing `\0` padding bytes from the BSD name, and adjust `member_data_start = data_start + n`, `member_data_len = size - n`.
         - Otherwise trim trailing spaces and trailing `'/'`.
       - Skip member if resolved name is `"lib.rmeta"` or ends with `".rmeta"`.
       - Check first 4 bytes at `member_data_start`: if `== ELF_MAGIC`, call `scan_elf_range(reader, member_data_start, member_data_len, needles, out)`.
       - Advance `offset = data_end + (size & 1)` (2-byte alignment).
7. Implement `scan_range_streaming(reader: &dyn RandomRead, start: u64, len: u64, needles: &PathLeakNeedles, out: &mut CanonicalPathLeaks)`:
   - Skip empty needles (`!n.is_empty()`). Compute `max_needle = max len across non-empty needles in needles.src_needles and needles.out_needles`. If `max_needle == 0 || len == 0`, return.
   - `overlap = max_needle - 1`. Allocate single `buf = vec![0u8; overlap + CHUNK_SIZE]`.
   - Maintain `carry = 0usize` and `pos = 0u64`.
   - While `pos < len && !out.both()`:
     - `to_read = (len - pos).min(CHUNK_SIZE as u64) as usize`.
     - If `!reader.read_exact_at(start + pos, &mut buf[carry..carry + to_read])`, break.
     - `window = &buf[..carry + to_read]`.
     - If `!out.embeds_src` and any needle in `needles.src_needles` is a subsequence of `window`: `out.embeds_src = true`.
     - If `!out.embeds_out` and any needle in `needles.out_needles` is a subsequence of `window`: `out.embeds_out = true`.
     - `new_carry = window.len().min(overlap)`; `buf.copy_within(window.len() - new_carry..window.len(), 0)`; `carry = new_carry`; `pos += to_read as u64`.
   - Use a fast helper `contains_subslice(haystack: &[u8], needle: &[u8]) -> bool` (scan using first-byte `iter().position()` or `windows`, e.g., `needle.first()` memchr-style loop over `haystack` to avoid O(N*M) slowdowns on 100 MiB binaries).
8. Top-level dispatcher (`scan_reader`): read up to 8 bytes from offset 0: if `AR_MAGIC`, call `scan_ar_archive`; else if starts with `ELF_MAGIC`, call `scan_elf_range(reader, 0, reader.len(), ...)`; else return default.

**Tests (in `src/path_leak.rs`):**
- `elf64_lsb_detects_src_ws_and_out_in_rodata_and_data_and_ignores_debug_and_comment`: synthetic ELF64 LSB with `.rodata`, `.data.rel.ro`, `.debug_str` (containing `/__shardc__/src` — must NOT trigger), `.comment` (containing `/__shardc__/out` — must NOT trigger), and `SHF_COMPRESSED` `.rodata.z` (must NOT trigger).
- `elf32_msb_detects_leaks`: synthetic ELF32 big-endian binary with `/__shardc__/src` in `.rodata.str1.1`.
- `elf64_extended_section_numbering_works`: synthetic ELF64 with `e_shnum == 0`, `e_shstrndx == 0xffff`, `sh0.sh_size` and `sh0.sh_link` pointing to `.shstrtab` and `.rodata`.
- `unix_ar_rlib_scans_object_members_handles_gnu_extended_names_and_skips_rmeta`: synthetic Unix `ar` archive with `/` symbol table, `//` extended name table, `lib.rmeta` containing `/__shardc__/src` (MUST be skipped!), and an ELF `.o` member with long GNU name containing `/__shardc__/out` in `.rodata` (MUST be detected!).
- `streaming_chunk_boundary_overlap_detects_split_needle_in_file`: writes a synthetic ELF64 whose `.rodata` places `/__shardc__/src` straddling the exact `64 KiB` chunk boundary (e.g., starting at offset `65530` inside `.rodata`), verifies `scan_file_for_canonical_path_leaks` detects `embeds_src == true`.
- `non_ns_needles_match_both_sandbox_root_and_canonical_prefix`: verifies `PathLeakNeedles::for_non_ns_sandbox("/tmp/job123/")` detects `/tmp/job123/src`, `/tmp/job123/ws`, `/tmp/job123/out`, and `/__shardc__/{src,ws,out}`.
- `malformed_and_non_elf_inputs_return_false_without_panicking`: empty, truncated ELF, invalid `e_shoff`, giant `sh_size`, truncated `ar` header, invalid `ar` size, oversized `//` table -> all return `CanonicalPathLeaks::default()`.

**Done when (run on `big-server-vm`):**
- `cargo test --lib path_leak`
- `cargo clippy --all-targets -- -D warnings`

**Commit:** `feat(worker): add bounded-memory ELF and ar .rodata canonical-path leak scanner`

---

## Phase 2: Proto Fields, Mechanical Struct Updates & `supports_workspace_layout` Capability Plumbing

**Goal:** Add `ActionResult.{embeds_canonical_src_path, embeds_canonical_out_path}` and `supports_workspace_layout` proto fields, mechanically update all struct literals, and plumb `supports_workspace_layout` through `action_key`, `validate`, Coordinator scheduling/grouping/auto-install, and Daemon capability/speed/retry paths (keeping `WorkerRegister.supports_workspace_layout = false` until Phase 3 implements worker support).

**Edit:**
- `proto/shardc.proto`
- `src/action_key.rs`
- `src/coordinator/validate.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/client/daemon.rs`
- `src/worker/runner.rs` (mechanical `supports_workspace_layout: false` on `WorkerRegister`)
- Mechanical struct literal updates (`embeds_canonical_src_path: false, embeds_canonical_out_path: false` on `ActionResult`, `supports_workspace_layout: false` on `WorkerSummary` / `WorkerRegister`, `has_workspace_layout_worker: false` on `ClusterCapabilities`):
  - `src/action_cache.rs`
  - `src/client/cargo_cmd.rs`
  - `src/client/wrap.rs`
  - `src/worker/executor.rs`
  - All 35 test files constructing `ActionResult`, `WorkerSummary`, or `WorkerRegister`: `tests/cgroup_memory_and_pids_e2e.rs`, `tests/cpu_budget_and_cgroup_e2e.rs`, `tests/file_macro_parity_e2e.rs`, `tests/hydration_why_e2e.rs`, `tests/m10a_tenant_policies_and_compile_ms_e2e.rs`, `tests/m10b_build_telemetry_e2e.rs`, `tests/m11_prewarm_and_cross_glibc_e2e.rs`, `tests/m12_cranelift_backend_e2e.rs`, `tests/m2b_daemon_cargo_e2e.rs`, `tests/m3_cluster_e2e.rs`, `tests/m4a2_sched_opt_e2e.rs`, `tests/m4a_perf_pipelining_e2e.rs`, `tests/m4b_cross_compile_e2e.rs`, `tests/m5a2_remote_rlib_sharding_e2e.rs`, `tests/m5b_client_assembler_e2e.rs`, `tests/m6a1_tree_bundles_e2e.rs`, `tests/m7b_speed_ranking_and_timings_e2e.rs`, `tests/m7c1_streaming_cas_e2e.rs`, `tests/m7c2_live_upload_relay_e2e.rs`, `tests/m7c3_direct_lan_fetch_e2e.rs`, `tests/m7e1_bitcode_sharding_e2e.rs`, `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`, `tests/m8a_wan_latency_and_prewarm_e2e.rs`, `tests/m8b_binary_action_cache_e2e.rs`, `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`, `tests/m8e_tls_and_auth_e2e.rs`, `tests/m8f_upload_priority_and_bin_exe_e2e.rs`, `tests/m8g_auto_env_discovery_e2e.rs`, `tests/m9a1_multitenant_auth_e2e.rs`, `tests/m9a2_multitenant_storage_isolation_e2e.rs`, `tests/m9b1_worker_sandbox_and_validation_e2e.rs`, `tests/m9b2_bitcode_sandbox_e2e.rs`, `tests/m9d_fair_share_quotas_and_metering_e2e.rs`, `tests/remote_manifest_dir_mount_e2e.rs`, `tests/test_manifest_env_e2e.rs`.

**Contracts:**

```protobuf
// proto/shardc.proto
message ActionResult {
  int32 exit_code = 1;
  bytes stdout = 2;
  bytes stderr = 3;
  repeated OutputFile outputs = 4;
  optional GlibcVersion linked_glibc = 5;
  uint64 orig_compile_ms = 6;
  double orig_worker_speed_score = 7;
  bool embeds_canonical_src_path = 8;
  bool embeds_canonical_out_path = 9;
}

message WorkerSummary {
  // ... fields 1..13 unchanged ...
  bool supports_workspace_layout = 14;
}

message WorkerRegister {
  // ... fields 1..15 unchanged ...
  bool supports_workspace_layout = 16;
}
```

```rust
// src/action_key.rs
pub const CANONICAL_SRC_DIR: &str = "/__shardc__/src";
pub const CANONICAL_WS_DIR: &str = "/__shardc__/ws";

/// Returns the canonical workspace-relative crate subdirectory (`""` for `/__shardc__/ws`,
/// or `"crates/foo"` for `/__shardc__/ws/crates/foo`) when `normalized_env` sets
/// `CARGO_MANIFEST_DIR` to `/__shardc__/ws` or `/__shardc__/ws/<non-empty-rel>`.
pub fn canonical_ws_rel_dir_from_env(env: &[crate::proto::EnvVar]) -> Option<&str> {
    let val = env
        .iter()
        .find(|e| e.key == "CARGO_MANIFEST_DIR")
        .map(|e| e.value.as_str())?;
    if val == CANONICAL_WS_DIR {
        Some("")
    } else {
        val.strip_prefix("/__shardc__/ws/")
            .filter(|rel| !rel.is_empty())
    }
}

pub fn canonical_ws_rel_dir(req: &ExecuteRequest) -> Option<&str> {
    canonical_ws_rel_dir_from_env(&req.normalized_env)
}

/// Updated: returns `None` for `""`, `/__shardc__/src`, `/__shardc__/ws`, and `/__shardc__/ws/...`.
pub fn requested_manifest_dir_mount_from_env(env: &[crate::proto::EnvVar]) -> Option<&str> {
    env.iter()
        .find(|e| e.key == "CARGO_MANIFEST_DIR")
        .map(|e| e.value.as_str())
        .filter(|v| {
            !v.is_empty()
                && *v != CANONICAL_SRC_DIR
                && *v != CANONICAL_WS_DIR
                && !v.starts_with("/__shardc__/ws/")
        })
}
```

```rust
// src/coordinator/validate.rs
/// Validates a canonical workspace manifest dir (`/__shardc__/ws` or `/__shardc__/ws/<rel>`).
/// Rules: UTF-8, len <= 4096, no NUL/CR/LF/control chars, no `..`/`.`/empty segments after
/// `/__shardc__/ws/`, no trailing `/`, and no segment equal to `"__shardc__"`.
pub fn validate_canonical_ws_manifest_dir(value: &str) -> Result<(), String>;
```

```rust
// src/client/daemon.rs
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClusterCapabilities {
    pub has_tree_bundle_worker: bool,
    pub supports_crates_io_fetch: bool,
    pub has_native_linking_worker: bool,
    pub has_sysroot_lld_worker: bool,
    pub min_native_linking_glibc: Option<(u32, u32)>,
    pub has_manifest_dir_mount_worker: bool,
    pub has_workspace_layout_worker: bool,
}

// DaemonResponse::TreeBundleWorker adds:
#[serde(default)]
has_workspace_layout_worker: bool,
```

**Steps:**

1. Update `proto/shardc.proto` with fields `ActionResult.{8, 9}`, `WorkerSummary.14`, `WorkerRegister.16`.
2. Update `src/action_key.rs`: add `CANONICAL_WS_DIR`, `canonical_ws_rel_dir_from_env`, `canonical_ws_rel_dir`, and update `requested_manifest_dir_mount_from_env` so `/__shardc__/ws` and `/__shardc__/ws/...` return `None`.
3. Update `src/coordinator/validate.rs`:
   - Add `pub fn validate_canonical_ws_manifest_dir(value: &str) -> Result<(), String>`:
     - Reject if `value.len() > 4096` or contains any ASCII control char (`c.is_ascii_control()`).
     - If `value == CANONICAL_WS_DIR`, return `Ok(())`.
     - Else require `let Some(rel) = value.strip_prefix("/__shardc__/ws/")` with `!rel.is_empty()` and `!rel.ends_with('/')`.
     - For every `seg` in `rel.split('/')`: reject if `seg.is_empty() || seg == "." || seg == ".." || seg == "__shardc__" || seg.contains('\\')`.
     - Return `Ok(())`.
   - In `validate_normalized_env` (line 869):
     ```rust
     if !value.is_empty() && value != crate::action_key::CANONICAL_SRC_DIR {
         if value == crate::action_key::CANONICAL_WS_DIR
             || value.starts_with("/__shardc__/ws/")
         {
             validate_canonical_ws_manifest_dir(value)?;
         } else {
             validate_real_manifest_dir_mount_path(value)?;
         }
     }
     ```
4. Plumb `supports_workspace_layout` in `src/coordinator/state.rs` (mirroring every `supports_manifest_dir_mount` site, EXCEPT `supports_workspace_layout` is **NOT** clamped to `linux-ns` because both `bwrap` and `non-ns` workers support it!):
   - Add `supports_workspace_layout: bool` to internal `WorkerSessionEntry` struct (line 520) and `requires_workspace_layout: bool` to `QueuedWaiter` (line 737, alongside `requires_manifest_dir_mount` at line 749).
   - In `register_worker_for_principal` (line 1380): store `supports_workspace_layout: reg.supports_workspace_layout` (do NOT clamp to `SANDBOX_MODE_LINUX_NS`).
   - In `insert_queue_waiter_locked` (lines 1266, 1295), `try_assign_bitcode_job_with_access` (line 2602), `worker_matches_spec` (line 4492), `matches_requirements` (line 4624), and `waiter_matches_worker` (line 4672): compute `let requires_workspace_layout = canonical_ws_rel_dir(req).is_some();`, store it on `QueuedWaiter`, and enforce `if requires_workspace_layout && !worker.supports_workspace_layout { return false; }`.
   - In `try_assign_job_with_access` (`auto_install_targets`, lines 1871, 1923): compute `requires_workspace_layout` and skip workers where `requires_workspace_layout && !w.supports_workspace_layout`.
   - In `cluster_status_filtered` (line 3167): populate `supports_workspace_layout: w.supports_workspace_layout`.
   - In `cluster_status_for_principal` (lines 3296–3355): include `w.supports_workspace_layout` in `GroupKey` and propagate into the grouped `WorkerSummary`.
5. Plumb `has_workspace_layout_worker` in `src/client/daemon.rs`:
   - Add `pub has_workspace_layout_worker: bool` to `ClusterCapabilities` and `#[serde(default)] has_workspace_layout_worker: bool` to `DaemonResponse::TreeBundleWorker`.
   - In `ClusterCapabilities::from_status` (around line 990): set `has_workspace_layout_worker: status.workers.iter().any(|w| w.supports_workspace_layout)`.
   - In `ClusterHostSnapshot::best_eligible_worker_speed` (lines 1072–1115): compute `let requires_workspace_layout = crate::action_key::canonical_ws_rel_dir(req).is_some();` and skip workers where `requires_workspace_layout && !w.supports_workspace_layout`.
   - In `DaemonRequest::HasTreeBundleWorker` handler and `DaemonClient::cluster_capabilities` (lines 9671–9711): propagate `has_workspace_layout_worker` (`false` when `probe_unavailable == true`).
   - In `retry_without_tree_bundles` guard (line 6505): add `&& crate::action_key::canonical_ws_rel_dir(&req).is_none()` alongside `requested_manifest_dir_mount(&req).is_none()`.
6. Update `src/worker/runner.rs` (line 2136): set `supports_workspace_layout: false` for now (Phase 3 flips this to `true` once worker `/__shardc__/ws` layout is implemented).
7. Mechanically update all remaining `ActionResult`, `WorkerSummary`, `WorkerRegister`, and `ClusterCapabilities` struct literals across `src/` and `tests/` (`embeds_canonical_src_path: false, embeds_canonical_out_path: false`, `supports_workspace_layout: false`, `has_workspace_layout_worker: false` — or `..Default::default()` where appropriate in tests).

**Tests:**
- Unit tests in `src/action_key.rs`:
  - `canonical_ws_rel_dir_and_requested_manifest_dir_mount_matrix`: verifies `""`, `/__shardc__/src`, `/__shardc__/ws`, `/__shardc__/ws/crates/foo`, malformed `/__shardc__/ws/`, and real path `/home/u/ws`.
- Unit tests in `src/coordinator/validate.rs`:
  - `validate_canonical_ws_manifest_dir_accepts_valid_and_rejects_traversal_and_malformed`: tests `/__shardc__/ws`, `/__shardc__/ws/testing`, `/__shardc__/ws/crates/foo`, and rejects `/__shardc__/ws/`, `/__shardc__/ws/..`, `/__shardc__/ws/a/../b`, `/__shardc__/ws/./a`, `/__shardc__/ws/a//b`, `/__shardc__/ws/__shardc__/a`, control chars, len > 4096.
- Unit tests in `src/coordinator/state.rs`:
  - `register_and_schedule_respect_supports_workspace_layout_across_non_ns_and_grouping`: verifies non-ns worker keeps `supports_workspace_layout: true` (not clamped), `worker_matches_spec` / `auto_install_targets` skip workers with `supports_workspace_layout: false` when `CARGO_MANIFEST_DIR = /__shardc__/ws/sub`, and `cluster_status_for_principal` keeps workers differing only by `supports_workspace_layout` distinct.
- Unit tests in `src/client/daemon.rs`:
  - `cluster_capabilities_and_best_speed_respect_supports_workspace_layout`: verifies `ClusterCapabilities::from_status` and `best_eligible_worker_speed` filter by `supports_workspace_layout`.

**Done when (run on `big-server-vm`):**
- `cargo test --lib action_key`
- `cargo test --lib coordinator::validate`
- `cargo test --lib coordinator::state::tests::register_and_schedule_respect_supports_workspace_layout`
- `cargo test --lib client::daemon::tests::cluster_capabilities`
- `cargo clippy --all-targets -- -D warnings` (confirms ALL 46 files including every integration test compile cleanly!)

**Commit:** `feat(proto,coord,daemon): add ActionResult path-leak flags and supports_workspace_layout capability`

---

## Phase 3: Worker `/__shardc__/ws[/<rel>]` Sandbox Layout (`bwrap` + `non-ns`) & Output `.rodata` Scanning

**Goal:** Materialize `/__shardc__/ws[/<rel>]` with `cwd = /__shardc__/ws` in both `bwrap` and `non-ns` workers, advertise `supports_workspace_layout: true`, and scan compiled outputs for leaked canonical source/`OUT_DIR` paths in `.rodata*`/`.data*` sections.

**Edit:**
- `src/worker/bwrap.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`

**Contracts:**

```rust
// src/worker/bwrap.rs
pub struct BwrapMountSpec<'a> {
    // ... existing fields ...
    pub real_manifest_dir_mount: Option<&'a str>,
    /// Optional workspace-relative subdirectory (`""` for `/__shardc__/ws`,
    /// or `"crates/foo"` for `/__shardc__/ws/crates/foo`). When `Some(rel)`,
    /// bwrap mounts `<job_dir>/src` RO at `/__shardc__/ws[/<rel>]` (in addition
    /// to `/__shardc__/src`); the caller sets `in_sandbox_cwd = "/__shardc__/ws"`
    /// for `--chdir`.
    pub canonical_ws_rel_dir: Option<&'a str>,
    // ...
}
```

```rust
// src/worker/executor.rs — helper for non-ns workspace layout
/// Prepares `<job_dir>/ws[/<rel>]` for non-ns workers when `canonical_ws_rel_dir` is `Some(rel)`:
/// - `rel == ""`: renames `<job_dir>/src` -> `<job_dir>/ws` and symlinks `<job_dir>/src -> ws`
///   (so `<job_dir>/ws` is a real directory and `getcwd() == CARGO_MANIFEST_DIR == <job_dir>/ws`).
/// - `rel == "a/b"` (`k` segments): creates `<job_dir>/ws/a` real directories and symlinks
///   `<job_dir>/ws/a/b -> ../../src` (`"../" * k + "src"`).
/// Returns `<job_dir>/ws` as the child working directory.
fn setup_non_ns_workspace_layout(job_dir: &Path, rel: &str) -> anyhow::Result<PathBuf>;
```

**Steps:**

1. **Update `src/worker/bwrap.rs`:**
   - Add `pub canonical_ws_rel_dir: Option<&'a str>` to `BwrapMountSpec<'a>` (and update any test `BwrapMountSpec` literals in `src/worker/bwrap.rs` with `canonical_ws_rel_dir: None`).
   - In `build_bwrap_rustc_command` (right after lines 689–698 where `src`/`out`/`deps` are mounted, before `--chdir`):
     - If `let Some(ws_rel) = spec.canonical_ws_rel_dir`:
       - Compute `ws_dest = if ws_rel.is_empty() { format!("{CANONICAL_PREFIX}/ws") } else { format!("{CANONICAL_PREFIX}/ws/{ws_rel}") }`.
       - Validate via `crate::coordinator::validate::validate_canonical_ws_manifest_dir(&ws_dest)`.
       - If `!ws_rel.is_empty()`, push `--dir` `format!("{CANONICAL_PREFIX}/ws")` so `/__shardc__/ws` always exists as a directory before `--ro-bind` creates nested parents.
       - Push `--ro-bind`, `spec.job_dir.join("src")`, `ws_dest`.
2. **Update `src/worker/executor.rs`:**
   - Right after `real_manifest_dir_mount` (line 2055):
     - Compute `let canonical_ws_rel_dir = crate::action_key::canonical_ws_rel_dir_from_env(&ctx.normalized_env);`.
     - Reject invalid combination defensively: if `real_manifest_dir_mount.is_some() && canonical_ws_rel_dir.is_some()` (impossible since `requested_manifest_dir_mount_from_env` excludes `/__shardc__/ws`), handle cleanly.
   - **In `bwrap` branch (lines 2139–2161):**
     - `let in_sandbox_cwd = if canonical_ws_rel_dir.is_some() { format!("{CANONICAL_PREFIX}/ws") } else { format!("{CANONICAL_PREFIX}/src") };`
     - Pass `canonical_ws_rel_dir` in `BwrapMountSpec`.
   - **In `non-ns` branch (lines 2170–2182):**
     - Implement `setup_non_ns_workspace_layout(job_dir, rel)`:
       - Validate `ws_dest` via `validate_canonical_ws_manifest_dir`.
       - If `rel.is_empty()`: `std::fs::rename(job_dir.join("src"), job_dir.join("ws"))?` and `std::os::unix::fs::symlink("ws", job_dir.join("src"))?`.
       - Else: `let segments: Vec<&str> = rel.split('/').collect(); let k = segments.len(); let link_path = job_dir.join("ws").join(rel); std::fs::create_dir_all(link_path.parent().unwrap())?; let target = format!("{}src", "../".repeat(k)); std::os::unix::fs::symlink(&target, &link_path)?;`.
       - Return `Ok(job_dir.join("ws"))`.
     - If `let Some(ws_rel) = canonical_ws_rel_dir`, run `setup_non_ns_workspace_layout(&ctx.sandbox.job_dir, ws_rel)` (on error return `ExecutionOutcome::ExecutionError`) and set `cmd.current_dir(&ws_dir)` instead of `&ctx.sandbox.src_dir`.
   - **Output `.rodata`/`.data` canonical-path leak scanning (lines 3700–3909):**
     - Only scan when `real_manifest_dir_mount.is_none()` OR `ctx.normalized_env` has `OUT_DIR` (actually simpler and always accurate: compute `leak_needles` once before the output loop:
       - If `is_linux_ns`: `crate::path_leak::PathLeakNeedles::canonical_bwrap()`
       - Else: `crate::path_leak::PathLeakNeedles::for_non_ns_sandbox(sandbox_root_str)`
       - Note: when `real_manifest_dir_mount.is_some()`, `CARGO_MANIFEST_DIR` is the real client path (NOT `/__shardc__/src`), while `OUT_DIR` is still `/__shardc__/out` — scanning with `leak_needles` still detects any baked `OUT_DIR` and won't false-positive on `CARGO_MANIFEST_DIR`!).
     - Track `let mut path_leaks = crate::path_leak::CanonicalPathLeaks::default();` across the output loop.
     - Determine `let should_scan_leak = !is_depfile && !rel_path.ends_with(".rmeta") && !path_leaks.both();`.
     - Inside the existing `tokio::task::spawn_blocking` closure that opens/reads each emit file:
       - For `CollectedEmitFile::Large`: after `hash_opened_file_streaming(&mut file)`, if `should_scan_leak`, call `crate::path_leak::scan_file_for_canonical_path_leaks(&file, actual_size, &needles_c)` and return `leaks` alongside `CollectedEmitFile::Large`.
       - For `CollectedEmitFile::Small`: after reading `data`, if `should_scan_leak`, call `crate::path_leak::scan_bytes_for_canonical_path_leaks(&data, &needles_c)` and return `leaks` alongside `CollectedEmitFile::Small`.
     - Merge `path_leaks.merge(file_leaks)` on each collected output.
     - Populate the success `ActionResult` (line 3895):
       ```rust
       embeds_canonical_src_path: path_leaks.embeds_src,
       embeds_canonical_out_path: path_leaks.embeds_out,
       ```
       (Non-zero exit `ActionResult`s at lines 3131 and 3307 keep `false, false`.)
3. **Update `src/worker/runner.rs` (line 2136):**
   - Flip `supports_workspace_layout: true` on `WorkerRegister` (for both `linux-ns` and `non-ns` workers).

**Tests:**
- Unit tests in `src/worker/bwrap.rs`:
  - `bwrap_command_mounts_canonical_ws_root_and_member_and_sets_chdir`: passes `in_sandbox_cwd: "/__shardc__/ws"` and verifies `canonical_ws_rel_dir = Some("")` emits `--ro-bind <job>/src /__shardc__/ws` + `--chdir /__shardc__/ws`, and `Some("crates/foo")` emits `--dir /__shardc__/ws`, `--ro-bind <job>/src /__shardc__/ws/crates/foo`, `--chdir /__shardc__/ws`.
- Unit tests in `src/worker/executor.rs`:
  - `setup_non_ns_workspace_layout_root_and_nested_member`: verifies `rel == ""` produces real dir `ws/` + symlink `src -> ws`, and `rel == "a/b"` produces symlink `ws/a/b -> ../../src` resolving to `src/`.
  - `executor_real_rustc_sets_embeds_canonical_src_and_out_path_flags_and_ws_layout`: runs real `rustc` via `LocalProcessExecutor` (both `non-ns` and `bwrap` if available) on:
    1. A crate using `pub fn s() -> &'static str { env!("CARGO_MANIFEST_DIR") }` -> asserts `embeds_canonical_src_path == true && !embeds_canonical_out_path`.
    2. A crate using `pub fn o() -> &'static str { env!("OUT_DIR") }` -> asserts `embeds_canonical_out_path == true && !embeds_canonical_src_path`.
    3. A crate using `include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data.txt"))` with `--remap-path-prefix /__shardc__/src=crate` -> asserts `!embeds_canonical_src_path && !embeds_canonical_out_path`!
    4. A workspace-member crate compiled with `CARGO_MANIFEST_DIR=/__shardc__/ws/testing` and relative `testing/src/lib.rs` -> asserts `exit_code == 0` and `.d` contains `testing/src/lib.rs`!

**Done when (run on `big-server-vm`):**
- `cargo test --lib worker::bwrap`
- `cargo test --lib worker::executor::tests::setup_non_ns_workspace_layout`
- `cargo test --lib worker::executor::tests::executor_real_rustc_sets_embeds`
- `cargo test --test m9b1_worker_sandbox_and_validation_e2e --test remote_manifest_dir_mount_e2e`
- `cargo clippy --all-targets -- -D warnings`

**Commit:** `feat(worker): support /__shardc__/ws layout and scan outputs for canonical path leaks`

---

## Phase 4: Client Universal `--remap-path-prefix` & `/__shardc__/ws[/<rel>]` Layout (Bugs #2 & #10)

**Goal:** Pass deterministic portable `--remap-path-prefix` flags on every canonical remote compile (fixing Bug #10 `pathfinding`) and opt into capability-negotiated `/__shardc__/ws[/<rel>]` + relative `input_rs` for workspace crates (fixing Bug #2 `askama`), with full args/env/`PathMapping` reconstruction on reactive retry across both daemon and direct paths.

**Edit:**
- `src/client/classify.rs`
- `src/client/env.rs`
- `src/client/rewrite.rs`
- `src/client/wrap.rs`
- `tests/file_macro_parity_e2e.rs`

**Contracts:**

```rust
// src/client/classify.rs
pub struct ClassifiedRemote {
    // ... existing fields ...
    /// True iff user supplied a `--remap-path-prefix` whose source matched `manifest_dir`.
    pub has_user_src_remap: bool,
}

// src/client/env.rs
#[derive(Debug, Default)]
pub struct EnvDiscoveryOptions<'a> {
    pub input_rs: Option<&'a Path>,
    pub direct_extern_crates: &'a [&'a str],
    pub learned_keys: &'a [String],
    pub auto_discovery: bool,
    pub preserve_manifest_env_paths: bool,
    /// Canonical prefix for `CARGO_MANIFEST_DIR`/`CARGO_MANIFEST_PATH` when
    /// `!preserve_manifest_env_paths` (defaults to `"/__shardc__/src"` when `None`).
    pub canonical_manifest_dir: Option<&'a str>,
}

// src/client/rewrite.rs
#[derive(Debug, Clone)]
pub struct PathMapping {
    pub src_root: PathBuf,
    pub out_dir_root: Option<PathBuf>,
    pub emit_root: PathBuf,
    pub dep_dirs: Vec<(usize, PathBuf)>,
    pub native_dirs: Vec<(usize, PathBuf)>,
    /// Optional canonical workspace manifest dir (e.g. `"/__shardc__/ws"` or
    /// `"/__shardc__/ws/testing"`), mapped back to `src_root`.
    pub canonical_manifest_dir: Option<String>,
    /// Optional client workspace root (`cwd`) for `"/__shardc__/ws"` when
    /// `canonical_manifest_dir` is a member path `"/__shardc__/ws/<rel>"`.
    pub canonical_ws_root: Option<PathBuf>,
}
```

```rust
// src/client/wrap.rs — universal remap & workspace layout helpers

/// Returns validated workspace-relative directory (`""` for workspace root, `"testing"` for
/// `<cwd>/testing`) when `manifest_dir` is present, `input_rs_is_relative == true`, and
/// `client_src_root` is under `cwd` with safe UTF-8 segments (rejecting `=`, `\`, any
/// ASCII control char `c.is_ascii_control()`, `..`, or `"__shardc__"`), AND the resulting
/// `/__shardc__/ws[/<rel>]` path passes `crate::coordinator::validate::validate_canonical_ws_manifest_dir`.
fn workspace_relative_subdir(
    manifest_dir: Option<&Path>,
    input_rs_is_relative: bool,
    client_src_root: &Path,
    cwd: &Path,
) -> Option<String>;

/// Computes the deterministic, cross-user-cacheable `--remap-path-prefix` args to prepend
/// BEFORE user `--remap-path-prefix` flags on every remote compile:
/// - `use_ws_layout == true`: `["--remap-path-prefix", "/__shardc__/ws="]`
/// - else if `manifest_dir.is_some() && input_rs_is_relative`:
///     `["--remap-path-prefix", "/__shardc__/src=<rel>"]` (where `<rel>` is from
///     `workspace_relative_subdir`, falling back to `""` if outside `cwd` or unsafe)
/// - else if `manifest_dir.is_some() && is_workspace_crate` (absolute local path dep, e.g. trybuild):
///     `["--remap-path-prefix", "/__shardc__/src="]`
/// - else if `manifest_dir.is_some() && !is_workspace_crate` (crates.io / git registry dep):
///     `["--remap-path-prefix", "/__shardc__/src=<sanitized_dir_name>"]`
///     (using `lexical_normalize(mdir).file_name()`, falling back to `"crate"` if empty or containing
///     `=`, `/`, `\`, control chars, or `"__shardc__"`)
/// - else (`manifest_dir.is_none()`, raw non-Cargo `rustc`):
///     `["--remap-path-prefix", "/__shardc__/src="]`
/// Plus, whenever `has_canonical_out_dir == true`:
/// - `["--remap-path-prefix", "/__shardc__/out=out"]`.
fn portable_canonical_remap_args(
    manifest_dir: Option<&Path>,
    input_rs_is_relative: bool,
    is_workspace_crate: bool,
    client_src_root: &Path,
    cwd: &Path,
    use_ws_layout: bool,
    has_canonical_out_dir: bool,
) -> Vec<String>;

/// Builds remote `normalized_args` in the required index order:
/// 1. Rewrite `input_rs_arg_idx` to:
///    - If `ws_layout_rel == Some("")`: `rel_rs_canonical.to_string()`
///    - If `ws_layout_rel == Some(rel)` (non-empty): `format!("{rel}/{rel_rs_canonical}")`
///    - If `ws_layout_rel == None`: `format!("{CANONICAL_PREFIX}/src/{rel_rs_canonical}")`
/// 2. Prepend `remap_args` at index `0` (before user `--remap-path-prefix` flags).
/// 3. Splice `extra_dep_args` before `--` (or at `0`).
fn finalize_remote_normalized_args(
    mut normalized_args: Vec<String>,
    input_rs_arg_idx: usize,
    rel_rs_canonical: &str,
    ws_layout_rel: Option<&str>,
    remap_args: &[String],
    extra_dep_args: &[String],
) -> Vec<String>;
```

**Steps:**

1. **`src/client/classify.rs`:**
   - Add `pub has_user_src_remap: bool` to `ClassifiedRemote`.
   - In `classify_rustc_args`: track `let mut has_user_src_remap = false;` and at lines 1199–1207 set `if normalized_args.len() > before_len { has_user_src_remap = true; }` after `push_remap_for_root(..., &format!("{CANONICAL_PREFIX}/src"))`. Populate all 4 `ClassifiedRemote { ... }` sites in `classify.rs` (and 3 in `wrap.rs` tests).
2. **`src/client/env.rs`:**
   - Add `pub canonical_manifest_dir: Option<&'a str>` to `EnvDiscoveryOptions<'a>` (also add `canonical_manifest_dir: None` to the two non-`..Default::default()` test literals in `src/client/env.rs:1725, 1761`).
   - Update `normalize_env_path_value(val, out_dir_norm, manifest_dir_norm, canonical_manifest_dir)` to use `let canon_src = canonical_manifest_dir.unwrap_or(crate::action_key::CANONICAL_SRC_DIR);` instead of hardcoded `format!("{CANONICAL_PREFIX}/src")`.
   - Pass `options.canonical_manifest_dir` into `normalize_env_path_value` at line 1162.
3. **`src/client/rewrite.rs`:**
   - Add `pub canonical_manifest_dir: Option<String>` and `pub canonical_ws_root: Option<PathBuf>` to `PathMapping`.
   - In `PathMapping::replacement_pairs`:
     - If `let Some(canon_mdir) = &self.canonical_manifest_dir` and `canon_mdir != "/__shardc__/src"`, push `(canon_mdir.as_bytes().to_vec(), self.src_root.as_os_str().as_encoded_bytes().to_vec())`.
     - If `let Some(ws_root) = &self.canonical_ws_root` and `self.canonical_manifest_dir.as_deref() != Some("/__shardc__/ws")`, push `(b"/__shardc__/ws".to_vec(), ws_root.as_os_str().as_encoded_bytes().to_vec())`.
     - Existing `pairs.sort_by_key(|a| std::cmp::Reverse(a.0.len()))` ensures `/__shardc__/ws/testing` matches before `/__shardc__/ws`!
   - In `rewrite_dep_info_and_verify_env` (`escaped_pairs` at lines 372–375): escape both key and value via `(escape_makefile_spaces(k), escape_makefile_spaces(v))` so `canonical_manifest_dir` matches directly even if a workspace member path contains spaces.
   - Update `sample_mapping()` in `src/client/rewrite.rs` tests with `canonical_manifest_dir: None, canonical_ws_root: None`.
4. **`src/client/wrap.rs` — unified workspace layout & universal remapping on BOTH daemon and direct paths:**
   - Replace `workspace_relative_src_remap_args` with `workspace_relative_subdir` (enforcing `!s.contains(['=', '\\']) && !s.chars().any(|c| c.is_ascii_control()) && !s.contains("__shardc__")` plus `crate::coordinator::validate::validate_canonical_ws_manifest_dir(&ws_dest).is_ok()`) + `portable_canonical_remap_args`, and update `finalize_remote_normalized_args` as contracted above.
   - Reuse the existing `is_workspace_crate` binding already computed at `src/client/wrap.rs:1472` (also replacing redundant `detect_is_workspace_crate` calls at lines 2309 and 3123 for `ExecuteRequest.is_workspace_crate`).
   - Define local helpers:
     ```rust
     let active_ws_rel_for = |client_src_root: &Path,
                              preserve_manifest: bool,
                              has_ws_worker: bool|
      -> Option<String> {
         if preserve_manifest || !has_ws_worker || classified.has_user_src_remap || !is_workspace_crate {
             return None;
         }
         workspace_relative_subdir(manifest_dir, classified.input_rs_is_relative, client_src_root, cwd)
     };
     ```
     and `canonical_manifest_dir_for_ws_rel(ws_rel: Option<&str>) -> Option<String>`:
     - `Some("")` -> `Some("/__shardc__/ws".to_string())`
     - `Some(rel)` -> `Some(format!("/__shardc__/ws/{rel}"))`
     - `None` -> `None` (defaults to `"/__shardc__/src"`).
   - **Daemon path (`wrap_rustc`):**
     - `let daemon_has_ws_layout_worker = daemon_caps.is_some_and(|c| c.has_workspace_layout_worker);` (conservative `false` when `daemon_caps == None`!).
     - Compute `initial_ws_rel = if daemon.is_some() { active_ws_rel_for(manifest_dir.unwrap_or(cwd), preserve_manifest_env_paths, daemon_has_ws_layout_worker) } else { None };` and pass `canonical_manifest_dir: canonical_manifest_dir_for_ws_rel(initial_ws_rel.as_deref()).as_deref()` when collecting initial `normalized_env` at line 2079. Inside `for bundle_attempt in 0..2`, compute `let mut ws_rel = active_ws_rel_for(&collected.client_src_root, preserve_manifest_env_paths, daemon_has_ws_layout_worker);` — if `ws_rel != initial_ws_rel`, re-collect `normalized_env` with `canonical_manifest_dir: canonical_manifest_dir_for_ws_rel(ws_rel.as_deref()).as_deref()`.
     - Build `normalized_args` via `finalize_remote_normalized_args(base_normalized_args.clone(), classified.input_rs_arg_idx, &collected.rel_rs_canonical, ws_rel.as_deref(), &portable_canonical_remap_args(manifest_dir, classified.input_rs_is_relative, is_workspace_crate, &collected.client_src_root, cwd, ws_rel.is_some(), out_dir_env.is_some()), &extra_dep_args)`.
     - Build `let mut mapping = PathMapping { ..., canonical_manifest_dir: canonical_manifest_dir_for_ws_rel(ws_rel.as_deref()), canonical_ws_root: ws_rel.as_ref().map(|_| lexical_normalize(cwd)) };` (note: `collected.client_src_root` is moved into `mapping.src_root`, so reactive rebuilds inside `'reactive: loop` read `&mapping.src_root`).
     - **Reactive retry rebuild (daemon path, lines 2816–2840):** when transitioning `preserve_manifest_env_paths = true`, ALSO set `ws_rel = None;`, rebuild `req.normalized_args` (using `&mapping.src_root`, `ws_layout_rel = None`, `use_ws_layout = false`, restoring `/__shardc__/src/<rel_rs_canonical>` + `--remap-path-prefix /__shardc__/src=<rel>`), rebuild `req.normalized_env` (with `canonical_manifest_dir: None`, `preserve_manifest_env_paths: true`), and update `mapping.canonical_manifest_dir = None; mapping.canonical_ws_root = None;`!
     - Also pass `canonical_manifest_dir: canonical_manifest_dir_for_ws_rel(ws_rel.as_deref()).as_deref()` when re-collecting `normalized_env` on missing-env reactive retry (line 2889) so `/__shardc__/ws[/<rel>]` is preserved on env-discovery retries (and stays `None` after `ws_rel` was reset to `None`).
     - Extend the stale cluster-status `"no eligible"` invalidation check (lines 2984–2992) from `if preserve_manifest_env_paths` to `if preserve_manifest_env_paths || ws_rel.is_some()`.
   - **Direct (non-daemon) path (`wrap_rustc` lines 3055–3160 & `try_remote_execute` lines 6585–7070):**
     - Pass `base_normalized_args`, `input_rs_arg_idx`, `rel_rs_canonical`, `extra_dep_args`, `input_rs_is_relative`, `is_workspace_crate`, `has_user_src_remap` inside `DirectManifestEnvCtx` AND `&mut PathMapping` into `try_remote_execute` (reading `&mapping.src_root` as `client_src_root`)!
     - In `try_remote_execute`: query `GetClusterStatus` whenever `is_remote_link || manifest_env_ctx.real_manifest_mount_eligible || manifest_env_ctx.proactive_manifest_env_key.is_some() || (!manifest_env_ctx.has_user_src_remap && manifest_env_ctx.is_workspace_crate && manifest_env_ctx.input_rs_is_relative)`.
     - Right after resolving `caps` and `preserve_manifest_env_paths` in `try_remote_execute`, compute `ws_rel` (using `caps.has_workspace_layout_worker`) and finalize `req.normalized_env`, `req.normalized_args`, and `*mapping` via one shared helper `apply_direct_layout_and_env(...)` — and reuse that EXACT same helper on BOTH direct reactive retry sites (ActionCache hit line 6896 and Execute line 7035) when `preserve_manifest_env_paths` flips to `true`!
   - **Client-assembler sharding (`try_client_assembler_sharding`, lines 5506–5630):** leave `normalized_args` and `remap_overrides` **unchanged** (worker pushes `remap_overrides` before `normalized_args`, so adding `portable_canonical_remap_args` would override `remap_overrides` and break shard0 parity); only add mechanical `canonical_manifest_dir: None` on `EnvDiscoveryOptions` (line 5562) and `canonical_manifest_dir: None, canonical_ws_root: None` on `PathMapping` (line 5622).
   - **Mechanical test struct-literal updates in `src/client/wrap.rs`:** add `canonical_manifest_dir: None, canonical_ws_root: None` to the 9 test `PathMapping` literals (lines 7962, 8426, 9784, 10101, 10153, 10224, 11042, 11226, 11517).
5. **Update existing tests:**
   - Update unit tests in `src/client/wrap.rs` (lines 11820–12010) for `portable_canonical_remap_args` and `finalize_remote_normalized_args` (testing workspace ws-layout, legacy workspace, absolute path-dep, registry crate sanitized name + unsafe fallback `"crate"`, raw non-Cargo `rustc`, `OUT_DIR` remap, and relative `input_rs` rewriting).
   - Update `tests/file_macro_parity_e2e.rs:669–678` (`remote_direct_no_daemon_path_also_remaps_workspace_and_not_external`): because `ext_dir` is a plain `TempDir` (`detect_is_workspace_crate == true`, local absolute path dependency like `trybuild`), assert `assert_eq!(ext_file_str, "src/lib.rs")` (and `!ext_file_str.contains("/__shardc__/")` and `!ext_file_str.contains(&*ext_dir.path().to_string_lossy())`); also add a simulated registry subcase (`<tmp>/registry/src/index.crates.io-test/reg_lib-0.1.0` with `.cargo-ok`, so `detect_is_workspace_crate == false`) asserting `file!() == "reg_lib-0.1.0/src/lib.rs"`!

**Tests:**
- Unit tests in `src/client/classify.rs`: verify `has_user_src_remap` is `true` when `--remap-path-prefix <ws>=/custom` is passed and `false` otherwise.
- Unit tests in `src/client/env.rs`: verify `EnvDiscoveryOptions::canonical_manifest_dir = Some("/__shardc__/ws/testing")` normalizes `CARGO_MANIFEST_DIR` to `/__shardc__/ws/testing` and `CARGO_MANIFEST_PATH` to `/__shardc__/ws/testing/Cargo.toml`.
- Unit tests in `src/client/rewrite.rs`: verify `PathMapping` with `canonical_manifest_dir = Some("/__shardc__/ws/testing")` and `canonical_ws_root = Some("/home/u/ws")` rewrites `/__shardc__/ws/testing/Cargo.toml` -> `/home/u/ws/testing/Cargo.toml` and `/__shardc__/ws/foo` -> `/home/u/ws/foo`.
- Unit tests in `src/client/wrap.rs`: `portable_canonical_remap_args_matrix` + `finalize_remote_normalized_args_ws_layout_and_legacy`.
- Updated `tests/file_macro_parity_e2e.rs` (all tests pass, including user `--remap-path-prefix` override test at line 492!).

**Done when (run on `big-server-vm`):**
- `cargo test --lib client::classify`
- `cargo test --lib client::env`
- `cargo test --lib client::rewrite`
- `cargo test --lib client::wrap::tests::portable_canonical_remap`
- `cargo test --lib client::wrap::tests::finalize_remote_normalized_args`
- `cargo test --test file_macro_parity_e2e --test remote_manifest_dir_mount_e2e --test test_manifest_env_e2e`
- `cargo clippy --all-targets -- -D warnings`

**Commit:** `feat(client): add universal portable --remap-path-prefix and /__shardc__/ws layout`

---

## Phase 5: Client `.rodata` Leak Reaction, Pipelined SVH Safety, Hydration Reasons & Full M2 E2E Suite (Bugs #12, #8, #5, #2, #10)

**Goal:** Wire client-side reactive retry/fallback on `ActionResult.{embeds_canonical_src_path, embeds_canonical_out_path}` (for both workspace and registry crates, on daemon and direct paths, with pipelined `.rmeta` SVH race prevention), add human-readable hydration reasons, and verify all 5 Milestone 2 bugs end-to-end against real `rustc` and `cargo`.

**Edit:**
- `src/client/env.rs`
- `src/client/wrap.rs`
- `src/client/hydrate.rs`
- `tests/path_leak_and_ws_layout_e2e.rs` (new)

**Contracts:**

```rust
// src/client/env.rs

/// Path-safe real `CARGO_MANIFEST_DIR` bind-mount check for ANY crate (including
/// crates.io / git registry crates like `openssl-src`), used ONLY for daemon
/// `learned_manifest_env` and reactive `embeds_canonical_src_path` retry — NOT for
/// proactive `.rs` scanning or `reject_manifest_path_env_dep`.
pub fn can_use_real_manifest_dir_mount_any_crate(
    manifest_dir: Option<&Path>,
    client_env: &HashMap<String, String>,
) -> bool;

// Existing workspace-only helper delegates to `detect_is_workspace_crate && can_use_real_manifest_dir_mount_any_crate`.
pub fn can_use_real_manifest_dir_mount(
    manifest_dir: Option<&Path>,
    client_env: &HashMap<String, String>,
) -> bool;

#[derive(Debug, Clone, Default)]
pub struct CollectedEnvResult {
    pub env_vars: Vec<EnvVar>,
    pub blocked_secret_keys: Vec<String>,
    /// True when the crate's `.rs` files directly reference `env!`/`option_env!` for
    /// `CARGO_MANIFEST_DIR`, `CARGO_MANIFEST_PATH`, or `OUT_DIR`, OR when
    /// `direct_extern_crates` includes `rust_embed` / `rust_embed_impl`.
    /// Used on Attempt 1 (when `!preserve_manifest_env_paths`) to defer early
    /// `JobPipelinedMetadata` emission until `ActionResult` passes `.rodata` leak checks,
    /// preventing downstream `error[E0460]` SVH mismatch races on cold builds.
    pub uses_canonical_path_env_macro: bool,
}
```

```rust
// src/client/wrap.rs — MaterializeError variants
enum MaterializeError {
    NotFound(String),
    EnvDepMismatch(EnvDepMismatch),
    ManifestEnvDep(&'static str),
    CanonicalOutPathLeak,
    CanonicalSrcPathLeak,
    Other(anyhow::Error),
}
```

```rust
// src/client/hydrate.rs — format_hydration_reason additions
"out_dir_path_baked_in_output" => "compiled output embeds OUT_DIR path".to_string(),
"src_dir_path_baked_in_output" => "compiled output embeds CARGO_MANIFEST_DIR path".to_string(),
```

**Steps:**

1. **`src/client/env.rs`:**
   - Extract `pub fn can_use_real_manifest_dir_mount_any_crate` containing lines 993–1010 of `can_use_real_manifest_dir_mount`, and rewrite `can_use_real_manifest_dir_mount` as `crate::client::collect::detect_is_workspace_crate(manifest_dir, client_env) && can_use_real_manifest_dir_mount_any_crate(manifest_dir, client_env)`.
   - In `collect_normalized_env_with_options`:
     - Compute `uses_canonical_path_env_macro` **before** `auto_discovered_keys.extend(rs_scan.discovered_keys)` (line 1119 moves `rs_scan.discovered_keys`):
       ```rust
       let uses_canonical_path_env_macro = rs_scan.discovered_keys.contains("CARGO_MANIFEST_DIR")
           || rs_scan.discovered_keys.contains("CARGO_MANIFEST_PATH")
           || rs_scan.discovered_keys.contains("OUT_DIR")
           || options
               .direct_extern_crates
               .iter()
               .any(|c| matches!(*c, "rust_embed" | "rust_embed_impl"));
       ```
     - Return `uses_canonical_path_env_macro` on `CollectedEnvResult`.
2. **`src/client/wrap.rs` — single strict precedence check inside `materialize_remote_outputs`:**
   - Add parameter `reject_canonical_src_path_leak: bool` to `materialize_remote_outputs`, `finalize_remote_success`, AND `try_finalize_remote` (passing `!preserve_manifest_env_paths` at ALL daemon call sites at lines 2444 & 2737 and ALL direct call sites at lines 6859 & 6994; mechanically pass `false` or the test's desired boolean at unit-test call sites in `src/client/wrap.rs`: `finalize_remote_success` at line 8434, `materialize_remote_outputs` at lines 9801, 9824, 10118, 10159, 10233, 11052, 11395, 11562, 11613, and `try_finalize_remote` at lines 11247, 11303, 11417, 11463).
   - Inside `materialize_remote_outputs`, BEFORE persisting any files or stubs to disk (right after the `.d` loop that checks `EnvDepMismatch` and `reject_manifest_path_env_dep` -> `ManifestEnvDep(key)`!):
     1. Existing `.d` `find_manifest_path_env_dep` when `reject_manifest_path_env_dep == true` has ALREADY returned `Err(MaterializeError::ManifestEnvDep(key))` (preserving `test_manifest_env_dep:*` exact reason).
     2. Next check:
        ```rust
        if result.embeds_canonical_out_path {
            return Err(MaterializeError::CanonicalOutPathLeak);
        }
        if result.embeds_canonical_src_path && reject_canonical_src_path_leak {
            return Err(MaterializeError::CanonicalSrcPathLeak);
        }
        ```
3. **`src/client/wrap.rs` — split workspace vs any-crate mount eligibility:**
   - Compute BOTH:
     - `let real_manifest_mount_eligible = can_use_real_manifest_dir_mount(manifest_dir, client_env);` (workspace-only: used for `proactive_manifest_env_key` and `reject_manifest_path_env_dep`).
     - `let real_manifest_mount_any_crate_eligible = can_use_real_manifest_dir_mount_any_crate(manifest_dir, client_env);` (any crate including registry crates like `openssl-src`).
   - Compute BOTH daemon booleans:
     - `let daemon_can_mount_real_manifest = daemon_caps.is_some_and(|c| real_manifest_mount_eligible && c.has_manifest_dir_mount_worker);`
     - `let daemon_can_mount_real_manifest_any_crate = daemon_caps.is_some_and(|c| real_manifest_mount_any_crate_eligible && c.has_manifest_dir_mount_worker);`
   - Update `preserve_manifest_env_paths` initialization (line 2076):
     ```rust
     let mut preserve_manifest_env_paths = daemon.is_some()
         && ((daemon_can_mount_real_manifest && proactive_manifest_env_key.is_some())
             || (daemon_can_mount_real_manifest_any_crate && learned_manifest_env));
     ```
     (So once a registry crate like `openssl-src` learns `"CARGO_MANIFEST_DIR"`, all subsequent builds proactively mount real `CARGO_MANIFEST_DIR` on Attempt 1!)
4. **`src/client/wrap.rs` — pipelined `.rmeta` SVH safety & reactive retry on daemon path:**
   - Initialize `let mut pipelined_emitted: Option<EmittedPipelinedMetadata> = None;` **BEFORE** `'reactive: loop` (do NOT reset `pipelined_emitted = None;` at the top of `'reactive: loop` — carry it across reactive retries!).
   - Gate `allow_speculative_hedge` on `&& pipelined_emitted.is_none()`.
   - Compute `let defer_pipelined_metadata = !preserve_manifest_env_paths && uses_canonical_path_env_macro;` inside `'reactive: loop` (updating `uses_canonical_path_env_macro` if `normalized_env` is re-collected).
   - In BOTH `ExecuteRemoteStreamEvent::PipelinedMetadata(delivery)` arms (speculative-hedge arm and normal arm): only call `handle_pipelined_metadata(...)` when `pipelined_emitted.is_none() && !defer_pipelined_metadata` (when `defer_pipelined_metadata` is true, simply ignore the early pipelined event so `.rmeta` + `.rlib` are written together after `ActionResult` passes `.rodata` leak checks!).
   - Add `canonical_src_path_leak: bool` to `FinalizeRemoteOutcome::Fallback` and `AttemptOutcome::Fallback`:
     - In `try_finalize_remote`:
       - `Err(MaterializeError::CanonicalOutPathLeak)`: set trace fallback `"out_dir_path_baked_in_output"`, return `FinalizeRemoteOutcome::Fallback { ..., disable_shardable_fallback: true, canonical_src_path_leak: false, reason: Some("out_dir_path_baked_in_output".to_string()) }`.
       - `Err(MaterializeError::CanonicalSrcPathLeak)`: set trace fallback `"src_dir_path_baked_in_output"`, return `FinalizeRemoteOutcome::Fallback { ..., disable_shardable_fallback: true, canonical_src_path_leak: true, reason: Some("src_dir_path_baked_in_output".to_string()) }`.
     - **Speculative-hedge promotion (`wrap.rs:2488–2636`):** Extract `outcome_canonical_src_path_leak` from `FinalizeRemoteOutcome::Fallback` alongside `manifest_env_key`:
       - When `outcome_canonical_src_path_leak` is true and a running speculative local hedge is promoted at lines `2574–2584`, ALSO call `let _ = dc.record_learned_env(&learned_env_key, &["CARGO_MANIFEST_DIR".to_string()]).await;` before returning `AttemptOutcome::Completed(out)` so the learned key is never lost!
       - Forward `canonical_src_path_leak: outcome_canonical_src_path_leak` into `AttemptOutcome::Fallback` at lines `2613` (`hedge_fut` error) and `2629` (hedge never started); pass `canonical_src_path_leak: false` on `promote_speculative_result` error (`2598`), `hedge_res` promote error (`2677`), and `RetryWithoutTreeBundles` exhausted (`2770`).
       - Mechanically add `canonical_src_path_leak: _` (or explicit assertion) to the 4 existing `FinalizeRemoteOutcome::Fallback` match arms in `src/client/wrap.rs:11286, 11338, 11443, 11489`.
     - **In `'reactive: loop` `match inner_outcome`:** place the new `AttemptOutcome::Fallback { canonical_src_path_leak: true, .. }` arm **BEFORE** the existing `AttemptOutcome::Fallback { manifest_env_key: None, disable_shardable_fallback: true, .. }` arm (line 2852), and match `canonical_src_path_leak: false` on that existing arm so the new arm is never shadowed:
       - Unconditionally record `let _ = dc.record_learned_env(&learned_env_key, &["CARGO_MANIFEST_DIR".to_string()]).await;` (even if `pipelined_emitted.is_some()` or non-ns fallback, so future builds know!).
       - If `daemon_can_mount_real_manifest_any_crate && !preserve_manifest_env_paths && !manifest_retry_done` (allowed **even when `pipelined_emitted.is_some()`**, because `pipelined_emitted` is carried into the retry and suppresses duplicate JSON metadata lines!):
         - Set `preserve_manifest_env_paths = true; manifest_retry_done = true; ws_rel = None;`.
         - Rebuild `req.normalized_env` (with `canonical_manifest_dir: None`, `preserve_manifest_env_paths: true`), `req.normalized_args` (using `&mapping.src_root`, switching off `/__shardc__/ws` to `/__shardc__/src`), and `mapping` (`canonical_manifest_dir = None`, `canonical_ws_root = None`), then `continue 'reactive;`.
       - Otherwise: `break 'reactive` with `disable_shardable_fallback: true`, `canonical_src_path_leak: false`, `reason: Some("src_dir_path_baked_in_output".to_string())` (falls back locally with `suppress_emitted_metadata_path` if `pipelined_emitted.is_some()`).
5. **`src/client/wrap.rs` — direct (non-daemon) path leak reaction:**
   - Add `real_manifest_mount_any_crate_eligible: bool` to `DirectManifestEnvCtx`.
   - In `try_remote_execute`: include `manifest_env_ctx.real_manifest_mount_any_crate_eligible` in the `GetClusterStatus` trigger condition (line 6635), and compute `let can_mount_real_manifest_any_crate = manifest_env_ctx.real_manifest_mount_any_crate_eligible && caps.has_manifest_dir_mount_worker;`.
   - Handle `Err(MaterializeError::CanonicalOutPathLeak)` (return `Fallback { disable_shardable_fallback: true, reason: Some("out_dir_path_baked_in_output".to_string()) }`) and `Err(MaterializeError::CanonicalSrcPathLeak)` (if `can_mount_real_manifest_any_crate && !preserve_manifest_env_paths && !manifest_retry_done`, flip `preserve_manifest_env_paths = true; manifest_retry_done = true;`, call `apply_direct_layout_and_env(...)`, and `continue 'reactive;`; else return `Fallback { disable_shardable_fallback: true, reason: Some("src_dir_path_baked_in_output".to_string()) }`) on BOTH the ActionCache-hit and Execute arms of `try_remote_execute`!
6. **`src/client/hydrate.rs`:**
   - Add `"out_dir_path_baked_in_output"` and `"src_dir_path_baked_in_output"` to `format_hydration_reason` (lines 80–114), plus unit test coverage.
7. **Add `tests/path_leak_and_ws_layout_e2e.rs` (full end-to-end verification of all 5 Milestone 2 bugs):**
   - **`e2e_ws_layout_preserves_relative_span_local_file_for_proc_macro_member` (Bug #2 `askama`):** workspace with a proc-macro crate that inspects `proc_macro::Span::call_site().local_file()` (stable since Rust 1.88; and optionally reads `std::env::var("CARGO_MANIFEST_DIR")` *inside* the proc-macro to load a template like `askama_derive`) invoked from a nested workspace member `testing/tests/paths.rs` — **important:** `testing/tests/paths.rs` itself must NOT call `env!("CARGO_MANIFEST_DIR")` (otherwise proactive `detect_direct_manifest_env_macro_key` sets `preserve_manifest_env_paths = true` and bypasses `/__shardc__/ws`). Verify `local_file()` equals `"testing/tests/paths.rs"` (matching local `cargo` identically) AND assert via `SHARDC_TRACE_FILE` that the `paths` test compiled remotely (`remote_miss` or `remote_hit`).
   - **`e2e_path_dep_and_registry_remap_never_leaks_shardc_prefix` (Bug #10 `pathfinding`):** compiles a local path dependency (simulating `trybuild` absolute `input_rs`) and an external crate, verifying panic/file strings contain zero `/__shardc__/` substrings!
   - **`e2e_rodata_src_path_leak_retries_remotely_and_learns_while_include_str_stays_cached` (Bugs #12 & #8):**
     1. Place **Crate A** (`include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/msg.txt"))` + panic) in two separate simulated registry directories using the SAME crate dir name (`<dir1>/registry/src/index.crates.io-test/inc_crate-0.1.0` and `<dir2>/registry/src/index.crates.io-test/inc_crate-0.1.0`, each with `.cargo-ok` so `detect_is_workspace_crate == false`). Invoke `shardc --config <cfg> wrap rustc ...` against the running daemon (`SHARDC_DAEMON_SOCKET`) with identical `rustc` flags (changing only `CARGO_MANIFEST_DIR` and the absolute input `.rs` path between `<dir1>` and `<dir2>`, avoiding Cargo's path-dep `-C metadata` hash divergence and avoiding the direct-path `remote_miss` trace quirk): assert `remote_miss` on checkout 1, `remote_hit` on checkout 2, and `action_cache_entries` incrementing by `1` then `0` (`embeds_canonical_src_path == false`, zero retries!).
     2. Place **Crate B** (`pub fn dir() -> &'static str { env!("CARGO_MANIFEST_DIR") }`, simulating `openssl-src`) under `<cargo_home>/registry/src/index.crates.io-test/src_leak-0.1.0` with `.cargo-ok` (so `detect_is_workspace_crate == false`, proving proactive workspace mount does NOT bypass reactive `.rodata` detection!), plus a downstream workspace test crate depending on B (proving zero `E0460` pipelined SVH race!): Build 1 compiles B with `embeds_canonical_src_path == true` on Attempt 1, retries remotely via `bwrap` real manifest mount (or falls back locally on non-ns), returns the real client path at runtime, and learns `"CARGO_MANIFEST_DIR"` in the daemon. For Build 2, edit a comment in `src_leak/src/lib.rs` and run `shardc --config <cfg> cargo build --lib -p src_leak` (on `bwrap`, assert `action_cache_entries` increments by exactly `1` rather than `2`, proving learned `"CARGO_MANIFEST_DIR"` skipped Attempt 1!).
   - **`e2e_rodata_out_dir_path_leak_falls_back_locally_with_reason` (Bug #5 `cxx`/`scratch`):** workspace with a small dependency crate `helper_dep` compiled remotely as a BwoB stub (under BwoB enabled so `hydrated_bytes > 0` on fallback!) and a dependent crate with a `build.rs` that writes a marker file to `OUT_DIR` and `lib.rs` returning `env!("OUT_DIR")` (plus a `#[test]` reading that file at runtime and calling `helper_dep`) — verifies `embeds_canonical_out_path == true` triggers local fallback (`out_dir_path_baked_in_output`), test passes, and `shardc hydrate --why` displays `"compiled output embeds OUT_DIR path"`.

**Tests:**
- Unit tests in `src/client/env.rs`: `can_use_real_manifest_dir_mount_any_crate_allows_registry_and_rejects_reserved`, `collect_normalized_env_sets_uses_canonical_path_env_macro` (passing `auto_discovery: true` explicitly since `EnvDiscoveryOptions::default().auto_discovery` is `false`).
- Unit tests in `src/client/wrap.rs`: `materialize_and_finalize_canonical_path_leak_precedence` (verifies `ManifestEnvDep` > `CanonicalOutPathLeak` > `CanonicalSrcPathLeak`, and `reject_canonical_src_path_leak = false` allows `embeds_canonical_src_path = true` while still rejecting `embeds_canonical_out_path = true`).
- Unit tests in `src/client/hydrate.rs`: `format_hydration_reason_covers_baked_path_reasons`.
- E2E tests in `tests/path_leak_and_ws_layout_e2e.rs` (4 tests above).

**Done when (run on `big-server-vm`):**
- `cargo test --lib client::env`
- `cargo test --lib client::wrap::tests::materialize_and_finalize_canonical_path_leak_precedence`
- `cargo test --lib client::hydrate::tests::format_hydration_reason`
- `cargo test --test path_leak_and_ws_layout_e2e --test file_macro_parity_e2e --test remote_manifest_dir_mount_e2e --test test_manifest_env_e2e --test hydration_why_e2e`
- `cargo clippy --all-targets -- -D warnings`

**Commit:** `feat(client): react to .rodata canonical-path leaks with pipelined-safe retry and fallback`
