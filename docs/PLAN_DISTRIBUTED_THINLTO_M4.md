# Plan: Distributed & Cloud-Cached ThinLTO — Milestone 4

## Summary

Milestone 4 ships **default-on transparent `-C lto=thin` → `-C linker-plugin-lto` translation** (with an opt-out `transparent_thinlto` / `SHARDC_TRANSPARENT_THINLTO` kill-switch) on top of merged Milestones 2b + 3:
1. Streaming O(1)-RAM ELF32/ELF64 `.llvmbc` section extraction (`find_elf_section_span_reader`) extending `rlib_unpack.rs` (gated by `extract_embedded_llvmbc: bool`, caching `Vec<RlibMemberKind>` across Pass 1 & Pass 2) so standard unmodified Cargo `.rlib`s participate in Distributed ThinLTO while preserving native C `.o` members, `-C embed-bitcode=no` crates, and `libcompiler_builtins`/`libprofiler_builtins` untouched.
2. Proto (`ThinLtoMode` + `ExecuteRequest.thinlto_mode = 32` + `JobCompleted.dtlto_fallback = 6`), conditional `ActionKey` separation (zero churn for default builds), strict Coordinator validation & `supports_dtlto_leader` routing/auto-install gating, and `should_write_ac && !dtlto_fallback` cache-skip protection.
3. Client eligibility gating (default-on `ClientConfig::transparent_thinlto` / `SHARDC_TRANSPARENT_THINLTO`, exact `(llvm_major, target_triple)` `ClusterCapabilities` matching in both daemon and direct `remote_exec.rs` paths, last-flag-wins `-C lto=thin` / `-C instrument-coverage` / `-Z codegen-backend` parsing, zero leakage into local fallback) + Link Leader worker execution-time flag rewrite, transparent `SHARDC_LLD_DTLTO_TRANSPARENT=1` whole-link fallback (`attempt = 1` retry with original untranslated `-C lto=thin` + `dtlto_fallback = true`), and worker-side `DtltoJobTelemetry` (`wall_ms`, `local_fallback_jobs`, `fallback_reason`) wiring into `JobCompleted`.
4. Full E2E integration tests proving transparent `-C lto=thin` Distributed ThinLTO across standard unmodified `.rlib`s (cold build → Cloud ThinLTO Object Cache hit on PR edit, transparent whole-link fallback skipping DTLTO AC write, kill-switch opt-out, and disqualifier matrix).

## Prerequisites
- Milestones 2b and 3 merged together cleanly (including the M2b + M3 combined branch).
- User-resolved rollout decision (`docs/DESIGN_DISTRIBUTED_THINLTO.md` §5 Q1): **Default-on** with an opt-out config/env kill-switch (`transparent_thinlto = true`, `SHARDC_TRANSPARENT_THINLTO`).
- Local Cargo commands MUST use `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent`.

## Read First
- `docs/DESIGN_DISTRIBUTED_THINLTO.md` (§3.2.A, §3.2.B, §3.2.F, §4 D3/D7, §5 Q1, §6 Milestone 4)
- `proto/shardc.proto` (`ExecuteRequest`, `JobCompleted`, `DtltoJobTelemetry`)
- `src/config.rs` (`ClientConfig` lines 126–234, env overrides lines 791–958)
- `src/action_key.rs` (lines 670–755, 804–885, 995–1045, 1285–1335)
- `src/coordinator/validate.rs` (lines 225–340)
- `src/coordinator/state.rs` (lines 685–700, 1110–1130, 2195–2215, 4500–4520, 5170–5200, 9975–10820)
- `src/coordinator/service.rs` (lines 9095–9300, 9800–9830)
- `src/client/classify.rs` (lines 48–85, 560–615, 1155–1195, 1810–1850, 1985–2095, 2725–2755)
- `src/client/daemon.rs` (lines 1065–1115, 1750–1895, 1950–2120, 7555–7595, 11340–11360, 12860–12905, 18260–18340)
- `src/client/wrap.rs` (lines 2115–2215, 2580–2635, 3180–3225, 4495–4540)
- `src/client/remote_exec.rs` (lines 2040–2345)
- `src/worker/bitcode.rs` (lines 215–470)
- `src/worker/rlib_unpack.rs` (lines 405–420, 565–895)
- `src/worker/lld_driver.rs` (lines 2620–2740)
- `src/worker/executor.rs` (lines 240–280, 3795–3815, 3960–3975, 4125–4145, 4295–4415, 4665–4680, 5845–6000)
- `src/worker/runner.rs` (lines 8515–8570, 8760–8790, 8935–8985)

## What It Is, and What It Is Not
- **What works when done:**
  - Any Linux `bin` or `--test` target compiled with standard Cargo `-C lto=thin` (default `transparent_thinlto = true`, overridable via `SHARDC_TRANSPARENT_THINLTO=0`) automatically runs Distributed + Cloud-Cached ThinLTO across the cluster when a `supports_dtlto_leader` worker and a peer supporting `(llvm_major, target_triple)` are connected, WITHOUT modifying any dependency `.rlib`s (standard crates.io cache, local fallback, `cargo test`, `rustdoc`, and thin-target hydration remain 100% untouched!).
  - Unmodified `.rlib`s with `.llvmbc` sections have their bitcode extracted and staged at `/__shardc__/dtlto/<blake3>[_<n>].bc`, while native C `.o` members, `-C embed-bitcode=no` crates, `libcompiler_builtins`, and `libprofiler_builtins` are preserved untouched.
  - On any non-user-code DTLTO fallback during transparent mode, Link Leader wipes `dtlto` and `emit_dir`, retries `rustc` directly on the remote worker with the original untranslated `-C lto=thin` flags, delivers the compiled binary, and sets `dtlto_fallback = true` so Coordinator skips writing the DTLTO Action Cache entry (and client skips writing `local_ac` under the DTLTO Action Key).
  - Worker-side `DtltoJobTelemetry` (`wall_ms`, `local_fallback_jobs`, `fallback_reason`) is populated on `JobCompleted` and merged with Coordinator's authoritative `jobs`/`hits`/`misses`.
- **What is out of scope:**
  - KVM Firecracker microVM DTLTO parity (Milestone 5).
  - macOS (`ld64.lld`) / Windows MSVC (`lld-link`) Distributed ThinLTO (future post-v1).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D3 | Keep all dependency `.rlib` compilations unmodified; extract `.llvmbc` ELF sections on the Link Leader worker (gated by `extract_embedded_llvmbc` for transparent mode), preserving native C `.o`, `-C embed-bitcode=no`, `libcompiler_builtins`/`libprofiler_builtins`, and `--whole-archive`. |
| D7 | Client keeps `-C lto=thin` intact and sends `ThinLtoMode::TransparentDtlto` (hashed into `ActionKey` when non-default); Link Leader strips all `-C lto`/`-C linker-plugin-lto` and appends `-C linker-plugin-lto` on attempt 0; on transparent whole-link fallback, retries original `-C lto=thin` on the worker and sets `dtlto_fallback = true` so Coordinator skips writing the DTLTO Action Cache entry. |
| Q1 | Transparent `-C lto=thin` → `-C linker-plugin-lto` is **default-on** (`ClientConfig::transparent_thinlto = true`, `SHARDC_TRANSPARENT_THINLTO` opt-out). |

## Versions
- No new external crate dependencies in `Cargo.toml`.

## Phase Dependency Graph

```
Phase 1: Proto (ThinLtoMode, dtlto_fallback), ActionKey, Coordinator Validation, Routing & AC Skip
         - proto/shardc.proto
         - src/config.rs
         - src/dtlto_validate.rs
         - src/action_key.rs
         - src/coordinator/validate.rs
         - src/coordinator/state.rs
         - src/coordinator/service.rs
         - mechanical ExecuteRequest / JobCompleted literal updates in src/ and tests/
   │
   ├─────────────────────────────────────────────┐
   ▼                                             ▼
Phase 2 (Worker .llvmbc Extraction, Rewrite,  Phase 3 (Client Eligibility, Capabilities &
         Transparent Fallback & Telemetry)             Daemon/Direct Plumbing)
- src/worker/bitcode.rs                       - src/client/classify.rs
- src/worker/rlib_unpack.rs                   - src/client/daemon.rs
- src/worker/lld_driver.rs                    - src/client/remote_link.rs
- src/worker/executor.rs                      - src/client/wrap.rs
- src/worker/runner.rs                        - src/client/remote_exec.rs
- mechanical ExecutionOutcome /               - src/client/rustdoc_wrap.rs
  DtltoLinkLeaderConfig updates in:           - src/client/collect.rs
  src/guest/worker.rs, src/worker/bwrap.rs,
  src/worker/guest_verify.rs, tests/{m2b,
  m6a1,phase_b3a,phase_b3b,phase_b4a}*
   │                                             │
   └─────────────────────┬───────────────────────┘
                         ▼
                   Phase 4 (Milestone 4 Transparent -C lto=thin E2E Tests)
                   - tests/m4_transparent_thinlto_e2e.rs (new)
```

**Parallelism guarantee:** Phases 2 (Worker) and 3 (Client) have **100% disjoint Edit lists** and can execute concurrently in separate worktrees right after Phase 1 commits!

---

## Phase 1: Proto (`ThinLtoMode`, `dtlto_fallback`), `ClientConfig`, `ActionKey`, Validation, Routing & AC Skip

**Goal:** Add `ThinLtoMode` on `ExecuteRequest` and `dtlto_fallback` on `JobCompleted`, add the `transparent_thinlto` client config/env kill-switch, conditionally separate `ActionKey`, enforce strict Coordinator validation & `supports_dtlto_leader` routing/auto-install gating, and skip writing the DTLTO Action Cache entry when `dtlto_fallback == true`.

**Edit:**
- `proto/shardc.proto`
- `src/config.rs`
- `src/dtlto_validate.rs`
- `src/action_key.rs`
- `src/coordinator/validate.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- Mechanical `thinlto_mode: 0` / `dtlto_fallback: false` defaults on `ExecuteRequest` / `JobCompleted` literals across `src/` and `tests/`.

**Contracts:**

In `proto/shardc.proto`:
```protobuf
enum ThinLtoMode {
  THIN_LTO_MODE_DEFAULT = 0;
  THIN_LTO_MODE_TRANSPARENT_DTLTO = 1;
}
```
- `ExecuteRequest`: add `ThinLtoMode thinlto_mode = 32;`
- `JobCompleted`: add `bool dtlto_fallback = 6;`

In `src/config.rs`:
- Add `pub transparent_thinlto: bool` to `ClientConfig` (default: `true`), parsed via `SHARDC_TRANSPARENT_THINLTO` (`parse_env_bool`).

In `src/dtlto_validate.rs`:
- Add shared helper `pub fn parse_llvm_major(version: &str) -> u32`:
  ```rust
  pub fn parse_llvm_major(version: &str) -> u32 {
      version
          .split('.')
          .next()
          .and_then(|s| s.parse::<u32>().ok())
          .unwrap_or(0)
  }
  ```

In `src/action_key.rs`:
- In `compute_action_key`: hash `("thinlto-mode", req.thinlto_mode)` ONLY when `req.thinlto_mode != ThinLtoMode::Default as i32` (preserving byte-identical keys for all non-DTLTO requests!).
- Add helpers:
  - `pub fn request_thinlto_mode(req: &ExecuteRequest) -> ThinLtoMode`
  - `pub fn request_is_transparent_dtlto(req: &ExecuteRequest) -> bool`
  - `pub fn request_requires_dtlto_leader(req: &ExecuteRequest) -> bool` (`req.link_mode == LinkMode::ClientVirtualSysroot as i32 && request_is_transparent_dtlto(req)`)
  - `pub fn args_have_effective_thin_lto_only(args: &[String]) -> bool`:
    - Scans `args` before `--`, **skipping values of non-`-C` two-arg flags** (matching the exact two-arg flag skip table in `parse_effective_codegen_backend`: `--cfg`, `--crate-name`, `--crate-type`, `--edition`, `--emit`, `--error-format`, `--extern`, `--json`, `--out-dir`, `--remap-path-prefix`, `--sysroot`, `--target`, `--cap-lints`, `--color`, `--diagnostic-width`, `--check-cfg`, `--print`, `--explain`, `-A`, `-W`, `-D`, `-F`, `-L`, `-l`, `-o`, `-Z`, etc.) so values like `--cfg -Clto=thin` or `--cfg -Clto=off` NEVER spoof codegen flags!
    - Normalizes `-C <v>` / `-C<v>` / `--codegen <v>` / `--codegen=<v>` (key with `_` -> `-`) using last-flag-wins:
      - `lto`: bare `-C lto` (no `=val`) MUST set `effective_lto = Some("yes")` (overwriting any prior `Some("thin")`, matching `rustc` and `action_key.rs:1100-1106`); `-C lto=<val>` sets `effective_lto = Some(<val>)`. Effective `lto` MUST equal `Some("thin")` (rejects absent, `"fat"`, `"yes"`, `"off"`, `"no"`, `"false"`, `"n"`).
      - `linker-plugin-lto`: effective value MUST be `false` (bare `-C linker-plugin-lto` or `=yes`/`=true`/`=on`/`=y` or a path enables; last-flag-wins `=off`/`=no`/`=false`/`=n` disables).
      - `instrument-coverage`: effective value MUST be `false` (any enabled value like bare `-C instrument-coverage` or `=yes`/`=all`/`=except-unused-functions` disqualifies; last-flag-wins `=off`/`=no`/`=false`/`=n` re-enables).
      - `parse_effective_codegen_backend(args)` MUST NOT be `CodegenBackend::Cranelift`.
  - `pub fn args_are_compiled_bin_or_test(args: &[String]) -> bool`:
    - Scans `args` before `--` (skipping values of unrelated two-arg flags so e.g. `--cfg --test` cannot spoof `--test`), collecting `is_test` (`--test`), `--crate-type` values (splitting comma-separated lists like `--crate-type=bin,rlib`), and `--emit` items (splitting comma-separated lists and stripping optional `=PATH` suffixes).
    - Mirrors `classify.rs:2578-2582, 2732-2738` exactly:
      - Emits must satisfy `emit_kinds.is_empty() || (emit_kinds.iter().all(|k| matches!(k.as_str(), "dep-info" | "metadata" | "link")) && emit_kinds.iter().any(|k| k == "link"))` (matching `classify.rs:1961, 2578-2582` and rejecting `--emit=metadata`, `--emit=obj`, `--emit=llvm-bc`, `--emit=link,obj`, `--emit=link,llvm-bc`, and `--emit=dep-info`-only).
      - Target type must satisfy:
        `(is_test && crate_types.iter().all(|ct| ct == "bin")) || (!is_test && (crate_types.is_empty() || (crate_types.len() == 1 && crate_types[0] == "bin")))`
        (accepts compiled `bin` or `--test`; rejects `lib`, `rlib`, `dylib`, `cdylib`, `staticlib`, `proc-macro`, and multi-crate-type lists like `bin,rlib`).

In `src/coordinator/validate.rs`:
- Validate `ThinLtoMode::try_from(req.thinlto_mode)` (reject unknown enum values).
- When `ThinLtoMode::TransparentDtlto`: enforce:
  1. `driver_kind == DriverKind::Rustc`,
  2. `link_mode == LinkMode::ClientVirtualSysroot`,
  3. `crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&req.target_triple.as_str())`,
  4. `crate::action_key::args_are_compiled_bin_or_test(&req.normalized_args)`,
  5. `crate::action_key::args_have_effective_thin_lto_only(&req.normalized_args)`.

In `src/coordinator/state.rs` & `src/coordinator/service.rs`:
- **Routing (`require_dtlto_leader`):** Add `require_dtlto_leader: bool` alongside `require_bundled_rust_lld` in `RustWaiterSpec`, `enqueue_waiter`, `toolchain_matches_spec`, `worker_supports_parallel_frontend`, `worker_matches_spec`, `matches_requirements`, `worker_eligible_for_auto_install`, `worker_eligible_for_auto_install_spec`, and waiter wakeup with exact boolean contracts:
  - `toolchain_matches_spec`: inside the `parsed_link_mode == LinkMode::ClientVirtualSysroot` branch, check `if require_dtlto_leader` **FIRST** (taking precedence over Darwin/MSVC branches):
    ```rust
    if require_dtlto_leader {
        crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&target_triple)
            && tc.supports_dtlto_leader
            && tc.supports_bundled_rust_lld
    } else if require_bundled_rust_lld {
        !crate::worker::toolchain::is_darwin_target(target_triple)
            && !crate::worker::toolchain::is_windows_msvc_target(target_triple)
            && tc.supports_bundled_rust_lld
    } else if crate::worker::toolchain::is_darwin_target(target_triple) {
        tc.supports_darwin_lld_linking
    } else if crate::worker::toolchain::is_windows_msvc_target(target_triple) {
        tc.supports_msvc_lld_linking
    } else {
        tc.supports_sysroot_lld_linking
    }
    ```
  - `worker_matches_spec` (and `worker_supports_parallel_frontend`): defense-in-depth check `if spec.require_dtlto_leader && worker.sandbox_mode != crate::config::SANDBOX_MODE_LINUX_NS { return false; }`.
  - `worker_eligible_for_auto_install` & `worker_eligible_for_auto_install_spec`: inside the `LinkMode::ClientVirtualSysroot` branch:
    - If `require_dtlto_leader`:
      - Require `w.sandbox_mode == crate::config::SANDBOX_MODE_LINUX_NS` AND `crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&target_triple.as_str())`.
      - When `!w.toolchains.is_empty()`: require `w.toolchains.iter().any(|tc| tc.supports_dtlto_leader && tc.supports_bundled_rust_lld)` (checked FIRST before `require_bundled_rust_lld` / Darwin / MSVC / sysroot-lld branches).
- **AC skip on `dtlto_fallback`:**
  - Carry `dtlto_fallback: bool` on `JobEvent::Completed` (passed from `Msg::JobCompleted(done)` in `service.rs` through `finish_job` in `state.rs`).
  - In `service.rs` completion handler (`service.rs:9193`): apply `let should_write_ac = should_write_ac && !dtlto_fallback;` so when `dtlto_fallback == true`, Coordinator skips writing the DTLTO Action Cache entry (yielding `matched_action_key = None`, which also makes clients skip `local_ac` and download the binary directly even under `thin_binaries`) while still recording CAS visibility, session pins, and delivering the binary!

**Steps:**
1. Update `proto/shardc.proto`, `src/config.rs`, `src/dtlto_validate.rs`, and mechanical `ExecuteRequest` / `JobCompleted` literals across `src/` and `tests/`.
2. Implement `ActionKey` conditional hashing & `args_have_effective_thin_lto_only` / `args_are_compiled_bin_or_test` / `request_requires_dtlto_leader` in `src/action_key.rs`.
3. Add `ThinLtoMode::TransparentDtlto` validation in `src/coordinator/validate.rs`.
4. Add `require_dtlto_leader` routing/auto-install gating in `src/coordinator/state.rs` and `dtlto_fallback` AC-skip wiring in `src/coordinator/{state,service}.rs`.
5. Add unit tests in `config.rs`, `action_key.rs`, `validate.rs`, `state.rs`, and `service.rs`.

**Tests:**
- `config::tests::transparent_thinlto_defaults_true_and_respects_env_kill_switch`: verifies `ClientConfig::default().transparent_thinlto == true`, and `SHARDC_TRANSPARENT_THINLTO=0`/`false` disables it while `1`/`true` enables it.
- `action_key::tests::thinlto_mode_action_key_separation_and_effective_thin_lto_parsing`: verifies `Default` keeps byte-identical ActionKey, `TransparentDtlto` produces distinct ActionKey, `args_have_effective_thin_lto_only` handles last-flag-wins (`-C lto=fat -C lto=thin` -> true, `-C lto=thin -C lto=off` -> false, `-C lto=thin -C lto` -> false, bare `-C lto` -> false, `--cfg -Clto=thin` -> false, `-C lto=thin --cfg -Clto=off` -> true, `-C instrument-coverage` -> false, `-C instrument-coverage -C instrument-coverage=off` -> true, `-Z codegen-backend=cranelift` -> false, `-C linker-plugin-lto` -> false), and `args_are_compiled_bin_or_test` accepts `bin`/`--test` with omitted or `link` emit while rejecting `lib`, `rlib`, `cdylib`, `bin,rlib`, `--emit=obj`, `--emit=metadata`, and `--cfg --test`.
- `coordinator::validate::tests::transparent_dtlto_validation_matrix`: accepts valid `bin`/`--test` `ClientVirtualSysroot` `-C lto=thin`; rejects `cdylib`, `proc-macro`, `rlib`, `lib`, `bin,rlib`, `--emit=obj`, `--emit=metadata`, `WorkerNativeLibc`, `-C lto=fat`, `-C lto=thin -C lto`, `-C instrument-coverage`, unsupported target, unknown `ThinLtoMode`.
- `coordinator::state::tests::routing_requires_dtlto_leader_for_transparent_dtlto`: verifies `TransparentDtlto` routes ONLY to `supports_dtlto_leader` (`linux-ns`) workers, rejects `none`-mode workers even when `supports_bundled_rust_lld == true`, and gates `worker_eligible_for_auto_install*` on `linux-ns` + `SUPPORTED_DTLTO_TARGETS` + `supports_dtlto_leader`.
- `coordinator::service::tests::dtlto_fallback_delivers_binary_and_skips_action_cache_write`: verifies `JobCompleted { dtlto_fallback: true, .. }` delivers the binary to the client with `matched_action_key.is_none()` and leaves the DTLTO Action Cache empty.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- config::tests::transparent_thinlto action_key::tests::thinlto_mode coordinator::validate::tests::transparent_dtlto coordinator::state::tests::routing_requires_dtlto_leader coordinator::service::tests::dtlto_fallback` passes.

**Commit:** `feat(coordinator): add ThinLtoMode protocol, ActionKey separation, routing, and dtlto_fallback AC skip`

---

## Phase 2: Worker Streaming `.llvmbc` Extraction, Link Leader Rewrite, Transparent Fallback & Telemetry

**Goal:** Implement O(1)-RAM ELF32/ELF64 `.llvmbc` section extraction in `bitcode.rs` + `rlib_unpack.rs` (gated by `extract_embedded_llvmbc`), Link Leader execution-time `-C lto=thin` → `-C linker-plugin-lto` rewrite and transparent `attempt = 1` retry (`dtlto_fallback = true`) in `lld_driver.rs` + `executor.rs` + `runner.rs`, and wire worker-side `DtltoJobTelemetry` (`wall_ms`, `local_fallback_jobs`, `fallback_reason`) into `JobCompleted`.

**Edit:**
- `src/worker/bitcode.rs`
- `src/worker/rlib_unpack.rs`
- `src/worker/lld_driver.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- Mechanical `ExecutionOutcome::Completed` (`dtlto_fallback: false`, `dtlto_telemetry: None`) and `DtltoLinkLeaderConfig` (`transparent_dtlto: false`) literal updates (100% disjoint from Phase 3's `src/client/*`):
  - `src/guest/worker.rs`
  - `src/worker/bwrap.rs`
  - `src/worker/guest_verify.rs`
  - `tests/m2b_dtlto_link_leader_e2e.rs`
  - `tests/m6a1_tree_bundles_e2e.rs`
  - `tests/phase_b3a_guest_agent_e2e.rs`
  - `tests/phase_b3b_guest_streaming_and_bitcode_e2e.rs`
  - `tests/phase_b4a_vmm_launcher_and_driver_e2e.rs`

**Contracts:**

In `src/worker/bitcode.rs`:
- Add streaming O(1)-RAM ELF section span locator:
  ```rust
  /// Locates a named section (e.g. `b".llvmbc"`) inside an ELF32/ELF64 relocatable object
  /// spanning `[obj_offset .. obj_offset + obj_len)` in `reader` without loading the full object.
  /// Handles little/big-endian, `SHN_XINDEX` (`e_shnum == 0`, `e_shstrndx == 0xffff`), bounds caps
  /// (`e_shentsize <= 4096`, `shnum <= 65_536`, `.shstrtab <= 16 MiB`), streams section headers
  /// sequentially into a single reusable `e_shentsize`-byte buffer (true O(1) section-header RAM),
  /// validates `.shstrtab` (`sh_type != SHT_NOBITS`, `sh_flags & SHF_COMPRESSED == 0`, checked OOB
  /// via `checked_add`, `<= 16 MiB`), checks `SHF_COMPRESSED` (`0x800`) BEFORE skipping `sh_size == 0`,
  /// skips `SHT_NOBITS` / 0-size non-compressed sections, and fails closed (`Err`) on `SHF_COMPRESSED`,
  /// duplicate matching sections, or any OOB / integer-overflow spans (`checked_add` everywhere).
  /// Returns `Ok(Some((rel_section_offset, section_len)))` or `Ok(None)` if absent.
  pub fn find_elf_section_span_reader<R: std::io::Read + std::io::Seek>(
      reader: &mut R,
      obj_offset: u64,
      obj_len: u64,
      section_name: &[u8],
  ) -> anyhow::Result<Option<(u64, u64)>>
  ```

In `src/worker/rlib_unpack.rs`:
- Extend `unpack_rlibs_for_dtlto` signature with `extract_embedded_llvmbc: bool` (updating existing callers/tests to pass `false` for explicit `-C linker-plugin-lto`, `true` for transparent `-C lto=thin`!):
  - Cache `Vec<(RlibMemberKind, u64, u64)>` (storing `(kind, member.payload_offset, member.payload_len)` where `RlibMemberKind` is `RawBitcode`, `EmbeddedLlvmbc { rel_off: u64, len: u64 }`, or `NativeElf`) during Pass 1 so Pass 2 streams directly from cached spans without re-parsing ELF headers or scanning `ar` twice:
    - If `is_llvm_bitcode_reader(...)` -> `RawBitcode`.
    - Else verify 4-byte `\x7fELF` magic (fail closed `Fallback` if unknown non-ELF!).
    - If `extract_embedded_llvmbc`: call `bitcode::find_elf_section_span_reader(r, member.payload_offset, member.payload_len, b".llvmbc")`:
      - On `Err` (corrupt/compressed `.llvmbc`): fail closed with `UnpackRlibsError::Fallback(...)`.
      - On `Ok(Some((rel_off, len)))`: verify `is_llvm_bitcode_reader(r, member.payload_offset + rel_off, len)?`: if `true`, record `EmbeddedLlvmbc { rel_off, len }`; if `false` (non-bitcode `.llvmbc`), fail closed with `UnpackRlibsError::Fallback(...)`!
      - On `Ok(None)` (native C `.o`, `-C embed-bitcode=no`): record `NativeElf`.
    - If `!extract_embedded_llvmbc`: record `NativeElf`.
  - Pure-native `.rlib` optimization unchanged: if 0 `RawBitcode` and 0 `EmbeddedLlvmbc` members, pass original `.rlib` path through untouched!
  - In Pass 2: stream `EmbeddedLlvmbc { rel_off, len }` from `member.payload_offset + rel_off` of length `len` into the exact same `<dtlto_stage_dir>/<H>[_<n>].bc` staging path (with unified `max_staged_bytes` accounting!). `libcompiler_builtins*` and `libprofiler_builtins*` remain excluded before opening.

In `src/worker/lld_driver.rs`:
- Add `pub const ENV_LLD_DTLTO_TRANSPARENT: &str = "SHARDC_LLD_DTLTO_TRANSPARENT";`.
- Add `transparent_dtlto: bool` to private `DtltoDriverConfig` (parsed from `ENV_LLD_DTLTO_TRANSPARENT == "1"` inside `run_lld_driver_from_env`, **never** via `std::env::var` inside `run_lld_driver_inner` so unit tests stay pure and race-free!).
- Pass `dtlto_cfg.transparent_dtlto` as `extract_embedded_llvmbc` to `unpack_rlibs_for_dtlto`.
- **CRITICAL transparent fallback branch:**
  - If `dtlto.as_ref().is_some_and(|c| c.transparent_dtlto)` AND `dtlto_armed.is_none()` (e.g. unexpected flavor or bitcode IPC conflict while transparent mode is active): fail closed — call `send_cleanup_for_fallback_and_wait`, write the reason to `fallback_sentinel` (do NOT write `lld_fallback.txt` and do NOT spawn single-worker `rust-lld`), and return exit code `1`!
  - When `dtlto_cfg.transparent_dtlto == true` inside `if let Some(dtlto_cfg) = dtlto_armed`:
    - If `unpack_rlibs_for_dtlto` returns `Err(Fallback(reason))` OR `Ok(outcome)` with `outcome.staged_bitcode_count == 0` OR `rust-lld` exits non-zero with `fallback_sentinel` present:
      - Call `send_cleanup_for_fallback_and_wait(dtlto_cfg.ipc_sock, &reason)`.
      - Write/preserve `fallback_sentinel` with `reason` (do **NOT** delete the sentinel, do **NOT** write `lld_fallback.txt`, and do **NOT** re-spawn single-worker `rust-lld` on `original_lld_args`!).
      - Return non-zero exit code (`1`) so `rustc` exits non-zero and `executor.rs` performs the clean `attempt = 1` retry with original untranslated `-C lto=thin`!

In `src/worker/executor.rs` & `src/worker/runner.rs`:
1. **Execution-time arg rewrite helper (`rewrite_args_for_transparent_dtlto(args: &[String]) -> Vec<String>` in `executor.rs`):**
   - Scans `args` before `--`, skipping values of non-`-C` two-arg flags (including `-Z`, `--cfg`, `--crate-name`, `--crate-type`, `--emit`, `--extern`, `-A`/`-W`/`-D`/`-F`, `-L`, `-l`, `-o`, `--out-dir`, `--target`, etc. — matching `action_key::args_have_effective_thin_lto_only`), normalizes `-C <val>` / `-C<val>` / `--codegen <val>` / `--codegen=<val>` keys (`_` -> `-`), strips entries whose **exact normalized key** matches `matches!(norm_key.as_str(), "lto" | "linker-plugin-lto")` (never prefix-matching unrelated keys!), and appends `["-C", "linker-plugin-lto"]` before `--`.
2. **Env stripping & arming (`executor.rs` & `runner.rs`):**
   - Add `ENV_LLD_DTLTO_TRANSPARENT` to `should_strip_dtlto_env_key` (`executor.rs`) and non-ns env clearing!
   - Add `pub transparent_dtlto: bool` to `DtltoLinkLeaderConfig` (and `pub dtlto_fallback: bool`, `pub dtlto_telemetry: Option<crate::proto::DtltoJobTelemetry>` to `ExecutionOutcome::Completed`!).
   - In `runner.rs`:
     - In `find_matching_toolchain_inner` (no signature change!): compute `let require_dtlto_leader = crate::action_key::request_requires_dtlto_leader(req);` right next to `require_bundled_rust_lld`; when true, reject Darwin/MSVC targets and `is_microvm` (until M5), require `tc.info.supports_dtlto_leader && tc.info.supports_bundled_rust_lld`, and require the bundled `lld_bin` inside the sysroot.
     - Use `crate::dtlto_validate::parse_llvm_major(&req.llvm_version)`.
     - Arm `dtlto_config` for `(requires_bundled_rust_lld || is_transparent_dtlto)` with `transparent_dtlto: is_transparent_dtlto && !requires_bundled_rust_lld`.
     - Track `let dtlto_config_was_none = dtlto_config.is_none();` and when forwarding `ExecutionOutcome::Completed { dtlto_fallback, dtlto_telemetry, .. }` to `JobCompleted`, set `dtlto_fallback: dtlto_fallback || (is_transparent_dtlto && dtlto_config_was_none)` (defensive fail-closed if `dtlto_config` could not be armed!).
   - In `executor.rs`:
     - Compute `let is_transparent_dtlto_req = ctx.dtlto_config.as_ref().is_some_and(|c| c.transparent_dtlto);` (no changes to `ExecutionContext`!), initialize `let mut dtlto_fallback = is_transparent_dtlto_req && dtlto_cfg_armed.is_none();`, and gate the transparent arm of `dtlto_cfg_armed` on `is_transparent_dtlto_req && crate::action_key::args_have_effective_thin_lto_only(&ctx.normalized_args)` (armed only on `attempt == 0`!). Combined with `runner.rs` handling `is_transparent_dtlto && dtlto_config_was_none`, every unarmed path sets `dtlto_fallback = true`.
     - Extend the bundled-`rust-lld` check to also include `is_transparent_dtlto_req`.
     - Gate `executor.rs:4547` DTLTO env injection AND `executor.rs:4586-4587` `BwrapMountSpec` (`dtlto_host_dir`, `dtlto_sock_host_path`) on `dtlto_cfg_armed.is_some()` (when `dtlto_cfg_armed.as_ref().is_some_and(|c| c.transparent_dtlto)`, also inject `ENV_LLD_DTLTO_TRANSPARENT=1` and run `rustc` with `rewrite_args_for_transparent_dtlto(&expanded_args)`). Also gate `ENV_LLD_BOOST_IPC_SOCKET` on `lld_boost_listener.is_some()`.
3. **Post-exit transparent whole-link fallback inside `'attempt_loop` (`executor.rs`):**
   - Propagate `had_inflight_dtlto: bool` out of the wait loop (true if the child exited prematurely while a DTLTO batch/parking exchange was still in flight).
   - **CRITICAL ordering:** When `exit_code != 0 && attempt == 0 && !had_inflight_dtlto && dtlto_cfg_armed.as_ref().is_some_and(|c| c.transparent_dtlto)`, read confined `ctl/dtlto_fallback` sentinel via `safe_fs::read_confined_string_capped` **BEFORE** `lld_fallback.txt` / `LinkFallback` detection:
     - On `Ok(raw)`:
       1. Set `dtlto_fallback = true`, record bounded non-empty fallback reason into `dtlto_fallback_reason` telemetry.
       2. Unlink `ctl/dtlto_fallback` and `ctl/lld_fallback.txt` via `safe_fs::unlink_confined_file`.
       3. Clean `<job_dir>/dtlto` children AND wipe **all** files/dirs in `ctx.sandbox.emit_dir` via `safe_fs` (removing attempt-0 `.rcgu.o`/`.d` files).
       4. **Fully disarm DTLTO** by clearing ALL FOUR variables:
          `dtlto_cfg_armed = None; dtlto_dir_opt = None; dtlto_sock_path = None; dtlto_listener = None;`
          Ensure `lld_boost_listener` allows 1 boost connection on `attempt = 1` (`max_boost_accepts = 3` or fresh listener), and ensure `current_held_slots >= 1`.
       5. Set `attempt = 1; continue 'attempt_loop;` — runs `rustc` with original untranslated `-C lto=thin` and zero DTLTO env/mounts!
     - On `Err(e) if e.kind() == ErrorKind::NotFound`: fall through immediately (genuine Rust compile error or missing native lib `LinkFallback` works unchanged!).
     - On any other `Err(e)` (e.g. symlink escape / oversized sentinel): fail closed with `ExecutionOutcome::ExecutionError(...)`!
4. **Worker-side `DtltoJobTelemetry` wiring (`executor.rs` -> `runner.rs`):**
   - Track `dtlto_wall_ms` (measured around `Distribute`), `dtlto_local_fallback_jobs` (count of `compile_locally == true` jobs compiled in Tier-1), and `dtlto_fallback_reason` (recorded both on `CleanupForFallback { reason }` IPC messages and on `ctl/dtlto_fallback` sentinel reads) in `executor.rs`, return `dtlto_fallback` + `dtlto_telemetry` on `ExecutionOutcome::Completed`, and forward both onto `JobCompleted { dtlto_fallback, dtlto_telemetry, .. }` in `runner.rs`!

**Steps:**
1. Implement `find_elf_section_span_reader` in `src/worker/bitcode.rs`.
2. Extend `src/worker/rlib_unpack.rs` with `extract_embedded_llvmbc: bool` + single-pass `Vec<(RlibMemberKind, u64, u64)>` caching.
3. Update `src/worker/lld_driver.rs` for `DtltoDriverConfig.transparent_dtlto` (`ENV_LLD_DTLTO_TRANSPARENT`) + non-re-spawning transparent fallback.
4. Update `src/worker/executor.rs`, `src/worker/runner.rs`, and the 8 mechanical `ExecutionOutcome::Completed` / `DtltoLinkLeaderConfig` files for arg rewrite, `attempt = 1` transparent retry, `dtlto_fallback`, and worker-side `DtltoJobTelemetry`.
5. Add unit tests in `bitcode.rs`, `rlib_unpack.rs`, `lld_driver.rs`, `executor.rs`, and `runner.rs`.

**Tests:**
- `worker::bitcode::tests::find_elf_section_span_reader_handles_elf64_shn_xindex_and_rejects_compressed`: verifies valid `.llvmbc` span, absent `.llvmbc` -> `Ok(None)`, `SHT_NOBITS`/0-byte -> `Ok(None)`, 0-byte with `SHF_COMPRESSED` -> `Err`, `SHF_COMPRESSED` -> `Err`, corrupt/compressed `.shstrtab` -> `Err`, duplicate `.llvmbc` -> `Err`, and OOB -> `Err`.
- `worker::rlib_unpack::tests::unpack_rlibs_extracts_embedded_llvmbc_only_when_enabled_and_preserves_native_and_builtins`: verifies `extract_embedded_llvmbc = true` extracts `.llvmbc` from ELF `.o` members while keeping native-only C `.o` members in `native/`, excluding `libcompiler_builtins*`, and passing through pure-native `.rlib`s; verifies `extract_embedded_llvmbc = false` leaves ELF `.o` with `.llvmbc` untouched.
- `worker::lld_driver::tests::transparent_dtlto_fallback_preserves_sentinel_and_does_not_respawn_lld`: verifies that when `DtltoDriverConfig.transparent_dtlto == true` and unpack/distributor triggers fallback (or `dtlto_armed.is_none()`), `run_lld_driver_inner` sends `CleanupForFallback`, preserves `fallback_sentinel`, does NOT write `lld_fallback.txt`, does NOT re-spawn single-worker `rust-lld`, and exits non-zero (`1`).
- `worker::executor::tests::rewrite_args_for_transparent_dtlto_strips_all_lto_variants_and_preserves_rest`: verifies stripping `-C lto=thin`, `-Clto=fat`, `--codegen=lto=thin`, `--codegen lto=thin`, `-C linker_plugin_lto=off`, NOT stripping `--cfg -Clto=thin` or `-Z ...` or unrelated `-C lto_foo` keys, stopping at `--`, and appending `-C linker-plugin-lto`.
- `worker::runner::tests::find_matching_toolchain_require_dtlto_leader_gates_linux_ns_and_bundled_lld`: verifies `require_dtlto_leader = true` requires `supports_dtlto_leader && supports_bundled_rust_lld` + sysroot `lld_bin` and rejects Darwin/MSVC and `is_microvm`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- worker::bitcode::tests::find_elf_section_span worker::rlib_unpack::tests::unpack_rlibs_extracts_embedded_llvmbc worker::lld_driver::tests::transparent_dtlto_fallback worker::executor::tests::rewrite_args_for_transparent_dtlto worker::runner::tests::find_matching_toolchain_require_dtlto_leader` passes.

**Commit:** `feat(worker): add streaming .llvmbc extraction, transparent lto=thin rewrite, fallback retry, and telemetry`

---

## Phase 3: Client Transparent ThinLTO Eligibility, Exact Capability Matching & Daemon/Direct Plumbing

**Goal:** Enable default-on transparent `-C lto=thin` → `ThinLtoMode::TransparentDtlto` on Linux `ClientVirtualSysroot` `bin`/`--test` links (guarded by `ClientConfig::transparent_thinlto` and exact `(llvm_major, target_triple)` `ClusterCapabilities` matching in both daemon and direct `remote_exec.rs` paths) while keeping `-C lto=thin` untouched for local fallback and non-DTLTO remote linking.

**Edit:**
- `src/client/classify.rs`
- `src/client/daemon.rs`
- `src/client/remote_link.rs`
- `src/client/wrap.rs`
- `src/client/remote_exec.rs`
- `src/client/rustdoc_wrap.rs`
- `src/client/collect.rs`

**Contracts:**

In `src/client/classify.rs`:
- Add `pub transparent_thinlto_eligible_args: bool` to `ClassifiedRemote`:
  - At `classify.rs:2954`, compute:
    `matches!(remote_link_kind, RemoteLinkKind::Bin | RemoteLinkKind::Test) && crate::action_key::args_have_effective_thin_lto_only(&normalized_args) && crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&effective_target)`
    (MUST use `effective_target: &str`, NOT `target_triple: Option<String>`, so default native builds without `--target` work!).
  - Set `transparent_thinlto_eligible_args: false` on the 3 `RemoteLinkKind::None` literals (`classify.rs:2628, 2697, 2872`), on `rustdoc_wrap.rs:997`, on `collect.rs:4490, 4539`, and on test literals in `wrap.rs`.
- Never mutate `-C lto=thin` in `normalized_args` or client args (local fallback always sees the exact original `-C lto=thin`!).

In `src/client/daemon.rs` & `src/client/remote_link.rs`:
- Extend `ClusterCapabilities` (removing `Copy`, keeping `Clone`, `Default`, `Debug`, `PartialEq`, `Eq`, `Serialize`, `Deserialize`):
  - Keep existing `has_bundled_rust_lld_worker`, `has_dtlto_leader_worker`, `has_dtlto_clang_backend_worker` booleans AND add exact capability sets (serialized with `#[serde(default)]` on `DaemonResponse::TreeBundleWorker` for backward compatibility!):
    - `pub dtlto_leader_targets: Vec<(u32, String)>` — sorted, deduplicated `(llvm_major, target_triple)` pairs collected via `BTreeSet` from workers with `supports_tree_bundles` and a toolchain with `supports_dtlto_leader && supports_bundled_rust_lld && parse_llvm_major(&tc.llvm_version) >= 22`, filtered to `target_triple` in `SUPPORTED_DTLTO_TARGETS`.
    - `pub dtlto_peer_targets: Vec<(u32, String)>` — sorted, deduplicated `(llvm_major, target_triple)` pairs collected via `BTreeSet` from workers with `(w.sandbox_mode.is_empty() || w.sandbox_mode == crate::config::SANDBOX_MODE_LINUX_NS)` (allowing empty `sandbox_mode` for anonymized tenant status while rejecting `"none"` / `"kvm-microvm"`!) and `dtlto_clang_backends` (`llvm_major >= 22`), filtered to `target_triple` in `SUPPORTED_DTLTO_TARGETS`.
  - Helper `pub fn supports_transparent_dtlto_for(&self, llvm_major: u32, target_triple: &str) -> bool`: returns `llvm_major >= 22 && self.dtlto_leader_targets.iter().any(|(m, t)| *m == llvm_major && t == target_triple) && self.dtlto_peer_targets.iter().any(|(m, t)| *m == llvm_major && t == target_triple)`.
- In `src/client/remote_link.rs` (since `ClusterCapabilities` is no longer `Copy`):
  - Change `is_native_worker_glibc_compatible`, `should_prepare_base_sysroot`, `select_remote_link_mode`, `should_prepare_base_sysroot_opt`, and `select_remote_link_mode_opt` to borrow `&ClusterCapabilities` / `Option<&ClusterCapabilities>`, and change `DaemonSysrootRequest.caps` to `Option<&'a ClusterCapabilities>` (updating callers in `wrap.rs`, `remote_exec.rs`, `rustdoc_wrap.rs`, and `daemon.rs:7560` using `snap.capabilities.clone()`).
- Update `ClusterHostSnapshot::best_eligible_worker_speed` (`daemon.rs:2089–2118`):
  - Compute `let require_dtlto_leader = crate::action_key::request_requires_dtlto_leader(req);`.
  - Filter worker `w`: when `require_dtlto_leader`, require `w.sandbox_mode.is_empty() || w.sandbox_mode == crate::config::SANDBOX_MODE_LINUX_NS`.
  - Inside `parsed_link_mode == LinkMode::ClientVirtualSysroot`, check `if require_dtlto_leader` **FIRST** (before `require_darwin_lld` / `require_msvc_lld`):
    `crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&req.target_triple.as_str()) && tc.supports_dtlto_leader && tc.supports_bundled_rust_lld`.

In `src/client/wrap.rs` & `src/client/remote_exec.rs`:
- Shared eligibility predicate:
  - `config.client.transparent_thinlto` (`true` by default; `SHARDC_TRANSPARENT_THINLTO=0` disables),
  - `transparent_thinlto_eligible_args` (from `classified.transparent_thinlto_eligible_args`, plumbed into `DirectManifestEnvCtx` from `wrap.rs:4594` -> `remote_exec.rs:2041`!),
  - `selected_link_mode == Some(LinkMode::ClientVirtualSysroot)`,
  - `crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&target_triple.as_str())`,
  - `let llvm_major = crate::dtlto_validate::parse_llvm_major(&toolchain.llvm_version); llvm_major >= 22 && caps.supports_transparent_dtlto_for(llvm_major, &target_triple)`.
- **Daemon path (`wrap.rs`):**
  - Set `req.thinlto_mode = ThinLtoMode::TransparentDtlto as i32` when eligible; if NOT eligible, leave `ThinLtoMode::Default` so normal remote `-C lto=thin` linking proceeds unchanged (NEVER forces local fallback!).
  - **Zero forced local fallback on stale snapshots / mixed toolchains:** If an `Execute` attempt with `req.thinlto_mode == ThinLtoMode::TransparentDtlto as i32` fails with `UnavailableReason` indicating no eligible/compatible worker (and `!pipelined_emitted`), invalidate daemon cluster status (`dc.invalidate_cluster_status(&config.client.coordinator_url)`) and retry ONCE with `req.thinlto_mode = ThinLtoMode::Default as i32` before falling back locally!
- **Direct (no-daemon) path (`remote_exec.rs:2041–2345`):**
  - Plumb `pub transparent_thinlto_eligible_args: bool` on `DirectManifestEnvCtx`.
  - Inside `if selected == LinkMode::ClientVirtualSysroot` (`remote_exec.rs:2305–2338`, strictly BEFORE `'reactive: loop` at line 2342), evaluate the exact same eligibility check and set `req.thinlto_mode = ThinLtoMode::TransparentDtlto as i32`.
  - If the remote `Execute` with `req.thinlto_mode == ThinLtoMode::TransparentDtlto as i32` returns `UnavailableReason` indicating no eligible/compatible worker (`reason.to_ascii_lowercase().contains("no eligible")`), retry ONCE with `req.thinlto_mode = ThinLtoMode::Default as i32` before falling back locally!

**Steps:**
1. Expose `transparent_thinlto_eligible_args` (using `effective_target`) on `ClassifiedRemote` in `src/client/classify.rs` and update struct literals in `rustdoc_wrap.rs`, `collect.rs`, and `wrap.rs`.
2. Add exact `(llvm_major, target_triple)` `dtlto_leader_targets` / `dtlto_peer_targets` + `supports_transparent_dtlto_for` + `best_eligible_worker_speed` leader check in `src/client/daemon.rs`, and convert `src/client/remote_link.rs` helpers & `DaemonSysrootRequest.caps` to borrow `&ClusterCapabilities`.
3. Wire eligibility and one-shot `Default` retry on no-eligible-worker into both daemon path (`src/client/wrap.rs`) and direct path (`src/client/remote_exec.rs` via `DirectManifestEnvCtx`).
4. Add unit tests in `classify.rs` and `daemon.rs`.

**Tests:**
- `client::classify::tests::transparent_thinlto_eligibility_matrix`: verifies `-C lto=thin` on `bin`/`--test` (both with explicit `--target` and default native host without `--target`) is eligible while preserving literal `-C lto=thin` in `normalized_args`; rejects `cdylib`, `proc-macro`, `rlib`, `-C lto=fat`, bare `-C lto`, `-C linker-plugin-lto`, `-C instrument-coverage`, `-Z codegen-backend=cranelift`, and handles last-flag-wins (`-C lto=fat -C lto=thin` -> eligible).
- `client::daemon::tests::cluster_capabilities_matches_exact_llvm_major_and_target_triple`: verifies LLVM 22 client matches `(22, x86_64)` leader+peer, does NOT match LLVM 23-only peer, `aarch64`-only peer, or `"none"`-sandbox peer, round-trips through `DaemonResponse::TreeBundleWorker`, AND verifies legacy JSON `{"TreeBundleWorker":{"supported":true}}` still deserializes cleanly via `#[serde(default)]`.
- `client::daemon::tests::best_eligible_worker_speed_requires_dtlto_leader_for_transparent_dtlto`: verifies a faster worker with `supports_bundled_rust_lld = true, supports_dtlto_leader = false` is excluded for `ThinLtoMode::TransparentDtlto`, while a `linux-ns` worker with `supports_dtlto_leader = true` is selected.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- client::classify::tests::transparent_thinlto client::daemon::tests::cluster_capabilities_matches_exact client::daemon::tests::best_eligible_worker_speed_requires_dtlto_leader` passes.

**Commit:** `feat(client): enable default-on transparent -C lto=thin DTLTO eligibility and exact capability matching`

---

## Phase 4: Milestone 4 End-to-End Transparent `-C lto=thin` Integration Tests

**Goal:** Prove default-on transparent `-C lto=thin` Distributed + Cloud-Cached ThinLTO end-to-end on real multi-crate Linux Cargo/rustc builds with unmodified standard `.rlib`s, including PR-edit Cloud ThinLTO Object Cache hits, transparent whole-link fallback (`dtlto_fallback = true` skipping DTLTO AC write), and `SHARDC_TRANSPARENT_THINLTO=0` opt-out.

**Edit:**
- `tests/m4_transparent_thinlto_e2e.rs` (new file)

**Steps:**
1. Gate with `#![cfg(all(target_os = "linux", target_env = "gnu"))]`.
2. Reuse the host `(supports_dtlto_leader toolchain, host clang-<major>, bwrap)` discovery + `WorkerDtltoProxy` + `SANITIZED_ENV_VARS` pattern from `tests/m2b_dtlto_link_leader_e2e.rs` (extending `SANITIZED_ENV_VARS` to also include `"SHARDC_TRANSPARENT_THINLTO"` so host env never leaks into the test; all tests execute live on this host without skipping!).

**Tests:**
- `m4_transparent_lto_thin_distributes_unmodified_rlibs_and_hits_cloud_cache_on_pr_edit`: compiles a real 2-crate workspace (`lib_dep` compiled as a **standard unmodified Cargo `.rlib`** with default `-C embed-bitcode=yes`, ZERO `-C linker-plugin-lto`, plus `bin_app` compiled with `-C lto=thin` via `shardc` client -> Coordinator -> Link Leader + Peer Worker):
  1. Cold build: asserts `ExecuteRequest.thinlto_mode == TransparentDtlto`, peer compiled ThinLTO modules extracted from `lib_dep`'s `.llvmbc` + `bin_app` CGUs (`peer_tasks >= 2`), `ExecuteEvent.dtlto_telemetry` reports `jobs >= 2, misses >= 2, wall_ms > 0`, and the linked ELF binary runs and prints expected cross-crate output!
  2. PR edit (modify `bin_app`, keep `lib_dep` `.rlib` unmodified, clean `./target` binary): asserts Phase-1 Cloud ThinLTO Object Cache hits for unchanged `lib_dep` modules (`dtlto_hits >= 1`) while peer compiles only modified modules, and the updated binary executes cleanly!
- `m4_transparent_lto_thin_whole_link_fallback_retries_original_thin_lto_and_skips_dtlto_ac`: runs with `dtlto_transient_cas_max_bytes = 0` (forcing Coordinator batch rejection); asserts Link Leader wipes `emit_dir`, retries `rustc -C lto=thin` on `attempt = 1`, sets `JobCompleted.dtlto_fallback == true`, delivers a working binary to the client with `matched_action_key.is_none()`, and leaves the DTLTO Action Cache empty!
- `m4_transparent_thinlto_kill_switch_and_disqualifiers_bypass_dtlto`: verifies `SHARDC_TRANSPARENT_THINLTO=0` sends `ThinLtoMode::Default` (0 DTLTO batches, normal remote `-C lto=thin` link succeeds), and `-C instrument-coverage` / `cdylib` bypass `TransparentDtlto` cleanly.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --test m4_transparent_thinlto_e2e -- --nocapture` passes (all 3 tests run without skipping!).
- Full unit test suite `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib` passes.

**Commit:** `test(e2e): add Milestone 4 transparent -C lto=thin Distributed ThinLTO E2E tests`
