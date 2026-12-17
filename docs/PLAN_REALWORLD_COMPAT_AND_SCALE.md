# Plan: Real-World Compatibility & Scale-Tier Fixes (SurrealDB, Qdrant, Fuel Core, Biome)

## Summary

This plan resolves five real-world client/coordinator/worker compatibility bugs uncovered while benchmarking SurrealDB (`--profile devopt`), Qdrant (`--tests`), Fuel Core (`--bin fuel-core --release`), and Biome at 484+ cores: (1) auto-raising `RLIMIT_NOFILE` in `shardc cargo` and `shardc daemon` so Scale-tier `CARGO_BUILD_JOBS=512` does not fail with `os error 24: Too many open files` under Ubuntu's default soft limit (`1024`); (2) fixing Cargo `--config` flag shadowing so passing `--config ...` after a Cargo subcommand no longer wipes out `shardc`'s injected `build.target-dir` (`target/shardc`) and `build.rustdoc`; (3) moving C/C++ wrapper symlinks to `<client_bin_dir>/cc-wrap/cc` and `<client_bin_dir>/cc-wrap/c++` so `autotools` (`protobuf-src`) does not misparse `shardc-cc` as a GNU cross-compiler `--host` triple; (4) normalizing Linux `-C split-debuginfo=unpacked|packed` to `-C split-debuginfo=off` on remote builds so SurrealDB and Biome compile remotely with full bitcode CGU sharding and working self-contained debuginfo; and (5) staging the ancestor workspace root `Cargo.toml` at `/__shardc__/ws/Cargo.toml` (gated by a rolling-upgrade-safe worker capability `supports_ws_manifest`) so proc-macros using `proc-macro-crate` with `{ workspace = true }` dependencies (such as `surrealdb-expr`'s `js = { workspace = true }` → `rquickjs`) succeed on remote workers.

## Prerequisites

- Clean working tree on `main` at `7e2999f` or later (includes M18a/M18b, Linux `cdylib` remote linking, and `SOURCE_DATE_EPOCH=0` injection).
- `protoc` available in the build environment (required by `build.rs` when `proto/shardc.proto` changes in Phase 4).
- All 5 phases live in one git worktree branch (or parallel phase worktrees merged in dependency order) cut from `main`.

## Read first

- [src/client/cargo_cmd.rs](file:///home/sebastien/travaux/many-rusts/src/client/cargo_cmd.rs) — `parse_cargo_command` (`L542-641`), `extract_cargo_config_string` (`L645-687`), `ensure_cc_wrapper_symlinks` (`L854-871`), `resolve_explicit_cargo_target_dir_with_env` (`L1214-1244`), `run_cargo` (`L1306-1785`).
- [src/client/daemon.rs](file:///home/sebastien/travaux/many-rusts/src/client/daemon.rs) — `ClusterCapabilities` (`L1320-1404`), `DaemonResponse::TreeBundleWorker` IPC serialization (`L831-859`, `L6047-6062`, `L13586-13615`, `L24450-24556`), `best_worker_speed` (`L1520-1565`), `run_daemon_with_shutdown` (`L4883`).
- [src/cli.rs](file:///home/sebastien/travaux/many-rusts/src/cli.rs) — `parse_invocation` (`L702-746`).
- [src/client/cc_wrap.rs](file:///home/sebastien/travaux/many-rusts/src/client/cc_wrap.rs) — `is_wrapper_compiler_path` (`L135-172`).
- [src/client/remote_link.rs](file:///home/sebastien/travaux/many-rusts/src/client/remote_link.rs) — `is_split_debuginfo_remote_supported` (`L56-66`).
- [src/client/remote_exec.rs](file:///home/sebastien/travaux/many-rusts/src/client/remote_exec.rs) — `ensure_darwin_packed_split_debuginfo` & `finalize_remote_normalized_args` (`L1399-1482`), `DirectManifestEnvCtx` & `apply_direct_layout_and_env` (`L1493-1578`).
- [src/client/wrap.rs](file:///home/sebastien/travaux/many-rusts/src/client/wrap.rs) — split-debuginfo check (`L1634-1670`, `L6772-6783`), `clippy_conf_external` & `ws_rel` wiring (`L2245-2380`, `L2485-2610`, `L3240-3305`, `L3695-3770`).
- [src/client/rustdoc_wrap.rs](file:///home/sebastien/travaux/many-rusts/src/client/rustdoc_wrap.rs) — split-debuginfo check (`L740-767`), `build_rustdoc_normalized_args` (`L1016-1037`), `ws_rel` & `ExecuteRequest` (`L1995-2160`).
- [src/action_key.rs](file:///home/sebastien/travaux/many-rusts/src/action_key.rs) — `CANONICAL_WS_DIR` (`L25`), `is_valid_clippy_conf_canonical_path` (`L181`), `analyze_bitcode_sharding` (`L1230-1240`).
- [proto/shardc.proto](file:///home/sebastien/travaux/many-rusts/proto/shardc.proto) — `WorkerSummary` (`L244-264`), `WorkerRegister` (`L538-561`).
- [src/coordinator/validate.rs](file:///home/sebastien/travaux/many-rusts/src/coordinator/validate.rs) — `validate_clippy_conf_manifest` (`L255-294`).
- [src/coordinator/state.rs](file:///home/sebastien/travaux/many-rusts/src/coordinator/state.rs) — `WorkerEntry` (`L653`), registration (`L2027-2140`), status grouping (`L4528`, `L4745-4813`), scheduling filters (`L7422-7450`, `L7674-7695`, `L7767-7775`).
- [src/worker/sandbox.rs](file:///home/sebastien/travaux/many-rusts/src/worker/sandbox.rs) — manifest pre-scan (`L185-239`), `validate_canonical_rel_path` (`L601-637`).
- [src/worker/bwrap.rs](file:///home/sebastien/travaux/many-rusts/src/worker/bwrap.rs) — `canonical_ws_rel_dir` mounts (`L1242-1260`).
- [src/worker/executor.rs](file:///home/sebastien/travaux/many-rusts/src/worker/executor.rs) — `setup_non_ns_workspace_layout` (`L2052-2089`).

## What it is, and what it is not

**What works when this plan is done:**
- Running `shardc cargo` on a 512-core Scale cluster under Ubuntu's default `ulimit -n 1024` automatically raises soft `RLIMIT_NOFILE` up to `min(rlim_max, 65536)` (macOS-safe) in both `shardc cargo` and `shardc daemon`, preventing `Too many open files` errors.
- Passing `--config ...` anywhere before `--` (before or after the Cargo subcommand) preserves `shardc`'s injected `build.target-dir` (`target/shardc`) and `build.rustdoc` without shadowing, while still letting user `--config build.target-dir=...` take precedence.
- C/C++ wrapper symlinks are installed at `<client_bin_dir>/cc-wrap/cc` and `<client_bin_dir>/cc-wrap/c++`, so `autotools`-based crates (`protobuf-src` in Qdrant) no longer fail `./configure --host=...`; legacy `shardc-cc`/`shardc-cxx` dispatch remains supported.
- Linux builds with `-C split-debuginfo=unpacked` or `-C split-debuginfo=packed` (SurrealDB `--profile devopt`, Biome `dev`) compile, link, and bitcode-CGU-shard remotely with `-C split-debuginfo=off` (self-contained DWARF, working `gdb`/`lldb`, shared Action Cache with normal `off` builds).
- Workspace member crates whose `Cargo.toml` uses workspace inheritance (e.g. `surrealdb-expr` with `js = { workspace = true }` resolved via `proc-macro-crate`) receive the ancestor workspace root `Cargo.toml` at `/__shardc__/ws/Cargo.toml` on upgraded workers (both `linux-ns` / KVM microVM and non-ns), gated by `supports_ws_manifest` so rolling upgrades never fail against older workers.

**What is out of scope (and where it goes):**
- Native Linux Split DWARF `.dwo` / `.dwp` emission and thin-target `.dwo` stubbing (explicitly rejected by Decision D4 in favor of normalizing Linux `unpacked|packed` → `off`).
- Host GCC 15 header compatibility for old RocksDB (`librocksdb-sys 0.11.0+8.1.1` in Fuel Core) — that is an upstream C++17/`<cstdint>` issue that fails identically on stock `cargo`; handled in benchmark environment via `CXXFLAGS="-include cstdint"` or Clang/GCC 14.
- Staging arbitrary parent-directory files outside `Cargo.toml` (e.g. `include_str!("../../foo.txt")`) — already handled by reactive `real_manifest_dir_mount` retry.
- `ShardableLocalLink` (rare client-assembler local-link fallback) on Linux `split-debuginfo=unpacked|packed` — stays local fallback so local `rustc` never sees mismatched `.o`/`.dwo` expectations.

## Decisions this plan relies on

| ID | Summary | Source |
|---|---|---|
| **D1** | Raise soft `RLIMIT_NOFILE` to `65_536` clamped to `rlim_max` (best-effort, with macOS `EINVAL` fallback to `10_240`) in both `run_cargo` and `run_daemon_with_shutdown`. | User approval ("include all 5 fixes") |
| **D2** | Hoist all user `--config` flags (before `--`) to `parsed.inject_idx` (before the Cargo subcommand) whenever `shardc` injects `--config` flags, placing `build.target-dir` before user `--config` flags (user wins) and `build.rustdoc` after user `--config` flags (`shardc-rustdoc` wraps user rustdoc). | User approval (Q2) |
| **D3** | Install C/C++ wrapper symlinks at `<client_bin_dir>/cc-wrap/cc` and `<client_bin_dir>/cc-wrap/c++`; keep legacy `shardc-cc`/`shardc-cxx` argv[0] dispatch and compiler-skip checks for backward compatibility, and NEVER skip bare `"cc"`/`"c++"` by basename alone in `is_wrapper_compiler_path`. | User approval ("address them all") |
| **D4** | Rewrite Linux `-C split-debuginfo=unpacked\|packed` → `-C split-debuginfo=off` on remote execution (including `rustdoc --test`), preserving full bitcode CGU sharding and self-contained DWARF; no extra config toggle. | User answer to Q1 ("ok for option 1") |
| **D5** | Stage ancestor workspace root `Cargo.toml` at canonical manifest path `ws_manifest/Cargo.toml` (mounted read-only at `/__shardc__/ws/Cargo.toml` in `bwrap` and symlinked/linked to `<job_dir>/ws/Cargo.toml` in non-ns), gated by a new worker capability `supports_ws_manifest` for rolling-upgrade safety, and attached only when `ws_rel` is `Some(rel)` with `!rel.is_empty()` and the member crate's `Cargo.toml` references workspace inheritance (`.workspace` / `workspace = true`). | Codebase research + rolling-upgrade requirement |

## Versions

No new external dependencies are added. `libc = "0.2.191"` is already in `Cargo.toml:15`, and `toml` is already in `Cargo.toml`.

## Dependency Graph

```
        ┌───────────────────┐
        │     Phase 1       │  cargo_cmd.rs, daemon.rs, tests/cargo_config_env_e2e.rs
        │ RLIMIT + --config │
        └────┬─────────┬────┘
             │         │
             ▼         ▼
┌──────────────────┐  ┌──────────────────────────┐     ┌──────────────────────────────┐
│     Phase 2      │  │         Phase 4          │     │           Phase 3            │
│ cc-wrap/cc, c++  │  │ ws_manifest proto+coord  │     │ Linux split-debuginfo -> off │
│ cli, cargo_cmd,  │  │ + worker + daemon caps   │     │ remote_link, remote_exec,    │
│ cc_wrap          │  │ proto, coord/*, worker/* │     │ wrap, rustdoc_wrap,          │
└──────────────────┘  │ daemon.rs, tests/*       │     │ action_key, new E2E test     │
                      └────────────┬─────────────┘     └──────────────┬───────────────┘
                                   │                                  │
                                   └──────────────┬───────────────────┘
                                                  ▼
                                   ┌──────────────────────────────┐
                                   │           Phase 5            │
                                   │ ws_manifest client wiring    │
                                   │ + reactive retry + E2E tests │
                                   │ wrap, remote_exec,           │
                                   │ rustdoc_wrap, rewrite, E2E   │
                                   └──────────────────────────────┘
```

**Parallelism:**
- **Wave 1 (parallel):** Phase 1 and Phase 3 have completely disjoint **Edit** lists and can run in parallel.
- **Wave 2 (parallel, after Phase 1 merges):** Phase 2 and Phase 4 have disjoint **Edit** lists (except test structs in `cargo_cmd.rs` — **wait:** Phase 4 adds `supports_ws_manifest: false` to `WorkerSummary` struct literals in `src/client/cargo_cmd.rs`! So to keep Edit lists strictly disjoint, run **Phase 2 after Phase 1**, and **Phase 4 after Phase 2**, OR keep Phase 2 and Phase 3 in parallel while Phase 4 waits for Phase 2!).
  - Exact disjoint schedule:
    - **Wave 1 (parallel):** Phase 1 + Phase 3
    - **Wave 2:** Phase 2 (after Phase 1)
    - **Wave 3:** Phase 4 (after Phase 1, Phase 2, Phase 3 — touches `proto/shardc.proto` and `WorkerSummary`/`WorkerRegister` literals across `src/` & `tests/`)
    - **Wave 4:** Phase 5 (after Phase 3 & Phase 4)

---

## Phase 1: Raise `RLIMIT_NOFILE` and Fix Cargo `--config` Shadowing

**Goal:** Automatically raise soft `RLIMIT_NOFILE` in `shardc cargo` and `shardc daemon`, and hoist post-subcommand user `--config` flags so `shardc`'s injected `build.target-dir` and `build.rustdoc` are never shadowed by Cargo.

**Edit:**
- `src/client/cargo_cmd.rs`
- `src/client/daemon.rs`
- `tests/cargo_config_env_e2e.rs`

**Contracts & Exact Bodies:**

1. In `src/client/cargo_cmd.rs`, add helper `pub(crate) fn raise_nofile_rlimit(desired: u64)`:
```rust
/// Best-effort raises the current process's soft `RLIMIT_NOFILE` up to `desired`
/// (clamped to the hard limit `rlim_max`), preserving `rlim_max`.
/// On macOS, falls back to `10_240` if `desired` fails with `EINVAL` (exceeds
/// `kern.maxfilesperproc`). Never fails the caller.
pub(crate) fn raise_nofile_rlimit(desired: u64) {
    #[cfg(unix)]
    {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `cur` is a valid writable `libc::rlimit` struct.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur) } != 0 {
            return;
        }
        let clamp = |target: u64| -> libc::rlim_t {
            let t = libc::rlim_t::try_from(target).unwrap_or(libc::rlim_t::MAX);
            if cur.rlim_max == libc::RLIM_INFINITY {
                t
            } else {
                t.min(cur.rlim_max)
            }
        };
        let target = clamp(desired);
        if cur.rlim_cur >= target {
            return;
        }
        let next = libc::rlimit {
            rlim_cur: target,
            rlim_max: cur.rlim_max,
        };
        // SAFETY: `next` is a valid `libc::rlimit` with `rlim_cur <= rlim_max`.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) } != 0 {
            #[cfg(target_os = "macos")]
            {
                let fallback = clamp(10_240);
                if cur.rlim_cur < fallback && fallback < target {
                    let fallback_next = libc::rlimit {
                        rlim_cur: fallback,
                        rlim_max: cur.rlim_max,
                    };
                    // SAFETY: `fallback_next` is a valid `libc::rlimit` with `rlim_cur <= rlim_max`.
                    let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &fallback_next) };
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = desired;
}
```
Define `pub(crate) const CLIENT_DESIRED_NOFILE_LIMIT: u64 = 65_536;`.

2. In `src/client/cargo_cmd.rs`, add helper `pub fn splice_cargo_injected_configs(...) -> Vec<String>`:
```rust
/// Splices `default_configs` (placed before user `--config` flags so user values win)
/// and `override_configs` (placed after user `--config` flags so `shardc` wrappers win)
/// into `cargo_args` at `parsed.inject_idx`, hoisting any post-subcommand user `--config`
/// flags (before `--`) to `parsed.inject_idx` so Cargo never drops pre-subcommand
/// `--config` flags due to clap's global-option shadowing.
pub fn splice_cargo_injected_configs(
    cargo_args: &[String],
    parsed: &ParsedCargoCommand<'_>,
    default_configs: &[String],
    override_configs: &[String],
) -> Vec<String>
```
Exact algorithm for `splice_cargo_injected_configs`:
- If `default_configs.is_empty() && override_configs.is_empty()`, return `cargo_args.to_vec()`.
- Clamp `let inject_idx = parsed.inject_idx.min(cargo_args.len());`.
- Let `tc_offset = usize::from(extract_cargo_plus_toolchain(cargo_args).is_some()).min(inject_idx)`.
- Split `cargo_args[..inject_idx]` into:
  - `leading_prefix = &cargo_args[..tc_offset]` (optional `+<toolchain>`)
  - `pre_non_config` and `pre_user_configs`: scan `i` from `tc_offset` while `i < inject_idx`:
    - `--config <val>` (where `i + 1 < inject_idx && cargo_args[i + 1] != "--"`): push `"--config"` and `cargo_args[i + 1]` to `pre_user_configs`, advance by 2.
    - `--config=<val>`: push arg to `pre_user_configs`, advance by 1.
    - `--color <val>` / `-Z <val>` / `-C <val>` (where `i + 1 < inject_idx && cargo_args[i + 1] != "--"`): push both to `pre_non_config`, advance by 2.
    - Anything else: push to `pre_non_config`, advance by 1.
- Scan `cargo_args[inject_idx..]` into `hoisted_post_configs` and `post_remaining`:
  - If `parsed.subcommand.is_some()` and `inject_idx < cargo_args.len()`, push the subcommand token `cargo_args[inject_idx]` directly into `post_remaining` and start scanning at `i = inject_idx + 1`. Otherwise start at `i = inject_idx`.
  - While `i < cargo_args.len()`:
    - If `cargo_args[i] == "--"`: extend `post_remaining` with `&cargo_args[i..]` and break.
    - If `cargo_args[i] == "--config"`:
      - If `cargo_args.get(i + 1).is_some_and(|v| v != "--")`: push `"--config"` and `cargo_args[i + 1]` to `hoisted_post_configs`, `i += 2`, continue.
      - Else: extend `post_remaining` with `&cargo_args[i..]` and break.
    - If `cargo_args[i].starts_with("--config=")`: push `cargo_args[i]` to `hoisted_post_configs`, `i += 1`, continue.
    - If `cargo_args[i]` is a space-separated value-taking Cargo flag (`matches!(a, "-p" | "--package" | "--exclude" | "--bin" | "--example" | "--test" | "--bench" | "-F" | "--features" | "--target" | "--target-dir" | "-m" | "--manifest-path" | "--profile" | "--message-format" | "--artifact-dir" | "--out-dir" | "-j" | "--jobs" | "--color" | "-Z" | "-C" | "--lockfile-path")`) and `cargo_args.get(i + 1).is_some_and(|v| v != "--")` (NOTE: `--timings` is a boolean / optional `=` flag, NOT space-separated value-taking, so do NOT include `"--timings"` here): push both `cargo_args[i]` and `cargo_args[i + 1]` to `post_remaining`, `i += 2`, continue.
    - Otherwise push `cargo_args[i]` to `post_remaining`, `i += 1`.
- Assemble and return:
  `leading_prefix` + `pre_non_config` + `default_configs` + `pre_user_configs` + `hoisted_post_configs` + `override_configs` + `post_remaining`.

**Steps:**
1. Add `CLIENT_DESIRED_NOFILE_LIMIT` and `raise_nofile_rlimit` in `src/client/cargo_cmd.rs`. Call `raise_nofile_rlimit(CLIENT_DESIRED_NOFILE_LIMIT)` at the start of `run_cargo` (right after the `if config.client.disable` early return, before spawning the daemon or `cargo`).
2. In `src/client/daemon.rs`, call `crate::client::cargo_cmd::raise_nofile_rlimit(crate::client::cargo_cmd::CLIENT_DESIRED_NOFILE_LIMIT)` at the start of `run_daemon_with_shutdown` (around `L4883`).
3. In `src/client/cargo_cmd.rs`:
   - *(Already handled — no edit needed: `resolve_explicit_cargo_target_dir_with_env` at `L1214-1233` already calls `extract_cargo_config_string(cargo_args, cargo_args.len(), "build", "target-dir")`, so explicit `--config build.target-dir=...` anywhere before `--` is already recognized before `build.target-dir` injection.)*
   - Update `extract_cargo_config_string` call for `build.rustdoc` at `L1464` to pass `cargo_args.len()` instead of `parsed.inject_idx`, so post-subcommand `--config build.rustdoc="..."` is also captured into `SHARDC_REAL_RUSTDOC`.
   - Replace the single `injected_configs` Vec in `run_cargo` (`L1332`, `L1421`, `L1481`, `L1500-1509`) with `default_injected_configs` (for `build.target-dir`) and `override_injected_configs` (for `build.rustdoc`), and call `splice_cargo_injected_configs(cargo_args, &parsed, &default_injected_configs, &override_injected_configs)`.
4. Add unit tests in `src/client/cargo_cmd.rs` and E2E tests in `tests/cargo_config_env_e2e.rs`.

**Tests:**
- `raise_nofile_rlimit_raises_or_preserves_soft_limit_without_exceeding_hard` (unit test in `cargo_cmd.rs`: reads `getrlimit`, calls `raise_nofile_rlimit(CLIENT_DESIRED_NOFILE_LIMIT)`, verifies `rlim_cur <= rlim_max` and `rlim_cur >= min(65_536, rlim_max)` on Linux).
- `splice_cargo_injected_configs_hoists_post_subcommand_config_preserving_precedence` (unit test in `cargo_cmd.rs`: tests `+nightly` prefix, pre- and post-subcommand `--config` and `--config=`, `--timings --config ...` hoisting cleanly, `default_configs` before user `--config` and `override_configs` after user `--config`, `--` passthrough untouched, and value-taking flags like `--profile --config` not falsely hoisted).
- `cargo_config_after_subcommand_preserves_thin_target_dir_and_rustdoc_override` (E2E test in `tests/cargo_config_env_e2e.rs`: (a) runs `shardc cargo build --config 'profile.dev.opt-level=1'` against a tiny workspace and verifies Cargo writes into `target/shardc`, not `target/`; (b) using the fake-cargo harness mirroring Sub-case 3a at `L348-378`, runs `shardc cargo build --config 'build.rustdoc="/usr/bin/env"'` and verifies `SHARDC_REAL_RUSTDOC=/usr/bin/env` and final arg order `build.target-dir` < user `build.rustdoc` < injected `build.rustdoc` < `build`).

**Done when:**
- `cargo test --lib client::cargo_cmd::tests -- --test-threads=8` passes.
- `cargo test --test cargo_config_env_e2e -- --test-threads=4` passes.
- `cargo clippy --lib --test cargo_config_env_e2e` produces 0 new warnings in touched files.

**Commit:** `fix(cargo): raise RLIMIT_NOFILE and hoist --config flags to prevent shadowing`

---

## Phase 2: `autotools`-Safe C/C++ Wrapper Symlink Names (`cc-wrap/cc`, `cc-wrap/c++`)

**Goal:** Move C/C++ wrapper symlinks to `<client_bin_dir>/cc-wrap/cc` and `<client_bin_dir>/cc-wrap/c++` so `autotools` (`protobuf-src`) never strips `-cc` to synthesize a bogus `--host` triple, while preserving backward compatibility for legacy `shardc-cc`/`shardc-cxx`.

**Edit:**
- `src/cli.rs`
- `src/client/cargo_cmd.rs`
- `src/client/cc_wrap.rs`

**Contracts & Exact Bodies:**

1. `src/cli.rs` (`parse_invocation`, `L730-741`):
```rust
    if matches!(argv0_name, Some("shardc-cc" | "cc")) {
        return Ok(Invocation::CcWrapper {
            is_cxx: false,
            args: raw_args[1..].to_vec(),
        });
    }
    if matches!(argv0_name, Some("shardc-cxx" | "c++")) {
        return Ok(Invocation::CcWrapper {
            is_cxx: true,
            args: raw_args[1..].to_vec(),
        });
    }
```

2. `src/client/cargo_cmd.rs` (`ensure_cc_wrapper_symlinks`, `L854-871`):
```rust
pub(crate) const CC_WRAP_SUBDIR: &str = "cc-wrap";

/// Atomically creates or updates `<bin_dir>/cc-wrap/cc` and `<bin_dir>/cc-wrap/c++`
/// pointing to canonical `self_exe`. Using standard `cc`/`c++` basenames inside a
/// dedicated subdirectory prevents `autotools` from stripping a `-cc` suffix as a
/// GNU cross-compiler `--host` triple prefix.
pub fn ensure_cc_wrapper_symlinks(
    bin_dir: &Path,
    self_exe: &Path,
) -> anyhow::Result<(PathBuf, PathBuf)> {
    let cc_wrap_dir = bin_dir.join(CC_WRAP_SUBDIR);
    std::fs::create_dir_all(&cc_wrap_dir).with_context(|| {
        format!(
            "failed to create client cc-wrap directory {}",
            cc_wrap_dir.display()
        )
    })?;
    let canon_cc_wrap_dir =
        std::fs::canonicalize(&cc_wrap_dir).unwrap_or_else(|_| lexical_normalize(&cc_wrap_dir));
    let canon_self_exe =
        std::fs::canonicalize(self_exe).unwrap_or_else(|_| lexical_normalize(self_exe));
    let cc_link = install_wrapper_symlink(&canon_cc_wrap_dir, &canon_self_exe, "cc")?;
    let cxx_link = install_wrapper_symlink(&canon_cc_wrap_dir, &canon_self_exe, "c++")?;
    Ok((cc_link, cxx_link))
}
```

3. `src/client/cc_wrap.rs` (`is_wrapper_compiler_path`, `L135-172`):
- Import `crate::client::cargo_cmd::CC_WRAP_SUBDIR`.
- Keep existing checks for legacy basenames `Some("shardc-cc" | "shardc-cxx")`, `is_competing_wrapper_path(candidate)`, exact/canonical match against `self_exe`, and exact/canonical match against legacy `client_bin_dir.join("shardc-cc")` and `client_bin_dir.join("shardc-cxx")`.
- **Add** checks against `let cc_wrap_dir = client_bin_dir.join(CC_WRAP_SUBDIR);`:
  - Raw and lexically normalized match against `cc_wrap_dir.join("cc")` and `cc_wrap_dir.join("c++")`.
  - Canonical match against `cc_wrap_dir.join("cc")` and `cc_wrap_dir.join("c++")`.
  - Canonical parent-dir match (handles symlinked `bin_dir` such as macOS `/var` -> `/private/var` even if the symlink target itself differs): if `matches!(candidate.file_name().and_then(|s| s.to_str()), Some("cc" | "c++"))` and `let (Some(cand_parent), Ok(canon_wrap_dir)) = (candidate.parent().and_then(|p| std::fs::canonicalize(p).ok()), std::fs::canonicalize(&cc_wrap_dir))` and `cand_parent == canon_wrap_dir`, return `true`.
- **CRITICAL INVARIANT:** NEVER add `"cc"` or `"c++"` to the bare basename check — `/usr/bin/cc` and `/usr/bin/c++` MUST NOT be skipped!

**Steps:**
1. Update `parse_invocation` in `src/cli.rs` to dispatch `"cc"` (`is_cxx: false`) and `"c++"` (`is_cxx: true`) alongside `"shardc-cc"` and `"shardc-cxx"`.
2. Update `ensure_cc_wrapper_symlinks` in `src/client/cargo_cmd.rs` to create `<bin_dir>/cc-wrap/cc` and `<bin_dir>/cc-wrap/c++` using `CC_WRAP_SUBDIR`. Update the warning message at `L1727` if it hardcodes `shardc-cc`.
3. Update `is_wrapper_compiler_path` in `src/client/cc_wrap.rs` to skip `<client_bin_dir>/cc-wrap/cc` and `<client_bin_dir>/cc-wrap/c++` (raw, canonicalized, and canonicalized parent dir) while never skipping real `/usr/bin/cc` or `/usr/bin/c++`.
4. Update and expand unit tests in `src/cli.rs`, `src/client/cargo_cmd.rs`, and `src/client/cc_wrap.rs`.

**Tests:**
- `cli_dispatches_shardc_cc_and_cxx_before_wrapper_mode` (`src/cli.rs`): assert all 4 argv[0] names (`shardc-cc`, `shardc-cxx`, `cc`, `c++`, both bare and full paths like `/cache/cc-wrap/cc` and `/cache/cc-wrap/c++`) dispatch to `Invocation::CcWrapper` with the right `is_cxx`.
- `ensure_cc_wrapper_symlinks_and_env_gating_respects_all_user_cc_spellings` (`src/client/cargo_cmd.rs:2483-2566`): update assertions at `L2495-2516` so `bin_dir` contains `["cc-wrap"]`, `cc-wrap` contains `["c++", "cc"]`, and returned links equal `canon_cc_wrap.join("cc")` and `canon_cc_wrap.join("c++")` (no `-cc` suffix in the filename).
- `resolve_real_compiler_skips_wrapper_and_probe_cache_recovers_from_corrupt_json` (`src/client/cc_wrap.rs:2192-2258`): place `<bin_dir>/cc-wrap/cc` and `<bin_dir>/cc-wrap/c++` (including a symlink pointing to a distinct non-`self_exe` executable and via a symlinked `bin_dir` parent) BEFORE real fake `/fake_usr_bin/cc` and `/fake_usr_bin/c++` in `PATH`, and verify `resolve_real_compiler` skips the `cc-wrap` symlinks AND selects the real `cc`/`c++` for both `is_cxx = false` and `is_cxx = true`.

**Done when:**
- `cargo test --lib cli::tests -- --test-threads=8` passes.
- `cargo test --lib client::cargo_cmd::tests -- --test-threads=8` passes.
- `cargo test --lib client::cc_wrap::tests -- --test-threads=8` passes.
- `cargo test --test m8c1_cc_action_cache_e2e -- --test-threads=4` passes.

**Commit:** `fix(cc-wrap): use cc-wrap/cc and cc-wrap/c++ symlinks for autotools compatibility`

---

## Phase 3: Normalize Linux `-C split-debuginfo=unpacked|packed` to `off` Remotely

**Goal:** Rewrite Linux `-C split-debuginfo=unpacked|packed` to `-C split-debuginfo=off` on remote `rustc` and `rustdoc --test` executions so crates like SurrealDB (`--profile devopt`) and Biome compile, link, and bitcode-CGU-shard remotely with self-contained debuginfo.

**Edit:**
- `src/client/remote_link.rs`
- `src/client/remote_exec.rs`
- `src/client/wrap.rs`
- `src/client/rustdoc_wrap.rs`
- `src/action_key.rs`
- `tests/m13_shadow_taint_rebuild_e2e.rs`
- `tests/linux_split_debuginfo_e2e.rs` (new)

**Contracts & Exact Bodies:**

1. `src/client/remote_link.rs`:
```rust
/// Returns `true` if `split_debuginfo` is supported for remote execution on `target_triple`.
///
/// - `None | Some("off")`: supported everywhere.
/// - `Some("packed" | "unpacked")`:
///   - Always supported for metadata-only (`cargo check`) and Apple (`-apple-`) targets.
///   - Supported on Linux targets when `allow_linux_normalize_to_off` is `true` (the remote
///     client rewrites `-C split-debuginfo=unpacked|packed` to `-C split-debuginfo=off`).
///   - Rejected for `ShardableLocalLink` (`allow_linux_normalize_to_off == false`), where
///     local `rustc` links remote object shards directly.
pub(crate) fn is_split_debuginfo_remote_supported(
    mode: Option<&str>,
    target_triple: &str,
    is_metadata_only: bool,
    allow_linux_normalize_to_off: bool,
) -> bool {
    match mode {
        None | Some("off") => true,
        Some("packed" | "unpacked") => {
            is_metadata_only
                || target_triple.contains("-apple-")
                || (allow_linux_normalize_to_off && target_triple.contains("linux"))
        }
        Some(_) => false,
    }
}

/// Computes the `-C split-debuginfo=<mode>` override to force on remote normalized args, if any.
///
/// - Darwin remote-link builds with debuginfo enabled force `"packed"` (so `dsymutil` bundles).
/// - Non-metadata Linux builds requesting `"unpacked"` or `"packed"` force `"off"` so remote
///   compiles embed self-contained DWARF, keep bitcode CGU sharding eligible, and avoid broken
///   worker-local `/__shardc__/emit/*.dwo` references.
pub(crate) fn forced_remote_split_debuginfo_mode(
    split_debuginfo: Option<&str>,
    target_triple: &str,
    is_metadata_only: bool,
    is_remote_link: bool,
    debuginfo_enabled: bool,
) -> Option<&'static str> {
    if is_remote_link
        && crate::worker::toolchain::is_darwin_target(target_triple)
        && debuginfo_enabled
    {
        return Some("packed");
    }
    if !is_metadata_only
        && target_triple.contains("linux")
        && matches!(split_debuginfo, Some("unpacked" | "packed"))
    {
        return Some("off");
    }
    None
}
```

2. `src/client/remote_exec.rs`:
- Generalize `ensure_darwin_packed_split_debuginfo(args: &mut Vec<String>)` into `pub(crate) fn ensure_split_debuginfo_mode(args: &mut Vec<String>, mode: &str)` which strips all `-C split-debuginfo=...` / `--codegen split-debuginfo=...` / `-Csplit_debuginfo=...` before `--` and splices `["-C", format!("split-debuginfo={mode}")]` immediately before `--` (or at end).
- Change parameter `force_darwin_packed_split_debuginfo: bool` in `finalize_remote_normalized_args` (`L1461`) and `DirectManifestEnvCtx` (`L1508`) to `forced_split_debuginfo: Option<&'static str>` (calling `if let Some(mode) = forced_split_debuginfo { ensure_split_debuginfo_mode(&mut normalized_args, mode); }`).

3. `src/client/rustdoc_wrap.rs`:
- Import `ensure_split_debuginfo_mode` from `crate::client::remote_exec` (`L32-34`) and `forced_remote_split_debuginfo_mode` from `crate::client::remote_link` (`L35-43`).
- At `L757`, call `is_split_debuginfo_remote_supported(split_debuginfo.as_deref(), effective_target, false, true)`.
- Update `build_rustdoc_normalized_args` (`L1016-1037`) to exact signature:
  ```rust
  fn build_rustdoc_normalized_args(
      base_normalized_args: &[String],
      input_rs_arg_idx: usize,
      rel_rs_canonical: &str,
      ws_rel: Option<&str>,
      remap_args: &[String],
      extra_dep_args: &[String],
      forced_split_debuginfo: Option<&str>,
  ) -> Vec<String>
  ```
  and at the end of `build_rustdoc_normalized_args` call:
  ```rust
  if let Some(mode) = forced_split_debuginfo {
      ensure_split_debuginfo_mode(&mut out, mode);
  }
  out
  ```
- Compute `let forced_split_debuginfo = forced_remote_split_debuginfo_mode(remote.split_debuginfo.as_deref(), effective_target, false, false, remote.debuginfo_enabled);` once before `'bundle`, and pass `forced_split_debuginfo` to ALL 3 non-test call sites: initial (`L2107`), `out_dir_path_baked_in_output` reactive retry (`L2440`), and `src_dir_path_baked_in_output` reactive retry (`L2504`), plus unit test `L3377` (`None`).

4. `src/action_key.rs` (`L1231-1238`, defense-in-depth):
- In `analyze_bitcode_sharding`, tighten the non-Darwin branch from `split_debuginfo.as_deref() != Some("unpacked")` to `!matches!(split_debuginfo.as_deref(), Some("unpacked" | "packed"))` (since clients now rewrite Linux `unpacked|packed` to `off`, normalized requests pass `split_debuginfo_ok == true` and get full bitcode CGU sharding, while any legacy un-normalized Linux `packed` request is safely guarded too).

**Steps:**
1. Update `is_split_debuginfo_remote_supported` and add `forced_remote_split_debuginfo_mode` in `src/client/remote_link.rs`.
2. Generalize `ensure_darwin_packed_split_debuginfo` → `ensure_split_debuginfo_mode` and update `finalize_remote_normalized_args` (including its doc comment at `L1452-1453`) & `DirectManifestEnvCtx` in `src/client/remote_exec.rs`.
3. Update all call sites in `src/client/wrap.rs`:
   - Import `forced_remote_split_debuginfo_mode` from `crate::client::remote_link` (`L86-94`).
   - `L1634`: pass `allow_linux_normalize_to_off = true`.
   - `L2375`: replace `force_darwin_packed_split_debuginfo` with `forced_split_debuginfo = forced_remote_split_debuginfo_mode(classified.split_debuginfo.as_deref(), &target_triple, classified.is_metadata_only, is_remote_link, classified.debuginfo_enabled)`.
   - Pass `forced_split_debuginfo` to all `finalize_remote_normalized_args` calls (`L2586`, `L3281`, `L3359`, `L3437`, `L3724`) and `DirectManifestEnvCtx` construction (`L3807`), plus unit test call sites (`L13372`, `L13416`, `L13454`, `L13483`: `false` → `None`; `L14362`, `L14395`: `true` → `Some("packed")`).
   - `L6772` (`ShardableLocalLink`): pass `allow_linux_normalize_to_off = false` (stays local fallback).
   - Update existing unit tests in `src/client/wrap.rs` (`L9394-9436`) for the 4th parameter and Linux `unpacked`/`packed` behavior.
4. Update `src/client/rustdoc_wrap.rs` (`L32-43`, `L757`, `L1016-1037`, `L2107`, `L2440`, `L2504`, `L3377`) to accept Linux `unpacked`/`packed` and rewrite to `off` before sending to the worker (including across reactive retries), and add a unit test in `rustdoc_wrap.rs` verifying Linux `unpacked|packed` classification and normalization.
5. Tighten `src/action_key.rs:1237` to `!matches!(split_debuginfo.as_deref(), Some("unpacked" | "packed"))`.
6. Update `tests/m13_shadow_taint_rebuild_e2e.rs:1352-1357`: remove the stale `#[cfg(target_os = "linux")]` block that pushed `-C split-debuginfo=unpacked` solely to trigger early local fallback, so Linux uses the same unreachable-coordinator local-fallback path macOS already uses.
7. Create `tests/linux_split_debuginfo_e2e.rs` (gated with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` at line 1) verifying end-to-end Linux builds with `split-debuginfo = "unpacked"` and `split-debuginfo = "packed"` compile and link remotely with 0 `unsupported_split_debuginfo` fallbacks and hit the remote Action Cache on a clean rebuild.

**Tests:**
- Unit tests in `src/client/wrap.rs` (where existing `remote_link` unit tests live at `L7945`):
  - `is_split_debuginfo_remote_supported` matrix across `{None, "off", "unpacked", "packed", "bogus"} × {linux, darwin, windows} × {meta, compiled} × {allow_linux_normalize: true/false}`.
  - `forced_remote_split_debuginfo_mode` returns `Some("off")` for Linux compiled `unpacked`/`packed`, `None` for Linux `off`/`None`/metadata-only, `Some("packed")` for Darwin remote-link with debuginfo.
  - `finalize_remote_normalized_args` strips `-C split-debuginfo=unpacked` / `--codegen=split_debuginfo=packed` / `-Csplit-debuginfo=unpacked` before `--` and inserts `-C split-debuginfo=off` before `--`, preserving anything after `--`.
- Unit test in `src/client/rustdoc_wrap.rs`: verifies Linux `split-debuginfo=unpacked|packed` is accepted by classification and rewritten to `-C split-debuginfo=off` by `build_rustdoc_normalized_args`.
- Unit test in `src/action_key.rs`: `analyze_bitcode_sharding` accepts rewritten Linux `-C split-debuginfo=off` and rejects un-rewritten Linux `unpacked` and `packed`.
- Existing E2E test in `tests/m13_shadow_taint_rebuild_e2e.rs` continues to pass on Linux.
- E2E test in `tests/linux_split_debuginfo_e2e.rs`:
  - `linux_split_debuginfo_unpacked_and_packed_build_and_cache_remotely`: builds a 2-crate workspace (`lib` + `bin`) with `[profile.dev] debug = "line-tables-only"` and `split-debuginfo = "unpacked"` (and separately `"packed"`), verifies zero `unsupported_split_debuginfo` fallbacks, remote compilation + linking succeeds, produced binary executes cleanly, and second clean build hits Action Cache.

**Done when:**
- `cargo test --lib -- client::wrap::tests client::rustdoc_wrap::tests action_key::tests --test-threads=8` passes.
- `cargo test --test linux_split_debuginfo_e2e -- --test-threads=4` passes.
- `cargo test --test m13_shadow_taint_rebuild_e2e -- --test-threads=4` passes.

**Commit:** `feat(linux): normalize split-debuginfo=unpacked|packed to off for remote builds`

---

## Phase 4: Workspace Root `Cargo.toml` Staging (`ws_manifest/Cargo.toml`) — Proto, Coordinator, Worker & Daemon Capability

**Goal:** Add rolling-upgrade-safe worker capability `supports_ws_manifest`, coordinator validation & scheduling routing, and worker (`bwrap` / KVM microVM + non-ns) staging of `ws_manifest/Cargo.toml` at `/__shardc__/ws/Cargo.toml`.

**Edit:**
- `proto/shardc.proto`
- `src/action_key.rs`
- `src/coordinator/validate.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/worker/sandbox.rs`
- `src/worker/bwrap.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs` *(test struct literals only: 16 `WorkerSummary` literals + 1 `ClusterCapabilities` literal at `L11034`)*
- `src/client/doctor/mod.rs` *(struct literals only)*
- `src/client/doctor/workspace.rs` *(struct literals only)*
- `src/client/shadow.rs` *(struct literals only)*
- `src/client/cargo_cmd.rs` *(test struct literals only)*
- `tests/m14b2_rustdoc_backend_e2e.rs`, `tests/cpu_budget_and_cgroup_e2e.rs`, `tests/m13b1_sysroot_abstraction_e2e.rs`, `tests/m14a_remote_clippy_e2e.rs`, `tests/m14c_macos_rustdoc_doctor_telemetry_e2e.rs`, `tests/m9b1_worker_sandbox_and_validation_e2e.rs`, `tests/phase_b1_tenant_protocol_and_affinity_e2e.rs`, `tests/m11_prewarm_and_cross_glibc_e2e.rs`, `tests/m13d_macos_polish_and_dsym_e2e.rs` *(struct literals for new proto field only)*

*(Note: Verify every `WorkerSummary { ... }` and `WorkerRegister { ... }` struct literal across the workspace via `cargo check --all-targets` before committing; only add `supports_ws_manifest: false` to test literals that do not use `..Default::default()`.)*

**Contracts & Exact Bodies:**

1. `proto/shardc.proto`:
   - In `message WorkerSummary` (after `bool supports_out_dir_mount = 19;`):
     ```protobuf
     bool supports_ws_manifest = 20;
     ```
   - In `message WorkerRegister` (after `bool supports_out_dir_mount = 20;`):
     ```protobuf
     bool supports_ws_manifest = 21;
     ```

2. `src/action_key.rs`:
```rust
pub const WS_MANIFEST_CANONICAL_PATH: &str = "ws_manifest/Cargo.toml";

/// Returns `true` iff `canonical_path` is the exact allowed workspace-root manifest staging path.
pub fn is_valid_ws_manifest_canonical_path(canonical_path: &str) -> bool {
    canonical_path == WS_MANIFEST_CANONICAL_PATH
}

/// Returns `true` iff `ws_rel` is a non-root workspace member relative path that cannot collide
/// with staging the workspace root manifest at `/__shardc__/ws/Cargo.toml`.
pub fn can_stage_ws_manifest_for_rel(rel: &str) -> bool {
    !rel.is_empty() && rel != "Cargo.toml" && !rel.starts_with("Cargo.toml/")
}

/// Returns `true` if `req.input_manifest` contains a `ws_manifest/` entry.
pub fn request_has_ws_manifest(req: &ExecuteRequest) -> bool {
    req.input_manifest
        .iter()
        .any(|f| f.canonical_path == "ws_manifest" || f.canonical_path.starts_with("ws_manifest/"))
}
```

3. `src/coordinator/validate.rs`:
Add `validate_ws_manifest_manifest(manifest: &[InputFile], normalized_env: &[EnvVar]) -> Result<(), String>` called right after `validate_clippy_conf_manifest` inside `validate_execute_request_args_and_env_with_inline_limits` (`L223`):
- Scan `manifest` for entries where `entry.canonical_path == "ws_manifest" || entry.canonical_path.starts_with("ws_manifest/")`.
- Require:
  - `entry.kind == InputKind::Regular as i32`
  - `crate::action_key::is_valid_ws_manifest_canonical_path(&entry.canonical_path)` (exact `"ws_manifest/Cargo.toml"`)
  - `!entry.is_executable && entry.symlink_target.is_empty()`
  - At most one entry (reject duplicates)
  - `crate::action_key::canonical_ws_rel_dir_from_env(normalized_env)` (`src/action_key.rs:324`) is `Some(rel)` with `crate::action_key::can_stage_ws_manifest_for_rel(&rel)` (rejects when workspace layout is not active, when `rel == ""`, or when `rel` would collide with mounting `/__shardc__/ws/Cargo.toml` as a regular file).

4. `src/coordinator/state.rs`:
- Add `supports_ws_manifest: bool` to `WorkerSessionEntry` (`L632-655`, plus test literal at `L10042`), populated from `reg.supports_ws_manifest && reg.supports_workspace_layout` during `register_worker` (`L2027-2140`).
- Propagate `supports_ws_manifest` into `WorkerSummary` in both admin status (`L4528`) and tenant grouped status (`type GroupKey = (...)` at `L4703-4714`, plus tuple construction/destructuring at `L4739-4813`, so workers differing in `supports_ws_manifest` are not merged!).
- Add `requires_ws_manifest: bool` alongside `requires_workspace_layout: bool` in `RustWaiterSpec` (`L896-915`), `enqueue`/selection (`L1896`, `L3873`, `L7423`, `L7593`, `L7675`, `L7770`, `L7862`), computed via `crate::action_key::request_has_ws_manifest(req)`. Reject workers where `requires_ws_manifest && !worker.supports_ws_manifest`.

5. `src/worker/sandbox.rs`:
- In `materialize` pre-scan (`L186-215`): mirror `seen_clippy_conf` with `seen_ws_manifest`: validate `InputKind::Regular`, `is_valid_ws_manifest_canonical_path`, `!is_executable`, `symlink_target.is_empty()`, and no duplicates.
- In `validate_canonical_rel_path` (`L623-636`): allow `Some("ws_manifest") if crate::action_key::is_valid_ws_manifest_canonical_path(canonical_path) => Ok(path)` and reject any other `ws_manifest/*` path with an explicit error.

6. `src/worker/bwrap.rs` (`L1245-1260`):
- When `let Some(ws_rel) = spec.canonical_ws_rel_dir` and `crate::action_key::can_stage_ws_manifest_for_rel(ws_rel)`:
  - Right after creating `--dir /__shardc__/ws` and mounting `--ro-bind <job_dir>/src /__shardc__/ws/{ws_rel}`, check `let ws_manifest_host = spec.job_dir.join("ws_manifest").join("Cargo.toml");`:
  - If `ws_manifest_host.is_file()` (so existing bwrap unit tests with no `ws_manifest/Cargo.toml` see unchanged argv):
    ```rust
    let ws_manifest_host = spec.job_dir.join("ws_manifest").join("Cargo.toml");
    if ws_manifest_host.is_file() {
        args.push(OsString::from("--ro-bind"));
        args.push(ws_manifest_host.into_os_string());
        args.push(OsString::from(format!("{CANONICAL_PREFIX}/ws/Cargo.toml")));
    }
    ```
  - Note: Also check `src/guest/worker.rs` — since KVM microVM guests reuse `SandboxManager::materialize` + `build_bwrap_rustc_command` / `LocalProcessExecutor`, KVM workers inherit this automatically! Verify in `src/worker/runner.rs:3731-3732` that `supports_ws_manifest: true` is advertised by both `linux-ns`, `kvm-microvm`, and `none` workers (all of which support `supports_workspace_layout: true`).

7. `src/worker/executor.rs` (`setup_non_ns_workspace_layout`, `L2052-2089`):
- Inside the `else` branch (`!rel.is_empty()`), after creating the member symlink `<job_dir>/ws/<rel> -> ../../src`:
  ```rust
  if crate::action_key::can_stage_ws_manifest_for_rel(rel) {
      let ws_manifest_src = job_dir.join("ws_manifest").join("Cargo.toml");
      if ws_manifest_src.is_file() {
          let ws_manifest_dst = ws_dir.join("Cargo.toml");
          if let Err(link_err) = std::fs::hard_link(&ws_manifest_src, &ws_manifest_dst) {
              // Fall back to copy if hard links are unsupported across mounts,
              // keeping `canonicalize` at `<job_dir>/ws/Cargo.toml` (matching bwrap's `--ro-bind`).
              if let Err(copy_err) = std::fs::copy(&ws_manifest_src, &ws_manifest_dst) {
                  return Err(copy_err).with_context(|| {
                      format!(
                          "failed staging {} into {} (hard_link failed with: {link_err})",
                          ws_manifest_src.display(),
                          ws_manifest_dst.display()
                      )
                  });
              }
          }
      }
  }
  ```

8. `src/worker/runner.rs` (`L3731-3732`) & `src/client/daemon.rs`:
- `src/worker/runner.rs`: set `supports_ws_manifest: true` in `WorkerRegister` right after `supports_out_dir_mount` (`L3731`) / alongside `supports_workspace_layout: true` (`L3732`).
- `src/client/daemon.rs`:
  - Add `pub has_ws_manifest_worker: bool` to `ClusterCapabilities` (`L1331`), computed in `ClusterCapabilities::from_status` (`L1374`) as `status.workers.iter().any(|w| w.supports_ws_manifest && w.supports_workspace_layout)`.
  - Plumb `#[serde(default)] has_ws_manifest_worker: bool` through `DaemonResponse::TreeBundleWorker` (`L831-859`, constructed at `L6047-6062`, matched at `L13586-13615` and `L24466`; `#[serde(default)]` is required to preserve wire-compat with `matching_host_worker_and_cluster_capabilities_wire_unknown_and_legacy_compat`).
  - In `best_worker_speed` (`L1520-1565`, inside `.filter(|w| { ... })`), compute `let requires_ws_manifest = crate::action_key::request_has_ws_manifest(req);` and add `if requires_ws_manifest && !w.supports_ws_manifest { return false; }`.

**Steps:**
1. Add `supports_ws_manifest` to `WorkerSummary` and `WorkerRegister` in `proto/shardc.proto`.
2. Add `WS_MANIFEST_CANONICAL_PATH`, `is_valid_ws_manifest_canonical_path`, `can_stage_ws_manifest_for_rel`, and `request_has_ws_manifest` to `src/action_key.rs`.
3. Add `validate_ws_manifest_manifest` in `src/coordinator/validate.rs` and call it in `validate_execute_request_args_and_env_with_inline_limits`.
4. Wire `supports_ws_manifest` and `requires_ws_manifest` in `src/coordinator/state.rs` (`WorkerSessionEntry`, `RustWaiterSpec`, `GroupKey`, registration, status, worker selection, wait-queue wakeup).
5. Wire `ws_manifest/Cargo.toml` validation & staging in `src/worker/sandbox.rs`, `src/worker/bwrap.rs`, `src/worker/executor.rs`, and `supports_ws_manifest: true` in `src/worker/runner.rs`.
6. Wire `has_ws_manifest_worker` in `src/client/daemon.rs` (`ClusterCapabilities`, `DaemonResponse::TreeBundleWorker`, `best_worker_speed`) and add `supports_ws_manifest: false` (and `has_ws_manifest_worker: false`) to all remaining `WorkerSummary`/`WorkerRegister`/`ClusterCapabilities` literals across `src/` (including `src/client/wrap.rs`) and `tests/`.

**Tests:**
- Unit tests in `src/coordinator/validate.rs`: accepts valid `ws_manifest/Cargo.toml` when `CARGO_MANIFEST_DIR=/__shardc__/ws/crates/foo`; rejects when `CARGO_MANIFEST_DIR=/__shardc__/ws` (root), when `CARGO_MANIFEST_DIR=/__shardc__/ws/Cargo.toml`, when `CARGO_MANIFEST_DIR=/__shardc__/src`, when `kind != Regular`, when `is_executable == true`, when `symlink_target` non-empty, when duplicate, or when path is `ws_manifest/other.toml`.
- Unit tests in `src/coordinator/state.rs`: verifies `supports_ws_manifest` is clamped to `false` if `supports_workspace_layout == false`, tenant grouped status does not merge workers differing in `supports_ws_manifest`, and requests with `ws_manifest/Cargo.toml` route only to `supports_ws_manifest == true` workers.
- Unit tests in `src/worker/sandbox.rs`, `src/worker/bwrap.rs`, `src/worker/executor.rs`: verifies `sandbox::materialize` stages `ws_manifest/Cargo.toml` and rejects invalid paths; `bwrap` emits `--ro-bind <job_dir>/ws_manifest/Cargo.toml /__shardc__/ws/Cargo.toml` iff present and `!ws_rel.is_empty()`; `setup_non_ns_workspace_layout` materializes `<job_dir>/ws/Cargo.toml` (readable with matching bytes and canonicalizing to `<job_dir>/ws/Cargo.toml`).
- Unit tests in `src/client/daemon.rs`: `ClusterCapabilities::from_status` populates `has_ws_manifest_worker` accurately and `matching_host_worker_and_cluster_capabilities_wire_unknown_and_legacy_compat` continues to pass.

**Done when:**
- `cargo test --lib -- coordinator::validate::tests coordinator::state::tests worker::sandbox::tests worker::bwrap::tests worker::executor::tests client::daemon::tests::cluster_capabilities client::daemon::tests::matching_host_worker_and_cluster_capabilities_wire_unknown_and_legacy_compat --test-threads=8` passes.
- `cargo check --all-targets` passes with 0 errors.

**Commit:** `feat(ws-manifest): add supports_ws_manifest capability, validation, and worker staging`

---

## Phase 5: Workspace Root `Cargo.toml` — Client Collection, Reactive Retry & E2E Tests

**Goal:** Discover and attach the ancestor workspace root `Cargo.toml` as `ws_manifest/Cargo.toml` on workspace member crates using workspace inheritance (for daemon, direct, and rustdoc remote paths), strip it cleanly on reactive `real_manifest_dir_mount` retries, and prove `proc-macro-crate` with `{ workspace = true }` succeeds end-to-end.

**Edit:**
- `src/client/collect.rs`
- `src/client/wrap.rs`
- `src/client/remote_exec.rs`
- `src/client/rustdoc_wrap.rs`
- `src/client/rewrite.rs`
- `tests/path_leak_and_ws_layout_e2e.rs`

**Contracts & Exact Bodies:**

1. `src/client/collect.rs` — workspace root `Cargo.toml` discovery helper:
```rust
/// Discovered ancestor workspace root `Cargo.toml` ready to attach as `ws_manifest/Cargo.toml`.
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceRootManifest {
    pub(crate) host_path: PathBuf,
    pub(crate) digest: String,
    pub(crate) bytes: Vec<u8>,
}

/// Returns `true` when `member_cargo_toml` text appears to use Cargo workspace inheritance
/// (e.g. `foo.workspace = true`, `foo = { workspace = true, ... }`, or `version.workspace = true`).
pub(crate) fn cargo_toml_uses_workspace_inheritance(contents: &str) -> bool {
    let Ok(table) = toml::from_str::<toml::Table>(contents) else {
        // Conservative fallback on malformed/future TOML syntax: look for literal token.
        return contents.contains("workspace");
    };
    fn value_has_workspace_true(val: &toml::Value) -> bool {
        match val {
            toml::Value::Table(t) => {
                if t.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                    return true;
                }
                t.values().any(value_has_workspace_true)
            }
            toml::Value::Array(arr) => arr.iter().any(value_has_workspace_true),
            _ => false,
        }
    }
    value_has_workspace_true(&toml::Value::Table(table))
}

/// Discovers the ancestor workspace root `Cargo.toml` for a non-root workspace member crate:
/// 1. Normalizes paths against `cwd`: `let cwd_norm = lexical_normalize(cwd);` and
///    `let mdir_norm = lexical_normalize(&cwd_norm.join(manifest_dir));` (ensuring relative
///    `manifest_dir` produces an absolute `host_path` safe for daemon IPC).
/// 2. Reads `<mdir_norm>/Cargo.toml` (checking `fs::metadata` `is_file() && len() <= max_bytes`
///    before reading, and `bytes.len() as u64 <= max_bytes` after reading); returns `None` if
///    unreadable, if `<mdir_norm>/Cargo.toml` itself already defines a `[workspace]` table (it is
///    its own workspace root), or if `!cargo_toml_uses_workspace_inheritance(&member_toml)`.
/// 3. Walks `mdir_norm.ancestors().skip(1)` directly (always finding the nearest enclosing
///    `[workspace]`, even when a nested inner workspace is built from an outer `cwd`):
///    for each `<ancestor>/Cargo.toml`, checks `fs::metadata(&candidate)`
///    (`meta.is_file() && meta.len() <= max_bytes`) before `fs::read(&candidate)`, re-checks
///    `bytes.len() as u64 <= max_bytes` after reading (TOCTOU guard), verifies UTF-8 and that
///    parsed `toml::Table` has a `[workspace]` table
///    (`table.get("workspace").and_then(toml::Value::as_table).is_some()`).
/// 4. Computes BLAKE3 hex digest of the first matching candidate's bytes and returns
///    `Some(WorkspaceRootManifest { host_path: candidate, digest, bytes })`.
pub(crate) fn discover_workspace_root_manifest(
    manifest_dir: &Path,
    cwd: &Path,
    max_bytes: u64,
) -> Option<WorkspaceRootManifest>
```
Helper to attach/strip `ws_manifest/Cargo.toml` cleanly on an `ExecuteRequest` / `input_manifest`:
```rust
pub(crate) fn attach_ws_manifest_entry(
    input_manifest: &mut Vec<InputFile>,
    ws_manifest: &WorkspaceRootManifest,
) {
    remove_ws_manifest_entry(input_manifest);
    input_manifest.push(InputFile {
        canonical_path: crate::action_key::WS_MANIFEST_CANONICAL_PATH.to_string(),
        digest: ws_manifest.digest.clone(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        symlink_target: String::new(),
    });
    input_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));
}

pub(crate) fn remove_ws_manifest_entry(input_manifest: &mut Vec<InputFile>) {
    input_manifest.retain(|f| f.canonical_path != crate::action_key::WS_MANIFEST_CANONICAL_PATH);
}
```

2. **Attachment & Reactive Retry Rules (CRITICAL INVARIANTS):**
- **Daemon path (`src/client/wrap.rs`):**
  - Only attach `ws_manifest/Cargo.toml` when ALL of:
    1. `daemon_caps.is_some_and(|c| c.has_ws_manifest_worker)`
    2. `ws_rel.as_deref().is_some_and(crate::action_key::can_stage_ws_manifest_for_rel)`
    3. `manifest_dir` is `Some(mdir)` and `discover_workspace_root_manifest(mdir, cwd, config.client.max_source_bytes)` returns `Some(wm)`
    4. `collected.source_bytes.saturating_add(wm.bytes.len() as u64) <= config.client.max_source_bytes`
  - When attached: insert `wm.digest -> wm.host_path` into `collected.blob_paths`, add `wm.bytes.len() as u64` to `collected.source_bytes`, call `attach_ws_manifest_entry(&mut collected.input_manifest, &wm)`, update `t.set_input_files(collected.input_manifest.len() as u32)` after attachment, and set `mapping.ws_manifest_host_path = Some(wm.host_path.clone())`.
  - **On BOTH reactive retries that clear `ws_rel = None`:**
    - `manifest_env_key` retry (`src/client/wrap.rs:3248-3292`)
    - `canonical_src_path_leak` retry (`src/client/wrap.rs:3404-3448`)
    MUST call `remove_ws_manifest_entry(&mut req.input_manifest)` AND reset `mapping.ws_manifest_host_path = None` alongside `mapping.canonical_manifest_dir = None; mapping.canonical_ws_root = None;` (otherwise coordinator validation rejects `ws_manifest/Cargo.toml` without `canonical_ws_rel_dir`!).
  - **On `canonical_out_path_leak` retry (`L3359`):** `ws_rel` is preserved intact, so keep `ws_manifest/Cargo.toml` and `mapping.ws_manifest_host_path` unchanged.
- **Direct (non-daemon) path (`src/client/wrap.rs:3697-3815` + `src/client/remote_exec.rs:1493-1578, 1723, 1962-2276`):**
  - Discover `ws_manifest = manifest_dir.and_then(|mdir| discover_workspace_root_manifest(mdir, cwd, config.client.max_source_bytes)).filter(|wm| collected.source_bytes.saturating_add(wm.bytes.len() as u64) <= config.client.max_source_bytes)` in `wrap.rs` and pass ONLY `ws_manifest: Option<&'a WorkspaceRootManifest>` on `DirectManifestEnvCtx` (NOT `has_ws_manifest_worker`, because `caps` is probed later inside `try_remote_execute`).
  - Add `has_ws_manifest_worker: bool` as a parameter to `apply_direct_layout_and_env` (`src/client/remote_exec.rs:1513-1524`, mirroring `has_workspace_layout_worker: bool`) and pass `caps.has_ws_manifest_worker` at ALL **7** call sites: initial `L1723` plus the 6 reactive retries (`L1962`, `L2003`, `L2037`, `L2201`, `L2242`, `L2276`).
  - Inside `apply_direct_layout_and_env`:
    - Determine `let want_ws_manifest = has_ws_manifest_worker && ws_rel.as_deref().is_some_and(crate::action_key::can_stage_ws_manifest_for_rel) && manifest_env_ctx.ws_manifest.is_some();`.
    - Adjust `req.input_manifest`, `req.source_bytes`, and `mapping.ws_manifest_host_path` **idempotently**:
      - Let `had = crate::action_key::request_has_ws_manifest(req);`.
      - If `want_ws_manifest`, let `wm = manifest_env_ctx.ws_manifest.unwrap()`: call `attach_ws_manifest_entry(&mut req.input_manifest, wm)`; if `!had`, `req.source_bytes = req.source_bytes.saturating_add(wm.bytes.len() as u64)`; set `mapping.ws_manifest_host_path = Some(wm.host_path.clone())`.
      - Else: if `had`, call `remove_ws_manifest_entry(&mut req.input_manifest)` and `if let Some(wm) = manifest_env_ctx.ws_manifest { req.source_bytes = req.source_bytes.saturating_sub(wm.bytes.len() as u64); }`; set `mapping.ws_manifest_host_path = None`.
  - In `try_remote_execute` right after the initial `apply_direct_layout_and_env` (`L1723`): only insert `wm.digest -> wm.bytes` into `blobs` if `crate::action_key::request_has_ws_manifest(&req)` is `true` (so legacy workers without `supports_ws_manifest` never receive wasted `FindMissingBlobs`/uploads).
- **Rustdoc path (`src/client/rustdoc_wrap.rs:2040-2160, 2471-2515`):**
  - Mirror the daemon path: attach `ws_manifest/Cargo.toml` when `caps.is_some_and(|c| c.has_ws_manifest_worker)` and `ws_rel.as_deref().is_some_and(crate::action_key::can_stage_ws_manifest_for_rel)` and within `max_source_bytes`, update `t.set_input_files(collected.input_manifest.len() as u32)` after attachment, and set `mapping.ws_manifest_host_path = Some(wm.host_path.clone())`.
  - On the `result.embeds_canonical_src_path` reactive retry (`src/client/rustdoc_wrap.rs:2471-2515`, which clears `ws_rel = None`), call `remove_ws_manifest_entry(&mut req.input_manifest)` and set `mapping.ws_manifest_host_path = None`.
- **Path rewriting (`src/client/rewrite.rs`):**
  - Add `pub ws_manifest_host_path: Option<PathBuf>` (matching all existing `pub` fields on `PathMapping` at `L8-29`) to `PathMapping` (updating all 20 `PathMapping` struct literals in `rewrite.rs` [3], `rustdoc_wrap.rs` [1], and `wrap.rs` [16, including `ShardableLocalLink` at `L7148`]).
  - In `PathMapping::replacement_pairs` (`L68-103`, which returns `Vec<(Vec<u8>, Vec<u8>)>`): add `+ usize::from(self.ws_manifest_host_path.is_some())` to `Vec::with_capacity`, and when `self.ws_manifest_host_path` is `Some(ref p)`, push `(format!("{}/Cargo.toml", crate::action_key::CANONICAL_WS_DIR).into_bytes(), p.as_os_str().as_encoded_bytes().to_vec())` (since `replacement_pairs` sorts longest-prefix-first, `/__shardc__/ws/Cargo.toml` rewrites to `p` before `/__shardc__/ws` → `canonical_ws_root`).

**Steps:**
1. Implement `WorkspaceRootManifest`, `cargo_toml_uses_workspace_inheritance`, `discover_workspace_root_manifest`, `attach_ws_manifest_entry`, and `remove_ws_manifest_entry` in `src/client/collect.rs`.
2. Add `ws_manifest_host_path: Option<PathBuf>` to `PathMapping` in `src/client/rewrite.rs` and map `/__shardc__/ws/Cargo.toml` longest-prefix-first before `/__shardc__/ws`.
3. Wire `ws_manifest` discovery, attachment, `t.set_input_files` update, `mapping.ws_manifest_host_path`, and reactive-retry stripping in `src/client/wrap.rs` (daemon + direct paths), `src/client/remote_exec.rs` (`DirectManifestEnvCtx` + `apply_direct_layout_and_env` at all 7 call sites + conditional `blobs` insert in `try_remote_execute`), and `src/client/rustdoc_wrap.rs`.
4. Add unit tests in `src/client/collect.rs` and `src/client/rewrite.rs`, and an E2E test in `tests/path_leak_and_ws_layout_e2e.rs`.

**Tests:**
- Unit tests in `src/client/collect.rs`:
  - `cargo_toml_uses_workspace_inheritance` returns `true` for `dep.workspace = true`, `dep = { workspace = true, features = ["a"] }`, `[target.'cfg(...)'.dependencies] x = { workspace = true }`, `version.workspace = true`; returns `false` for plain non-workspace `Cargo.toml`.
  - `discover_workspace_root_manifest` finds ancestor `[workspace]` `Cargo.toml` (both when `cwd == ws_root`, when `cwd` is a nested subdir, and when `manifest_dir` is relative — returning an absolute `host_path`), returns `None` when `manifest_dir == ws_root` or member has no workspace inheritance, and returns `None` if root `Cargo.toml` exceeds `max_bytes`.
- Unit test in `src/client/rewrite.rs`: `/__shardc__/ws/Cargo.toml` rewrites to `ws_manifest_host_path` even when `cwd != ws_root`.
- E2E test in `tests/path_leak_and_ws_layout_e2e.rs`:
  - `e2e_ws_manifest_enables_proc_macro_workspace_dependency_lookup`: constructs a workspace with root `[workspace.dependencies] renamed_dep = { package = "actual_dep", path = "crates/actual_dep" }` and `[workspace.package] version = "0.1.0"`, a proc-macro crate that mimics `proc-macro-crate` (reads `CARGO_MANIFEST_DIR/Cargo.toml`, sees `renamed_dep = { workspace = true }`, walks ancestors to read workspace root `Cargo.toml`, and verifies `package = "actual_dep"`), a nested member crate `crates/nested/member` invoking the proc-macro, AND a second zero-dependency `--lib` (`rlib`) nested member crate `crates/nested/leaky_member` using `version.workspace = true` that invokes `env!` indirectly via a local `macro_rules!` wrapper (`macro_rules! grab_env { ($k:literal) => { env!($k) }; } pub fn leaked_dir() -> &'static str { grab_env!("CARGO_MANIFEST_DIR") }`) so `detect_direct_manifest_env_macro_key` (`src/client/env.rs:850-880`) returns `None` and Attempt 1 genuinely runs with `ws_rel = Some("crates/nested/leaky_member")` + `ws_manifest/Cargo.toml` attached. Verifies:
    1. `crates/nested/member` compiles remotely with `ws_manifest/Cargo.toml` staged and hits AC on a second clean build.
    2. Running `shardc cargo check --lib -p leaky_member` (which emits `--emit=dep-info,metadata` without `link`, so `.rmeta` pipelining is disabled and `pipelined_emitted` is guaranteed `None`) executes Attempt 1 with `ws_manifest/Cargo.toml` attached, hits `ManifestEnvDep("CARGO_MANIFEST_DIR")`, triggers reactive `real_manifest_dir_mount` Attempt 2 (stripping `ws_manifest/Cargo.toml` cleanly without coordinator validation error), completes remotely, and increases `coord.status().await.action_cache_entries` by **2** (proving both Attempt 1 and reactive Attempt 2 executed remotely).
    3. Gracefully omits `ws_manifest/Cargo.toml` when talking to a simulated legacy worker: on a fresh `TestCoordinator`, connect a lightweight `WorkerServiceClient` sending `WorkerRegister` with non-empty `worker_id: "legacy-no-ws-manifest".to_string()`, `toolchains` and `glibc_version` cloned from sub-part (1)'s `WorkerSummary`, `cpu_cores: 4`, `max_concurrent_jobs: 4`, `supports_tree_bundles: true`, `supports_workspace_layout: true`, `supports_ws_manifest: false`; read the initial `coordinator_to_worker::Msg::Registered`, trigger a single `lib` compilation of `crates/nested/leaky_member`, capture the incoming `coordinator_to_worker::Msg::AssignJob(assign)` (`proto/shardc.proto:796-825`), assert `assign.request.as_ref().unwrap().normalized_env` has `CARGO_MANIFEST_DIR = "/__shardc__/ws/crates/nested/leaky_member"` (confirming workspace layout is active) while `assign.request.as_ref().unwrap().input_manifest` omits `ws_manifest/Cargo.toml`, and send `worker_to_coordinator::Msg::JobError(JobExecutionError { job_id: assign.job_id, reason: "simulated".to_string() })` so the client finishes promptly.

**Done when:**
- `cargo test --lib -- client::collect::tests client::rewrite::tests client::wrap::tests client::rustdoc_wrap::tests --test-threads=8` passes.
- `cargo test --test path_leak_and_ws_layout_e2e -- --test-threads=4` passes.
- `cargo test --test remote_manifest_dir_mount_e2e -- --test-threads=4` passes.
- `cargo clippy --lib --test path_leak_and_ws_layout_e2e --test linux_split_debuginfo_e2e --test cargo_config_env_e2e` has 0 new warnings in touched files.

**Commit:** `feat(ws-manifest): stage ancestor workspace Cargo.toml for proc-macro-crate compatibility`
