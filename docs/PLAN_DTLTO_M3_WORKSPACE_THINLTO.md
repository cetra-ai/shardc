# Plan: Milestone 3 (M3) — Automatic Workspace-Only / Tiered ThinLTO (Lever 1)

## Summary

Milestone 3 adds opt-in automatic workspace-only ThinLTO (`shardc --thinlto-scope workspace [--thinlto-crate <name>...] cargo ...`, `SHARDC_THINLTO_SCOPE`, and `config.toml` `[client]` `thinlto_scope` / `thinlto_crates`). When `workspace` scope is active, `shardc` automatically strips LTO flags and injects `-C embed-bitcode=no` (without duplicating existing flags) on third-party registry/git library dependencies while preserving full ThinLTO on workspace crates, allowlisted hot crates, and final link units (`bin`, `cdylib`, `dylib`), plus isolates/validates Cargo target directories so switching between `full` and `workspace` can never silently link stale `.rlib`s.

## Prerequisites
- Clean `main` branch in `/home/sebastien/travaux/many-rusts` (`9ceca99` or later).
- Independent of M1 and M2 (zero overlapping production files with M1).
- Local Cargo checks MUST run with `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent`.

## Read first
- Design doc: `/home/sebastien/.gemini/antigravity/brain/42138922-a82d-4ac0-9c8f-a508b258668b/DESIGN_DTLTO_SCALE_AND_SPEED.md` (§3.4, D5, §6 M3)
- `src/cli.rs` (lines 55–80: top-level `Cli` flags `--thin-target`, `--no-cache`; lines 260–275: `Command::Cargo`)
- `src/config.rs` (lines 135–255: `ClientConfig`, `normalize_crate_name_list`; lines 790–820 & 950–965: env loading)
- `src/main.rs` (lines 680–708: `Cli` flag overrides onto `config.client`; lines 1135–1145: `Command::Cargo` dispatch)
- `src/client/collect.rs` (lines 2395–2455: `detect_is_workspace_crate`)
- `src/client/hydrate.rs` (lines 146–195: `resolve_hydration_log_target_root`)
- `src/client/wrap.rs` (lines 105–155: `error_wrap_output` import & `is_known_two_arg_flag`; lines 505–525: `crate_matches_hydrate_list`; lines 1455–1605: `run_wrap_traced`)
- `src/client/cargo_cmd.rs` (lines 920–1025: `is_non_project_cargo_invocation`, `resolve_cargo_thin_target_dir`; lines 1585–1625: `resolve_explicit_cargo_target_dir`; lines 1679–1930: `run_cargo`)

## What it is, and what it is not
- **What works when done:**
  - `shardc --thinlto-scope workspace cargo build --release ...` (or `SHARDC_THINLTO_SCOPE=workspace` / `config.toml` `thinlto_scope = "workspace"`) compiles third-party crates.io/git library deps to pure native `.rlib`s (`-C embed-bitcode=no`, 100% public/private AC-compatible) while keeping full ThinLTO/DTLTO on workspace crates, optional `--thinlto-crate <name>` allowlisted deps, and final link units.
  - Works transparently with both `-C linker-plugin-lto` and `-C lto=thin`, and applies identical rewritten args to both remote execution and local fallback.
  - Default remains `full` (100% unchanged behavior when not opted in).
  - Default target dirs are isolated per `(scope, allowlist)` and explicit `--target-dir` / direct `RUSTC_WRAPPER` builds validate a `.shardc-thinlto-scope` marker at Cargo's `<target_dir>` root to prevent silent stale-`.rlib` mixing.
- **Out of scope:**
  - Automatically altering Cargo `opt-level` or `codegen-units`.
  - Special-casing `./vendor/*` directories lacking `.cargo-ok` (uses existing `detect_is_workspace_crate`).
  - Changing `shardc hydrate` default target dir resolution (`src/client/hydrate.rs:4183` still resolves `target/shardc` unless `CARGO_TARGET_DIR` or an explicit path is passed).

## Decisions this plan relies on
| ID | Summary |
|---|---|
| Design D5 | Default `thinlto_scope = full`; top-level CLI flags placed before `cargo` (preserving `Command::Cargo` verbatim passthrough); reuse existing `detect_is_workspace_crate`, `normalize_crate_name_list`, and `crate_matches_hydrate_list`; never duplicate `-C embed-bitcode=no`; prevent Cargo fingerprint staleness via target-dir isolation + race-safe `.shardc-thinlto-scope` marker at `<target_dir>` root. |

## Versions
No new dependencies are added in Milestone 3.

## Phase Dependency Graph

```text
Phase 1 (ThinLtoScope config, env, top-level CLI flags & main.rs wiring)
   └──▶ Phase 2 (Third-party ThinLTO arg rewriter & wrap.rs integration)
          └──▶ Phase 3 (Target-dir scope isolation & .shardc-thinlto-scope marker)
```

| Phase | Files Edited |
|---|---|
| Phase 1 | `src/config.rs`, `src/cli.rs`, `src/main.rs` |
| Phase 2 | `src/client/wrap.rs` |
| Phase 3 | `src/client/cargo_cmd.rs`, `src/client/wrap.rs` |

All 3 phases run sequentially inside one M3 worktree while M1 runs in parallel in its own worktree (zero overlapping files with M1).

---

## Phase 1: `ThinLtoScope` Config, Env Vars & Top-Level CLI Flags

**Goal:** Add `ThinLtoScope` (`full` | `workspace`) and `thinlto_crates` to `ClientConfig`, env loading, `config.toml`, top-level `Cli` flags (before `cargo`), and `src/main.rs` override wiring.

**Edit:**
- `src/config.rs`
- `src/cli.rs`
- `src/main.rs`

### Contracts

1. **Config enum & fields (`src/config.rs`):**
```rust
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum ThinLtoScope {
    #[default]
    Full,
    Workspace,
}

impl ThinLtoScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Workspace => "workspace",
        }
    }
}

impl std::str::FromStr for ThinLtoScope {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "full" => Ok(Self::Full),
            "workspace" => Ok(Self::Workspace),
            other => Err(format!(
                "invalid thinlto_scope {other:?}: expected \"full\" or \"workspace\""
            )),
        }
    }
}
```
- On `ClientConfig` (with `#[serde(default)]`):
  - `pub thinlto_scope: ThinLtoScope,` (default `ThinLtoScope::Full`)
  - `pub thinlto_crates: Vec<String>,` (default `Vec::new()`)
- Exact body of `ClientConfig::thinlto_scope_fingerprint(&self) -> String`:
```rust
pub fn thinlto_scope_fingerprint(&self) -> String {
    if self.thinlto_scope == ThinLtoScope::Full {
        return "full".to_string();
    }
    let mut normalized = normalize_crate_name_list(&self.thinlto_crates);
    normalized.sort();
    normalized.dedup();
    if normalized.is_empty() {
        return "workspace".to_string();
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"shardc:thinlto-scope:v1\0");
    for name in &normalized {
        hasher.update(&(name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
    }
    let hex = hasher.finalize().to_hex();
    format!("workspace:{}", &hex[..8])
}
```

2. **Environment variable loading (`src/config.rs`):**
- Always normalize, sort, and dedup `config.client.thinlto_crates` via `normalize_crate_name_list` (right after TOML load, matching `thin_target_hydrate_crates` at line 803).
- `SHARDC_THINLTO_SCOPE`: if present and `!val.trim().is_empty()`, parse via `val.parse::<ThinLtoScope>()`, mapping error to `anyhow::anyhow!("invalid SHARDC_THINLTO_SCOPE={val:?}: {e}")` (empty/whitespace-only is ignored, matching `SHARDC_THIN_BINARIES`).
- `SHARDC_THINLTO_CRATES`: if present (even when `""`, so `SHARDC_THINLTO_CRATES=""` clears `config.toml`!), split on `,`, normalize via `normalize_crate_name_list`, sort, and dedup.

3. **Top-level `Cli` flags (`src/cli.rs`):**
- On `pub struct Cli` (next to `thin_target` / `no_thin_target`, `global = false` so `Command::Cargo` verbatim passthrough stays 100% intact!):
```rust
    /// Control which crates emit ThinLTO bitcode (`full` = all crates, `workspace` = workspace + allowlisted crates only).
    #[arg(long, value_enum, global = false)]
    pub thinlto_scope: Option<crate::config::ThinLtoScope>,
    /// Additional non-workspace crate name to keep ThinLTO enabled on when `--thinlto-scope workspace` is active (repeatable or comma-separated).
    #[arg(long = "thinlto-crate", global = false)]
    pub thinlto_crates: Vec<String>,
```

4. **`src/main.rs` CLI precedence (at lines 681–704 alongside `cli.thin_target` / `cli.no_thin_target`):**
- If `let Some(scope) = cli.thinlto_scope`, set `config.client.thinlto_scope = scope;`.
- If `!cli.thinlto_crates.is_empty()`, normalize `cli.thinlto_crates.iter().flat_map(|s| s.split(','))` via `normalize_crate_name_list`, sort, dedup, and assign to `config.client.thinlto_crates` (CLI overrides env/config).

### Steps
1. Add `ThinLtoScope`, `ClientConfig::{thinlto_scope, thinlto_crates}`, `ClientConfig::thinlto_scope_fingerprint`, and env loading (`SHARDC_THINLTO_SCOPE`, `SHARDC_THINLTO_CRATES`) in `src/config.rs`.
2. Add `--thinlto-scope` and repeatable `--thinlto-crate` to top-level `Cli` in `src/cli.rs`.
3. Apply `cli.thinlto_scope` and `cli.thinlto_crates` onto `config.client` in `src/main.rs:681-704`.

### Tests
- `config::tests::thinlto_scope_defaults_toml_env_normalization_and_fingerprint`: verifies default `Full`, TOML `thinlto_scope = "workspace"` + `thinlto_crates = ["arrow-arith", "databend_common"]`, env overrides (`SHARDC_THINLTO_SCOPE=full`, empty `SHARDC_THINLTO_SCOPE=""` ignored, `SHARDC_THINLTO_CRATES=""` clears TOML list, invalid `SHARDC_THINLTO_SCOPE=bogus` error mentions `SHARDC_THINLTO_SCOPE`), and deterministic `thinlto_scope_fingerprint()` (`"full"`, `"workspace"`, `"workspace:<8hex>"` invariant under order/dash/duplicate differences, and `"workspace"` when `thinlto_crates` has only blank entries).
- `cli::tests::cli_parses_thinlto_scope_and_crates_before_cargo_preserving_passthrough`: verifies `shardc --thinlto-scope workspace --thinlto-crate arrow-arith --thinlto-crate tonic,hyper cargo build --release --help` parses top-level flags while forwarding `["build", "--release", "--help"]` verbatim to `Command::Cargo`.

### Done when
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib thinlto_scope_defaults_toml_env
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib cli_parses_thinlto_scope
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib cli_cargo_and_wrap_pass_help_and_version_verbatim
```

**Commit:** `dtlto(m3): add --thinlto-scope and --thinlto-crate config, env, and CLI flags`

---

## Phase 2: Third-Party ThinLTO Arg Rewriter & Wrapper Integration

**Goal:** Rewrite third-party library crate `rustc` invocations under `ThinLtoScope::Workspace` to strip LTO flags and inject `-C embed-bitcode=no` (without duplicating flags), consistently across remote classification, action-keying, and local fallback.

**Edit:**
- `src/client/wrap.rs`

### Contracts

```rust
/// Rewrites `rustc` arguments for `ThinLtoScope::Workspace` on third-party library crates.
/// Returns `None` when no rewrite applies (scope is `Full`, standalone rustc without
/// `CARGO_MANIFEST_DIR`, workspace crate, allowlisted crate, `@response` file present, `--test`,
/// `-C prefer-dynamic` with `lib`, proc-macro, build script, or invocation emitting any linkable
/// crate type such as `bin`/`cdylib`/`dylib`/`staticlib`/`sdylib`).
pub(crate) fn rewrite_thinlto_scope_args(
    args: &[String],
    config: &crate::config::ClientConfig,
    manifest_dir: Option<&Path>,
    client_env: &HashMap<String, String>,
) -> Option<Vec<String>>
```

- **Exact codegen-option helper (`src/client/wrap.rs`):**
```rust
fn is_codegen_off_value(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "no" | "off" | "false" | "n")
}

/// Returns `(strip_this_opt, is_embed_bitcode_no)` for the value after `-C` / `--codegen`.
fn classify_thinlto_codegen_opt(opt: &str) -> (bool, bool) {
    let (raw_key, rhs) = match opt.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (opt, None),
    };
    let norm_key = raw_key.replace('_', "-");
    match norm_key.as_str() {
        "lto" => {
            let strip = rhs.is_none_or(|v| !is_codegen_off_value(v));
            (strip, false)
        }
        "linker-plugin-lto" => {
            let strip = rhs.is_none_or(|v| !is_codegen_off_value(v));
            (strip, false)
        }
        "embed-bitcode" => match rhs {
            Some(v) if is_codegen_off_value(v) => (false, true),
            _ => (true, false),
        },
        _ => (false, false),
    }
}

fn parse_prefer_dynamic_opt(opt: &str) -> Option<bool> {
    let (raw_key, rhs) = match opt.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (opt, None),
    };
    (raw_key.replace('_', "-") == "prefer-dynamic")
        .then(|| rhs.is_none_or(|v| !is_codegen_off_value(v)))
}
```
- **Exact eligibility & rewriting steps:**
  1. If `config.thinlto_scope != ThinLtoScope::Workspace`, return `None`.
  2. If `manifest_dir.is_none() || crate::client::collect::detect_is_workspace_crate(manifest_dir, client_env)`, return `None`.
  3. First pass over `args` stopping at `"--"` (record `double_dash_idx: Option<usize>`):
     - If any arg before `"--"` starts with `'@'`, return `None` (cannot safely rewrite when LTO flags may hide inside `@file.rsp`).
     - If arg is `"--test"`, return `None`.
     - Parse `--crate-name <val>` / `--crate-name=<val>` (last occurrence wins).
     - Parse `--crate-type <val>` / `--crate-type=<val>` (split on `,`, collect all types).
     - Track `prefer_dynamic: bool` (default `false`): when `-C <opt>` / `-C<opt>` / `--codegen <opt>` / `--codegen=<opt>` yields `Some(val)` from `parse_prefer_dynamic_opt(opt)`, set `prefer_dynamic = val`.
     - For any other two-arg flag matched by existing `is_known_two_arg_flag(arg)` (`src/client/wrap.rs:112`), skip the following value token so flag values are never misparsed!
     - Handle dangling trailing `-C` / `--codegen` / `--crate-name` / `--crate-type` without panicking.
  4. Eligibility checks after Pass 1:
     - If `crate_types.is_empty()` or ANY `ct` is NOT in `["lib", "rlib"]`, return `None`.
     - If `prefer_dynamic && crate_types.contains(&"lib")`, return `None`.
     - If `crate_name.as_deref().is_some_and(|n| n.starts_with("build_script_"))`, return `None`.
     - If `crate_matches_hydrate_list(crate_name.as_deref(), &config.thinlto_crates)`, return `None` (reuses `crate_matches_hydrate_list` at `src/client/wrap.rs:509`, which accepts `Option<&str>` and normalizes `-` and `_` on both sides!).
  5. Second pass over `args` building `rewritten: Vec<String>` (scanning options only up to `double_dash_idx.unwrap_or(args.len())`, copying `"--"` and everything after verbatim at the end!):
     - Handle all 4 codegen forms **first** (before checking `is_known_two_arg_flag`, since `is_known_two_arg_flag` includes `"-C"` and `"--codegen"`!):
       - `"-C"` or `"--codegen"` followed by `opt`: call `classify_thinlto_codegen_opt(opt)`. If `strip`, skip both tokens and set `stripped_any = true`; else push both and update `already_has_embed_bitcode_no |= is_eb_no`. (If dangling at end, push verbatim.)
       - `arg.strip_prefix("-C")` (non-empty) or `arg.strip_prefix("--codegen=")`: call `classify_thinlto_codegen_opt(opt)`. If `strip`, skip token and set `stripped_any = true`; else push token and update `already_has_embed_bitcode_no |= is_eb_no`.
     - For any **other** two-arg flag matched by `is_known_two_arg_flag(arg)`, copy both the flag and its following value verbatim.
     - Before copying `"--"` and trailing positional args (if any): if `!already_has_embed_bitcode_no`, push `"-C"` and `"embed-bitcode=no"`.
     - If `!stripped_any && already_has_embed_bitcode_no`, return `None` (zero change — preserves exact original slice and 100% public crates.io AC hits!).
     - Otherwise return `Some(rewritten)`.
  6. **Placement in `run_wrap_traced` (`src/client/wrap.rs`):**
     - Right after `manifest_dir` is computed (~line 1528) and BEFORE `classify_args` and BEFORE all fallback `run_local_with_dag` calls:
       ```rust
       let scoped_args: Cow<'_, [String]> = match rewrite_thinlto_scope_args(
           args,
           &config.client,
           manifest_dir,
           client_env,
       ) {
           Some(rewritten) => Cow::Owned(rewritten),
           None => Cow::Borrowed(args),
       };
       let args: &[String] = &scoped_args;
       ```

### Steps
1. Implement `is_codegen_off_value`, `classify_thinlto_codegen_opt`, `parse_prefer_dynamic_opt`, and `rewrite_thinlto_scope_args` in `src/client/wrap.rs`.
2. Wire `rewrite_thinlto_scope_args` into `run_wrap_traced` right after `manifest_dir` normalization (line ~1528), rebinding `args` for both remote classification/action-keying and local fallback.

### Tests
- `client::wrap::tests::rewrite_thinlto_scope_strips_all_codegen_forms_and_inserts_before_double_dash`: verifies registry crate with `-C linker-plugin-lto`, `-Clto=thin`, `--codegen embed_bitcode=yes`, `--codegen=linker_plugin_lto=true`, followed by `-- src/lib.rs` strips all of them and inserts `"-C", "embed-bitcode=no"` **before** `"--"`.
- `client::wrap::tests::rewrite_thinlto_scope_preserves_existing_embed_bitcode_no_without_duplicating`: verifies a registry crate that already has `-C embed-bitcode=no` and `-C lto=off` returns `None` (zero duplicate flag, preserving public crates.io AC hits).
- `client::wrap::tests::rewrite_thinlto_scope_keeps_workspace_standalone_allowlisted_rsp_test_and_linkable`: verifies returns `None` for (a) `manifest_dir = None` (standalone `rustc`), (b) workspace crate & sibling `path = "../other"`, (c) allowlisted `thinlto_crates = vec!["arrow-arith"]` (even un-normalized!) matched against `--crate-name arrow_arith`, (d) `@args.rsp`, (e) `--test`, (f) `-C prefer-dynamic` with `--crate-type lib`, (g) `--crate-type proc-macro`, `--crate-type bin`, `--crate-type rlib,cdylib`, `build_script_custom`, and `ThinLtoScope::Full`.

### Done when
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib rewrite_thinlto_scope
```

**Commit:** `dtlto(m3): rewrite third-party library crate args under --thinlto-scope workspace`

---

## Phase 3: Cargo Target-Dir Scope Isolation & `.shardc-thinlto-scope` Marker Validation

**Goal:** Prevent silent stale-`.rlib` mixing in Cargo `<target_dir>` when switching between `full` and `workspace` (or changing `--thinlto-crate`), for both `shardc cargo` and direct `RUSTC_WRAPPER` usage, safely under concurrent `-j N` builds.

**Edit:**
- `src/client/cargo_cmd.rs`
- `src/client/wrap.rs`

### Contracts

1. **Scope marker & target-dir isolation helpers (`src/client/cargo_cmd.rs`):**
```rust
pub(crate) const THINLTO_SCOPE_MARKER_FILE: &str = ".shardc-thinlto-scope";

/// Returns the managed default target subdirectory name for `client`:
/// - `ThinLtoScope::Full` -> `"shardc"`
/// - `ThinLtoScope::Workspace` with empty allowlist -> `"shardc-ws"`
/// - `ThinLtoScope::Workspace` with allowlist `"workspace:<8hex>"` -> `"shardc-ws-<8hex>"`
pub(crate) fn thinlto_scope_target_subdir(client: &crate::config::ClientConfig) -> String

/// Returns `true` iff `target_dir` already contains compiled Rust library artifacts (`.rlib` or
/// `.rmeta` files) inside any `<target_dir>/<profile>/deps/` or
/// `<target_dir>/<triple>/<profile>/deps/` directory (handles arbitrary custom Cargo profiles
/// and does NOT false-positive on empty `<profile>/deps/` dirs created by Cargo before spawning
/// the first `RUSTC_WRAPPER` process).
pub(crate) fn has_existing_cargo_build_artifacts(target_dir: &Path) -> bool

/// Race-safely validates or initializes `<target_dir>/.shardc-thinlto-scope` for `expected_fp`.
/// - Writes `format!("{expected_fp}\n")` atomically and compares `existing.trim() == expected_fp`.
/// - If marker exists and matches `expected_fp`: Ok(()).
/// - If marker exists and mismatches: Err with clear remediation message naming both scopes and
///   suggesting a distinct `--target-dir` or `cargo clean`.
/// - If marker is absent:
///   - If `expected_fp != "full"` and `has_existing_cargo_build_artifacts(target_dir)`: treats the
///     unmarked dir as `"full"` and returns Err with the remediation message.
///   - Otherwise ensures `target_dir` exists (`create_dir_all`), writes the complete
///     `format!("{expected_fp}\n")` payload to a unique temp file
///     `.shardc-thinlto-scope.tmp.<pid>.<uuid>` (flushed and closed), and publishes it atomically
///     via `std::fs::hard_link(&tmp, &marker)` on all platforms (atomic on Unix & Windows NTFS,
///     eliminating 0-byte read races under `-j N` concurrency). Always removes `tmp` before
///     returning. On `ErrorKind::AlreadyExists`, re-reads `marker` (guaranteed fully written) and
///     verifies `existing.trim() == expected_fp`, returning Err on mismatch without clobbering.
///     Only if `hard_link` fails with a non-`AlreadyExists` unsupported-FS error (e.g. FAT/exFAT)
///     falls back to `std::fs::rename(&tmp, &marker)`.
pub(crate) fn check_or_write_thinlto_scope_marker(
    target_dir: &Path,
    expected_fp: &str,
) -> anyhow::Result<()>
```
- **Target-dir metadata helpers (`src/client/cargo_cmd.rs`):**
  - Extract `resolve_cargo_metadata_target_dir(cwd, manifest_path, plus_toolchain) -> Option<PathBuf>` from existing `resolve_cargo_thin_target_dir` (`:975-1022`).
  - Add `resolve_cargo_target_dir_with_subdir(cwd, manifest_path, plus_toolchain, subdir: &str) -> Option<PathBuf>`:
    - If `target_dir.components().next_back() == Some(Component::Normal(OsStr::new(subdir)))`: return `Some(target_dir)`.
    - Else if `target_dir.components().next_back() == Some(Component::Normal(OsStr::new("shardc")))`: return `Some(target_dir.with_file_name(subdir))` (sibling `target/shardc-ws`, never nested `target/shardc/shardc-ws`!).
    - Else: return `Some(target_dir.join(subdir))`.
  - Keep `pub async fn resolve_cargo_thin_target_dir(...)` calling `resolve_cargo_target_dir_with_subdir(..., "shardc")` (exact existing signature and behavior preserved!).
- **Subcommands that skip marker validation (`src/client/cargo_cmd.rs`):**
  - Helper `should_skip_thinlto_scope_marker(subcommand: Option<&str>) -> bool`: returns `true` for `Some("clean" | "metadata" | "tree" | "fetch" | "update" | "verify-project" | "locate-project" | "pkgid")`.
  - Note: target-dir isolation STILL applies to `clean` so `shardc --thinlto-scope workspace cargo clean` cleans `target/shardc-ws` without triggering a marker error!
- **Unified target-dir resolution & env propagation in `run_cargo` (`src/client/cargo_cmd.rs`):**
  - Always propagate BOTH env vars unconditionally (never `env_remove("SHARDC_THINLTO_CRATES")`, so empty `""` overrides `config.toml` cleanly in child `RUSTC_WRAPPER` processes!):
    ```rust
    cmd.env("SHARDC_THINLTO_SCOPE", config.client.thinlto_scope.as_str());
    cmd.env("SHARDC_THINLTO_CRATES", config.client.thinlto_crates.join(","));
    ```
  - For `!is_non_project_cargo_invocation(cargo_args)`:
    - Let `explicit_td = resolve_explicit_cargo_target_dir(cargo_args, cwd);` (already checks `--target-dir`, `--config build.target-dir`, `CARGO_TARGET_DIR`, `CARGO_BUILD_TARGET_DIR`!).
    - Let `needs_managed_td = thin_target_enabled || config.client.thinlto_scope == ThinLtoScope::Workspace;`.
    - Let `managed_subdir = thinlto_scope_target_subdir(&config.client);` (`"shardc"` for `Full`, `"shardc-ws"` / `"shardc-ws-<8hex>"` for `Workspace`).
    - Resolve `effective_target_dir`:
      - If `explicit_td.is_some()`: use it (do not inject `--config build.target-dir`).
      - Else if `needs_managed_td && !cargo_args_specify_target_dir(cargo_args)`: call `resolve_cargo_target_dir_with_subdir(..., &managed_subdir).await` and inject via `--config build.target-dir=...` (builtin subcommand) or `CARGO_TARGET_DIR` (third-party subcommand).
      - Else (`!thin_target_enabled && Full` with no explicit target dir): `effective_target_dir = None` (do not inject target dir; direct `run_wrap_traced` still checks marker if `./target/.shardc-thinlto-scope` exists!).
    - Preserve the existing `HYDRATION_RUN_ID_ENV` setup inside the `!is_non_project_cargo_invocation` block when `thin_target_enabled` is true (`let run_id = ...; cmd.env(HYDRATION_RUN_ID_ENV, &run_id); hydration_run_id = Some(run_id);`).
    - Keep `effective_thin_target_dir = if thin_target_enabled { effective_target_dir.clone() } else { None };` so existing thin-target hydration/sweeping only runs when `thin_target_enabled` is true.
    - If `!should_skip_thinlto_scope_marker(parsed.subcommand)` and `let Some(ref td) = effective_target_dir` and `(config.client.thinlto_scope != ThinLtoScope::Full || td.join(THINLTO_SCOPE_MARKER_FILE).exists())`: call `check_or_write_thinlto_scope_marker(td, &config.client.thinlto_scope_fingerprint())?;` (keeps default `Full` builds 100% side-effect-free unless a marker already exists; switching an unmarked `Full` dir to `workspace` still fails closed via `has_existing_cargo_build_artifacts`).

2. **Cargo `<target_dir>` root derivation & direct `RUSTC_WRAPPER` guard (`src/client/wrap.rs`):**
```rust
/// Derives Cargo's `<target_dir>` root (NOT `<target_dir>/<profile>`) for `.shardc-thinlto-scope`
/// marker validation in direct `RUSTC_WRAPPER` mode:
/// 1. Extracts `--out-dir` (and optional `--target`) from `args` (supporting `--flag <p>` and
///    `--flag=<p>`, stopping at `--` and skipping other `is_known_two_arg_flag` values; joins
///    relative `--out-dir` with `cwd` via `lexical_normalize`). If `--out-dir` is absent, returns
///    `None` immediately (Cargo always passes `--out-dir` for non-probe compilations; standalone
///    `rustc` skips marker check even if `CARGO_TARGET_DIR` happens to be exported in the shell).
/// 2. If `CARGO_TARGET_DIR` or `CARGO_BUILD_TARGET_DIR` is set in `client_env`, normalizes it via
///    `lexical_normalize(&cwd.join(p))` and returns it iff `out_dir.starts_with(&td)`.
/// 3. Walks ancestors of `out_dir` looking ONLY for true `<target_dir>` root markers:
///    `.shardc-thinlto-scope`, `CACHEDIR.TAG`, or `.rustc_info.json` (NEVER `.cargo-lock`,
///    which Cargo places inside `<target_dir>/<profile>/.cargo-lock`!).
/// 4. Fallback (e.g. unit tests without Cargo target-root markers): uses
///    `derive_target_root_from_out_dir` (which strips `<profile>/deps` or 4-component
///    `<profile>/build/<pkg>/<hex>/out`) to get `<profile_root>`, then takes
///    `parent = profile_root.parent().filter(|p| p.parent().is_some())?` (never returning `/`).
///    If `--target` was passed and `parent.file_name()` matches `--target` (or its `file_stem()`
///    for custom `.json` target paths) AND `parent.parent().and_then(Path::parent).is_some()`,
///    steps up one more level to `parent.parent()`. Otherwise returns `parent`.
/// Returns `None` if no target root can be derived (standalone `rustc` skips marker check).
fn resolve_thinlto_scope_target_dir(
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> Option<PathBuf>
```
- In `run_wrap_traced` (`src/client/wrap.rs`, right after `disable || is_fast_probe` early exit):
  - If `let Some(target_dir) = resolve_thinlto_scope_target_dir(args, cwd, client_env)`:
    - Run check iff `config.client.thinlto_scope != ThinLtoScope::Full || target_dir.join(THINLTO_SCOPE_MARKER_FILE).exists()`.
    - If `check_or_write_thinlto_scope_marker(&target_dir, &config.client.thinlto_scope_fingerprint())` returns `Err(err)`:
      - Record error outcome on `trace` (if present) and return `Ok(error_wrap_output(format!("{err}\n"), stream_stdio))` (NEVER raw `eprintln!`, so both `stream_stdio = true` and `false` work identically!).

### Steps
1. Implement `THINLTO_SCOPE_MARKER_FILE`, `thinlto_scope_target_subdir`, `has_existing_cargo_build_artifacts`, `check_or_write_thinlto_scope_marker`, `should_skip_thinlto_scope_marker`, `resolve_cargo_metadata_target_dir`, and `resolve_cargo_target_dir_with_subdir` in `src/client/cargo_cmd.rs` (keeping `resolve_cargo_thin_target_dir` signature/behavior unchanged).
2. Wire unified target-dir isolation, marker validation (skipping `clean`/`metadata`/read-only subcommands), and unconditional `SHARDC_THINLTO_SCOPE` + `SHARDC_THINLTO_CRATES` env propagation into `run_cargo` in `src/client/cargo_cmd.rs`.
3. Implement `resolve_thinlto_scope_target_dir` and the fail-closed `error_wrap_output` marker check in `run_wrap_traced` (`src/client/wrap.rs`).

### Tests
- `client::cargo_cmd::tests::thinlto_scope_marker_handles_fresh_empty_profile_custom_profile_mismatch_and_concurrency`:
  - Fresh dir containing empty `release/deps/` (created by Cargo before first `rustc`) + `workspace` succeeds and writes `"workspace\n"`.
  - Existing `"workspace\n"` marker + `"full"` or `"workspace:deadbeef"` fails with remediation message.
  - Unmarked dir containing a `.rlib` inside `custom-release/deps/libfoo.rlib` (custom profile) or `x86_64-unknown-linux-gnu/release/deps/libfoo.rlib` + `"workspace"` fails (treated as `"full"`).
  - Unmarked dir with `.rlib` + `"full"` succeeds and writes `"full\n"`.
  - Concurrent 8-thread `check_or_write_thinlto_scope_marker` calls with matching `"workspace"` all succeed with zero temp file leftovers; concurrent mismatched scope fails closed without clobbering.
- `client::cargo_cmd::tests::thinlto_scope_target_subdir_and_no_nesting`: verifies `Full` -> `"shardc"`, `Workspace` -> `"shardc-ws"`, `Workspace` + allowlist -> `"shardc-ws-<8hex>"`, and existing `.../target/shardc` resolves sibling `.../target/shardc-ws` (never `.../target/shardc/shardc-ws`).
- `client::wrap::tests::resolve_thinlto_scope_target_dir_matches_cargo_target_root_not_profile`: verifies (a) `<td>/CACHEDIR.TAG` + `<td>/release/.cargo-lock` with `--out-dir <td>/release/deps` resolves `<td>` (ignoring `<profile>/.cargo-lock`), (b) fallback without markers with `--out-dir /tmp/td/release/deps` resolves `/tmp/td`, (c) fallback with `--target x86_64-unknown-linux-gnu --out-dir /tmp/td/x86_64-unknown-linux-gnu/release/deps` resolves `/tmp/td`, (d) fallback with 2-hyphen dir `/tmp/target/shardc-ws-deadbeef/release/deps` (no `--target`) resolves `/tmp/target/shardc-ws-deadbeef`, (e) shallow `--out-dir /tmp/my-out` returns `None` (never `/`), and (f) standalone `rustc` without `--out-dir` returns `None` even if `CARGO_TARGET_DIR` is set.
- `client::wrap::tests::direct_wrapper_rejects_mismatched_thinlto_scope_marker`: verifies `run_wrap_with_env` returns `exit_code == 1` with clear remediation text in `WrapOutput.stderr` when `<target_dir>/.shardc-thinlto-scope` mismatches, and succeeds on matching marker.

### Done when
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib thinlto_scope
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib direct_wrapper_rejects_mismatched_thinlto_scope_marker
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib resolve_cargo_thin_target_dir_respects_workspace_root_and_non_project
```

**Commit:** `dtlto(m3): isolate Cargo target dir and validate thinlto-scope marker`
