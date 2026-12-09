# Plan M8g — Zero-Config Compile-Time Env Auto-Discovery, Self-Learning Retry & WAN TLS Connect Timeout

## Summary

Milestone M8g eliminates unnecessary local fallbacks caused by compile-time environment variables (`env!()`, `option_env!()`, `.cargo/config.toml` `[env]`, and well-known proc-macros) without forwarding the user's raw shell environment or adding protobuf wire changes. It introduces a 4-layer discovery stack (`client.auto_env_discovery`, default `true`) guarded by a strict secret and host-noise denylist: (1) project `.cargo/config.toml` `[env]` auto-discovery (skipping `$CARGO_HOME`/`$HOME/.cargo`); (2) a fast comment-aware `.rs` byte scanner for `env!("...")` / `option_env!("...")` replacing the narrow `CARGO_BIN_EXE_` scanner; (3) daemon-persisted self-learning (`LearnedEnvStore` in `learned_env.json`) triggered by `# env-dep:` mismatches (`EnvDepMismatch`) or macro-expansion missing-env compile errors, with up to 2 reactive remote retries while `pipelined_emitted.is_none()`; and (4) a proc-macro-gated ecosystem allowlist (`sqlx`, `askama`, `rust-embed`, `diesel`, `leptos`). It also raises Coordinator connect/TLS-handshake timeout to `10s` for `https://` WAN URLs (keeping `2s` for LAN `http://` and `5s` for `http://` `status`).

## Prerequisites

- Base commit: `e3e6898` (`main`, post-M8f and M8e).
- Remote build/test hosts (`precision-5770-vm`, `big-server-vm`, `macbook-m4-vm`) — **never** run `cargo` or `rustc` locally on `ragnarok`.

## Read first

- `docs/DESIGN_M8_WAN_AND_CACHING.md` §3.7, §4 (D10), §6
- `src/client/env.rs` (entire file, lines 1–670)
- `src/client/rewrite.rs` lines 56–62 (`EnvDepMismatch`), lines 270–335 (`verify_env_dep_lines`, `rewrite_dep_info_and_verify_env`), lines 587–667 (`should_fallback_on_compile_error`)
- `src/client/classify.rs` lines 10–18 (`DirectExtern`), lines 447–462 (`CrateTimeKind::as_str`)
- `src/config.rs` lines 24–100 (`ClientConfig`), lines 435–465 (env overrides), lines 625–640 (`client_crate_times_path`)
- `src/client/cache.rs` lines 740–930 (`CrateTimeStore` persistence, `NamedTempFile::new_in` + `persist`, dirty tracking, eviction)
- `src/client/daemon.rs`:
  - `CHANNEL_CONNECT_TIMEOUT` and its 4 connect sites (lines 63, 1762, 1790, 1861, 8626)
  - `DaemonRequest` / `DaemonResponse` (`RecordCrateTime` / `CrateTimeRecorded`, lines 375–445, 575–625)
  - `DaemonState` (lines 1600–1645), `run_daemon_with_shutdown` init + `flush_tick` + post-loop exit flush (lines 2790–2970; post-loop exit flush at lines 2966–2967)
  - `handle_connection` `RecordCrateTime` & `Shutdown` arms (lines 3607–3613, 3944–3952)
  - `DaemonClient::record_crate_time` (lines 8645–8680)
  - Existing 4 unit-test `DaemonState` initializers (lines ~9660, 9760, 9935, 10785)
- `src/client/wrap.rs`:
  - Imports (lines 18–25: add `CrateTimeKind`)
  - `collect_normalized_env_for_crate` call sites (lines 1641, 4305)
  - `'reactive: loop` including speculative-hedge and non-hedge branches (lines 1860–2315; `AttemptOutcome::Fallback` sites at lines 2029, 2083, 2094, 2106, 2150, 2237, 2241–2242; speculative hedge win at line 2069)
  - `run_status` (line 2667)
  - `FinalizeRemoteOutcome` and `try_finalize_remote` (lines 3495–3630)
  - `try_client_assembler_sharding` (`lines 4203, 4305`, pre-`Accepted` `ClientShardsEvent::CompileError` at `line 4414`, `verify_env_dep_lines` at `line 4602`, post-`Accepted` `ClientShardsEvent::CompileError` at `line 4834`)
  - `try_remote_execute` (line 5260)

## What it is, and what it is not

**What works when done:**
- Crates reading env vars from project `.cargo/config.toml` `[env]`, ad-hoc shell vars referenced via `env!("...")` / `option_env!("...")`, or well-known proc-macros (`sqlx`, `askama`, `rust-embed`, `diesel`, `leptos`) compile remotely on **attempt #1** with zero user configuration and zero Action Cache pollution for crates that do not use them.
- Crates whose `env!()` / `option_env!()` keys are constructed dynamically inside macros (`concat!(...)`, `macro_rules!`) automatically learn the missing/mismatched env keys from `rustc`'s macro-expansion error or `# env-dep:` depfile, retry remotely (up to 2 reactive env retries while `pipelined_emitted.is_none()`), and persist `(crate → keys)` in `<data_dir>/client/learned_env.json` so subsequent builds succeed on attempt #1 even across daemon restarts.
- Secret-named env vars (`*_SECRET*`, `SECRET_*`, `*_TOKEN*`, `TOKEN_*`, `*_PASSWORD*`, `PASSWORD_*`, `*_API_KEY*`, `API_KEY_*`, `AWS_*`, `DATABASE_URL`, etc.) and volatile host-noise env vars (`HOME`, `USER`, `PATH`, `PWD`, `SHLVL`, etc.) are never auto-forwarded; requesting a secret-named var emits a clear warning directing the user to opt in via `client.forward_env` and safely falls back locally.
- `https://` Coordinator URLs use a `10s` connect + TLS handshake timeout across all client connect sites (while LAN `http://` keeps `2s` / `5s` for `status`), preventing transient CAS pool connect timeouts during saturated WAN uplinks.

**Out of scope:**
- Automatic forwarding of secret-named env vars without explicit `client.forward_env`.
- Arbitrary custom proc-macro `std::env::var` static analysis (still handled by `.cargo/config.toml` `[env]` or `client.forward_env`).
- Protobuf or Coordinator server changes.

## Decisions this plan relies on

| ID | Summary |
|---|---|
| **D9** | On-demand verbatim forwarding of `CARGO_BIN_EXE_*` and `CARGO_TARGET_TMPDIR` preserves cross-target-dir Warm AC hits for integration tests that do not reference them. |
| **D10** | 4-layer compile-time env auto-discovery (`.cargo/config.toml` `[env]` + comment-aware `.rs` byte scan + `# env-dep:`/compile-error self-learning + proc-macro-gated allowlist) behind a secret/host-noise guard, plus `10s` WAN `https://` connect timeout. |

## Versions

No new dependencies are added in M8g (reuses existing `toml`, `serde`, `serde_json`, `tempfile`, `tracing`).

## Phase dependency graph

```
Phase 8g.1 (src/client/env.rs, src/client/rewrite.rs)
         │
         ▼
Phase 8g.2 (src/config.rs, src/client/cache.rs, src/client/daemon.rs, src/client/wrap.rs)
         │
         ▼
Phase 8g.3 (tests/m8g_auto_env_discovery_e2e.rs)
```

Phases run sequentially on `.claude/worktrees/m8g` because Phase 8g.2 consumes Phase 8g.1's APIs and Phase 8g.3 tests the full end-to-end flow.

---

## Phase 8g.1 — 4-Layer Static/Config Env Discovery, Secret/Noise Guard & Missing-Env Diagnostic Extractor

**Goal:** Implement the secret/host-noise guards, project `.cargo/config.toml` `[env]` discovery, general comment/char/raw-string-aware `.rs` `env!()`/`option_env!()` byte scanner, proc-macro-gated allowlist in `src/client/env.rs`, and extract `extract_missing_compile_env_keys` in `src/client/rewrite.rs`.

**Edit:**
- `src/client/env.rs`
- `src/client/rewrite.rs`

**Contracts:**

1. **`src/client/env.rs` — Guards & Discovery API:**
   ```rust
   pub fn is_hard_denied_env(key: &str) -> bool; // existing keys unchanged, made `pub`
   pub fn is_secret_env(key: &str) -> bool;
   pub fn is_host_noise_env(key: &str) -> bool;
   pub fn is_auto_forward_allowed_env(key: &str) -> bool {
       !is_hard_denied_env(key) && !is_secret_env(key) && !is_host_noise_env(key)
   }

   #[derive(Debug, Default)]
   pub struct EnvDiscoveryOptions<'a> {
       pub input_rs: Option<&'a Path>,
       pub direct_extern_crates: &'a [&'a str],
       pub learned_keys: &'a [String],
       pub auto_discovery: bool,
   }

   #[derive(Debug, Clone, Default)]
   pub struct CollectedEnvResult {
       pub env_vars: Vec<EnvVar>,
       /// Sorted, deduplicated discovered keys that are present in `client_env`,
       /// NOT hard-denied, NOT already allowlisted/from_build_script/explicitly forwarded,
       /// and blocked specifically by `is_secret_env(key)`.
       pub blocked_secret_keys: Vec<String>,
   }

   pub fn collect_normalized_env_with_options(
       client_env: &HashMap<String, String>,
       manifest_dir: Option<&Path>,
       out_dir: Option<&Path>,
       forward_env: &[String],
       options: &EnvDiscoveryOptions<'_>,
   ) -> CollectedEnvResult;
   ```
   Keep existing `pub fn collect_normalized_env(...) -> Vec<EnvVar>` and `pub fn collect_normalized_env_for_crate(...) -> Vec<EnvVar>` intact as thin wrappers delegating to `collect_normalized_env_with_options` with `auto_discovery: true` (`input_rs: None` for `collect_normalized_env`, `input_rs` forwarded for `collect_normalized_env_for_crate`).

   **Exact behavior of `collect_normalized_env_with_options` across `input_rs` & `auto_discovery`:**
   - **M8f on-demand `CARGO_BIN_EXE_*` / `CARGO_TARGET_TMPDIR` rule (always active, even if `options.auto_discovery == false`):**
     - If `options.input_rs.is_none()`: `(include_bin_exe, include_target_tmpdir) = (has_bin_exe_env, has_tmpdir_env)` (preserving existing unit tests `allowlists_cargo_bin_exe_and_target_tmpdir_verbatim` and `distinct_cargo_bin_exe_paths_produce_distinct_normalized_env`).
     - If `options.input_rs.is_some()`: run the `.rs` byte scanner across the deterministic 3-step scope below so `found_bin_exe_prefix` / `found_tmpdir` are always computed (preserving M8f even when `auto_discovery == false`), while **general discovered env literals** from Layer 2 are only used when `options.auto_discovery == true`.
   - **Layers 1, 2 (general literals), 3 (`options.learned_keys`), and 4 (`proc_macro_ecosystem_env_keys`):** only applied when `options.auto_discovery == true`.
   - **`blocked_secret_keys` precedence (strict):**
     - First skip any key with `is_hard_denied_env(k)` (so `MANY_RUSTS_AUTH_TOKEN` is NEVER added to `blocked_secret_keys` and never triggers a misleading opt-in warning).
     - Skip any key absent from `client_env`, already in `is_allowlisted_cargo_env(k)`, in `build_script_keys`, or in explicit `forward_env`.
     - If a key discovered by Layers 1, 2, 3, or 4 fails `is_auto_forward_allowed_env(k)` and satisfies `is_secret_env(k)`, insert it into a `BTreeSet<String>` and return it as `blocked_secret_keys` (sorted & deduplicated).

2. **Exact guard definitions in `src/client/env.rs`:**
   - `is_secret_env(key: &str) -> bool`:
     - Return `false` immediately for `key.starts_with("CARGO_BIN_EXE_") || key == "CARGO_TARGET_TMPDIR" || is_allowlisted_cargo_env(key)`.
     - Uppercase ASCII comparison (`let upper = key.to_ascii_uppercase();`):
     - Return `true` if `upper` starts with any of: `"AWS_"`, `"GCP_"`, `"AZURE_"`, `"SSH_"`, `"GPG_"`, `"SECRET_"`, `"TOKEN_"`, `"PASSWORD_"`, `"PASSWD_"`, `"PRIVATE_KEY_"`, `"API_KEY_"`, `"CREDENTIAL_"`, `"AUTH_"`
     - OR equals any of: `"GOOGLE_APPLICATION_CREDENTIALS"`, `"DATABASE_URL"`, `"GITHUB_TOKEN"`, `"GH_TOKEN"`, `"GITLAB_TOKEN"`, `"NPM_TOKEN"`, `"CARGO_REGISTRY_TOKEN"`, `"SECRET"`, `"TOKEN"`, `"PASSWORD"`, `"PASSWD"`, `"API_KEY"`, `"PRIVATE_KEY"`, `"CREDENTIAL"`, `"AUTH"`
     - OR contains any of: `"_SECRET"`, `"_TOKEN"`, `"_PASSWORD"`, `"_PASSWD"`, `"_PRIVATE_KEY"`, `"_API_KEY"`, `"_CREDENTIAL"`, `"_AUTH"`.
   - `is_host_noise_env(key: &str) -> bool`:
     - Return `false` immediately for `key.starts_with("CARGO_BIN_EXE_") || key == "CARGO_TARGET_TMPDIR" || is_allowlisted_cargo_env(key)`.
     - Return `true` if `key` matches: `"PATH" | "HOME" | "USER" | "LOGNAME" | "SHELL" | "TERM" | "PWD" | "OLDPWD" | "SHLVL" | "TMPDIR" | "TEMP" | "TMP" | "DISPLAY" | "WAYLAND_DISPLAY" | "LANG" | "LS_COLORS" | "COLORTERM" | "RUSTUP_HOME" | "CARGO_HOME" | "CARGO" | "RUSTC" | "RUSTC_WRAPPER" | "RUSTC_WORKSPACE_WRAPPER" | "EDITOR" | "VISUAL" | "PAGER" | "HOSTNAME" | "MAIL" | "WINDOWID"`
     - OR starts with any of: `"XDG_"`, `"DBUS_"`, `"LC_"`, `"LD_"`, `"DYLD_"`, `"TMUX"`, `"VSCODE_"`, `"KITTY_"`, `"ANTIGRAVITY_"`, `"TERM_"`, `"MANY_RUSTS_"`.

3. **Layer 1 — `discover_cargo_config_env_keys(manifest_dir: &Path, client_env: &HashMap<String, String>) -> (HashSet<String>, HashSet<String>)`:**
   - Returns `(keys, relative_path_keys)`.
   - Determine skipped global Cargo dirs:
     - `cargo_home`: `client_env.get("CARGO_HOME").filter(|s| !s.is_empty()).map(|s| lexical_normalize(Path::new(s)))`
     - `home_dot_cargo`: `client_env.get("HOME").filter(|s| !s.is_empty()).map(|s| lexical_normalize(&Path::new(s).join(".cargo")))`
   - Walk ancestors of `lexical_normalize(manifest_dir)` (`dir.ancestors()`):
     - Compute `dot_cargo = dir.join(".cargo")`.
     - If `cargo_home.as_deref() == Some(dot_cargo.as_path()) || home_dot_cargo.as_deref() == Some(dot_cargo.as_path())`, skip it (never read user-global `$CARGO_HOME` / `~/.cargo` config!).
     - Check `dot_cargo.join("config.toml")` first, else `dot_cargo.join("config")`.
     - If present and readable (size `<= 256 KiB`), parse via `toml::from_str::<toml::Value>(&contents)`.
     - If `table.get("env").and_then(toml::Value::as_table)` exists:
       - For each `(k, v)` in `[env]`:
         - If `!k.is_empty()` && `keys.insert(k.clone())` (first/closest `.cargo/config.toml` definition wins!):
           - If `v.as_table().and_then(|t| t.get("relative")).and_then(toml::Value::as_bool) == Some(true)`, also insert `k` into `relative_path_keys`.
   - Keys in `relative_path_keys` normalize values under `manifest_dir`/`out_dir` via `normalize_env_path_value` (same as `from_build_script`).

4. **Layer 2 — Comment/Char/Raw-String-Aware `.rs` Byte Scanner (`scan_rs_bytes_for_env_macros(bytes: &[u8], out_keys: &mut HashSet<String>, found_bin_exe_prefix: &mut bool, found_tmpdir: &mut bool)`):**
   - Single linear pass over `bytes` handling all Rust lexical traps cleanly:
     1. **Line comments:** `//` skips through `\n` (or EOF).
     2. **Nested block comments:** `/*` tracks nesting depth (`/*` increments, `*/` decrements) until depth returns to `0` (or EOF).
     3. **Character & byte-character literals (without breaking lifetimes like `'a` / `'static`):**
        - When at `b'` or `'` (with optional preceding `b` at an identifier boundary):
          - If `'\\` (escaped char literal like `'\"'`, `'\\'`, `'\''`, `'\n'`, `'\x22'`, `'\u{10_FFFF}'`): provided `quote_idx + 2 < bytes.len()` and `bytes[quote_idx + 2]` is not `\n`/`\r`, skip the escaped byte at `quote_idx + 2` unconditionally, then search for the closing `'` starting at `quote_idx + 3` up to `(quote_idx + 16).min(bytes.len())` (breaking early on `\n`/`\r`); if found, advance past the closing `'`, else advance only 1 byte so a weird token never swallows the file.
          - Else if `'` followed by a single UTF-8 char (1–4 bytes, not `\n`/`\r`/`'`) immediately followed by `'`: skip the entire char literal (so `'"'` and `b'"'` NEVER open a fake string literal!).
          - Else: it's a lifetime (`'a`, `'static`) — advance 1 byte and continue normally!
     4. **Raw string literals (`r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`, `cr"..."`, `cr#"..."#`) vs raw identifiers (`r#type`, `r#match`):**
        - Only enter raw-string mode at an identifier boundary (`r`, `br`, `cr`) when followed by `n >= 0` `#` bytes **immediately followed by `"`**! If followed by `#` + non-`"` (like `r#type`), it is a raw identifier — do **not** treat it as a raw string!
        - Advance past the matching `"` + `n` `#` bytes.
     5. **Normal string literals (`"..."`, `b"..."`, `c"..."`):** skip through unescaped closing `"` (handling `\\` and `\"`).
     6. **Macro detection at an identifier boundary (previous byte is not ASCII alphanumeric or `_`):**
        - Match `env` or `option_env` followed by optional ASCII whitespace, `!`, optional ASCII whitespace, and an opening delimiter `(`, `[`, or `{`.
        - Inside the delimiter, skip optional ASCII whitespace:
          - Try to parse a Rust string literal (`"..."` or raw string `r"..."` / `r#"..."#`). If parsed cleanly and the unescaped/raw contents are 1..=128 printable non-whitespace ASCII bytes:
            - Insert into `out_keys`.
            - If `key.starts_with("CARGO_BIN_EXE_")`, set `*found_bin_exe_prefix = true`; if `key == "CARGO_TARGET_TMPDIR"`, set `*found_tmpdir = true`.
          - Else (non-literal argument such as `env!(concat!("CARGO_BIN_EXE_", "foo"))`): scan forward up to `256` bytes while tracking balanced delimiter depth (`(`/`[`/`{` increment, matching `)`/`]`/`}` decrement from initial depth `1` to `0`, skipping string escapes so quoted parens don't break depth); inspect the scanned slice for `b"CARGO_BIN_EXE_"` (setting `*found_bin_exe_prefix = true`) and `b"CARGO_TARGET_TMPDIR"` (setting `*found_tmpdir = true`), leaving the outer cursor cleanly after the scanned span (or at the opening delimiter + 1 if unclosed).
   - **Deterministic 3-step directory scan scope (capped at `MAX_ENV_SCAN_FILES = 128`, `MAX_ENV_SCAN_BYTES = 4 * 1024 * 1024`):**
     - **Deterministic ordering:** in both step 2 (`tests/` subdirectories) and step 3 (`scan_rs_dir` recursion), collect `fs::read_dir` entries into a `Vec` and sort by `entry.file_name()` before iterating so files exceeding the 128-file / 4 MiB cap are always scanned in identical order across filesystems and machines.
     1. Scan `input_rs` itself.
     2. If `input_rs.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()) == Some("tests")`: scan **only subdirectories** of `tests/` (sorted by `file_name`, e.g., `tests/common/**/*.rs`), never sibling top-level `tests/*.rs` files (preserving M8b cross-target-dir Warm AC isolation!).
     3. If `let Some(mdir) = manifest_dir` and `mdir.join("src").is_dir()`: scan `mdir.join("src")` recursively (sorted by `file_name` at each directory level) for `.rs` files.

5. **Layer 4 — Proc-macro-gated ecosystem allowlist (`proc_macro_ecosystem_env_keys(direct_extern_crates: &[&str]) -> Vec<&'static str>`):**
   ```rust
   fn proc_macro_ecosystem_env_keys(direct_extern_crates: &[&str]) -> Vec<&'static str> {
       let mut out = Vec::new();
       for &name in direct_extern_crates {
           match name {
               "sqlx_macros" | "sqlx_macros_core" => {
                   out.extend_from_slice(&["SQLX_OFFLINE", "SQLX_OFFLINE_DIR"]);
               }
               "askama_derive" => {
                   out.push("ASKAMA_CONFIG");
               }
               "rust_embed_impl" => {
                   out.push("RUST_EMBED_DEBUG_ASSERTIONS");
               }
               "diesel_derives" => {
                   out.push("DIESEL_CONFIG_FILE");
               }
               "leptos_macro" => {
                   out.extend_from_slice(&[
                       "LEPTOS_OUTPUT_NAME",
                       "LEPTOS_SITE_ROOT",
                       "LEPTOS_SITE_PKG_DIR",
                       "LEPTOS_SITE_ADDR",
                       "LEPTOS_ENV",
                   ]);
               }
               _ => {}
           }
       }
       out
   }
   ```

6. **`src/client/rewrite.rs` — `extract_missing_compile_env_keys`:**
   ```rust
   /// Extracts environment variable names reported as `` `<KEY>` not defined `` in
   /// rewritten `rustc` stderr diagnostics that are present in `client_env`.
   pub fn extract_missing_compile_env_keys(
       rewritten_stderr: &[u8],
       client_env: &HashMap<String, String>,
   ) -> Vec<String>
   ```
   Reuse `extract_diagnostic_texts(rewritten_stderr)` and an internal `extract_missing_compile_env_keys_from_texts(&[String], &HashMap<String, String>) -> Vec<String>` implementing the backtick + `" not defined"` logic from `should_fallback_on_compile_error` (lines 623–639, deduplicated in encounter order), and have `should_fallback_on_compile_error` return `true` when `!extract_missing_compile_env_keys_from_texts(&texts, client_env).is_empty()`.

**Steps:**
1. Update `src/client/env.rs` implementing all guards, Layers 1, 2, 4, and `collect_normalized_env_with_options`, keeping `collect_normalized_env` and `collect_normalized_env_for_crate` backwards-compatible.
2. Update `src/client/rewrite.rs` extracting `pub fn extract_missing_compile_env_keys` and delegating from `should_fallback_on_compile_error`.
3. Add comprehensive unit tests in `src/client/env.rs` and `src/client/rewrite.rs`.

**Tests:**
- `client::env::tests::secret_and_host_noise_guards_classify_correctly`: verifies suffix/infix/prefix secrets (`AWS_SECRET_ACCESS_KEY`, `MY_API_KEY`, `API_KEY_PROD`, `SECRET_KEY`, `PASSWORD_FILE`, `TOKEN_VALUE`, `PRIVATE_KEY_PEM`, `AUTH_HEADER`, `CREDENTIAL_PATH`, `DATABASE_URL`, `GITHUB_TOKEN`, `APP_PASSWORD`) are blocked by `is_secret_env`; host noise (`HOME`, `USER`, `PATH`, `XDG_RUNTIME_DIR`, `TMUX_PANE`) is blocked by `is_host_noise_env`; safe vars (`GIT_SHA`, `CI`, `SQLX_OFFLINE`, `BUILD_TAG`, `CARGO_BIN_EXE_app`, `CARGO_TARGET_TMPDIR`) are allowed by `is_auto_forward_allowed_env`.
- `client::env::tests::discovers_project_cargo_config_env_and_skips_cargo_home`: nested project with `.cargo/config.toml` `[env]` (including a `relative = true` entry under `manifest_dir` and a secret-named entry) plus a separate `$CARGO_HOME/config.toml` decoy `[env]` key; asserts project non-secret key is discovered (and `relative = true` path normalized), secret key lands in `blocked_secret_keys`, and `$CARGO_HOME` key is skipped.
- `client::env::tests::rs_byte_scanner_parses_env_and_option_env_with_comments_chars_raw_idents_and_nested_macros`: verifies `env!("A")`, `std::env!("B")`, `core::option_env!(r#"C"#)`, `option_env!["D"]`, `let q = '"'; let sq = '\''; let uq = '\u{10_FFFF}'; let bq = b'"'; let _ = r#type; let _s: &'static str = "x"; env!("AFTER_TRAPS")`, and `env!(concat!("CARGO_BIN_EXE_", "foo"))` are extracted; `// env!("COMMENTED")`, `/* /* nested */ env!("BLOCK") */`, `"env!(\"IN_STR\")"`, and `my_env!("WRONG")` are ignored!
- `client::env::tests::auto_discovery_false_preserves_m8f_bin_exe_and_blocks_general_scan`: verifies `auto_discovery: false` still forwards `CARGO_BIN_EXE_*` when referenced in `input_rs`, omits general `env!("MY_TAG")` / `.cargo/config.toml` / proc-macro / learned keys, and never includes `MANY_RUSTS_AUTH_TOKEN` or already-forwarded keys in `blocked_secret_keys`.
- `client::env::tests::proc_macro_ecosystem_allowlist_gates_by_direct_extern`: asserts `SQLX_OFFLINE` is forwarded when `direct_extern_crates` contains `"sqlx_macros"` and omitted when absent.
- `client::env::tests::learned_keys_forwarded_and_secrets_still_blocked`: asserts `options.learned_keys` forwards non-secret keys present in `client_env` and puts secret keys into `blocked_secret_keys` unless also in explicit `forward_env`.
- `client::rewrite::tests::extract_missing_compile_env_keys_parses_plain_and_json_stderr`: verifies both plain-text and JSON `rustc` diagnostics with multiple missing env vars return exact deduplicated keys present in `client_env`.

**Done when:**
- `cargo test --lib client::env::tests` passes.
- `cargo test --lib client::rewrite::tests` passes.
- `cargo clippy --lib --tests -- -D warnings` passes.

**Commit:** `m8g: add 4-layer compile-time env discovery, secret/noise guard, and missing-env extractor`

---

## Phase 8g.2 — Persistent `LearnedEnvStore`, Reactive Env Retry & WAN `https://` Connect Timeout

**Goal:** Persist learned crate env keys in the daemon (`learned_env.json`), wire all 4 discovery layers + bounded reactive remote env retry into `src/client/wrap.rs`, and raise the Coordinator connect/TLS timeout to `10s` for `https://` URLs.

**Edit:**
- `src/config.rs`
- `src/client/cache.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`

**Contracts:**

1. **`src/config.rs`:**
   - Add `pub auto_env_discovery: bool` to `ClientConfig` (default: `true`).
   - Env override in `Config::load_with_env`:
     ```rust
     if let Some(val) = env("MANY_RUSTS_CLIENT_AUTO_ENV_DISCOVERY") {
         config.client.auto_env_discovery =
             parse_env_bool("MANY_RUSTS_CLIENT_AUTO_ENV_DISCOVERY", &val)?;
     }
     ```
   - Add path helper right next to `client_crate_times_path`:
     ```rust
     pub fn client_learned_env_path(&self) -> PathBuf {
         self.resolved_data_dir()
             .join("client")
             .join("learned_env.json")
     }
     ```

2. **`src/client/cache.rs` — `LearnedEnvStore` (matching `CrateTimeStore`):**
   ```rust
   const LEARNED_ENV_STORE_VERSION: u32 = 1;
   const LEARNED_ENV_MAX_ENTRIES: usize = 4_096;
   const LEARNED_ENV_MAX_KEYS_PER_CRATE: usize = 32;

   #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
   struct LearnedEnvEntry {
       keys: BTreeSet<String>,
       last_updated_unix_secs: u64,
   }

   #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
   struct PersistedLearnedEnvV1 {
       version: u32,
       entries: BTreeMap<String, LearnedEnvEntry>,
   }

   struct LearnedEnvInner {
       entries: BTreeMap<String, LearnedEnvEntry>,
       write_gen: u64,
       flushed_gen: u64,
   }

   pub struct LearnedEnvStore {
       path: PathBuf,
       inner: Mutex<LearnedEnvInner>,
       flush_lock: Mutex<()>,
   }

   impl LearnedEnvStore {
       pub fn open(path: PathBuf) -> Arc<Self>;
       pub fn get_keys(&self, crate_key: &str) -> Vec<String>;
       /// Records new env keys for `crate_key`. Returns `false` early if `crate_key.is_empty()`
       /// or `new_keys` contains no non-empty strings. Returns `true` and bumps `write_gen`
       /// ONLY when at least one new non-empty key is actually inserted (bounded by
       /// `LEARNED_ENV_MAX_KEYS_PER_CRATE`; never inserts an empty `LearnedEnvEntry`). When
       /// inserting a new `crate_key` exceeds `LEARNED_ENV_MAX_ENTRIES`, evicts oldest
       /// `last_updated_unix_secs` (tie-broken by key) down to `LEARNED_ENV_MAX_ENTRIES`,
       /// matching `CrateTimeStore::record_normalized`.
       pub fn record_keys(&self, crate_key: &str, new_keys: &[String]) -> bool;
       /// Atomically persists `learned_env.json` via `tempfile::NamedTempFile::new_in` + `persist`
       /// if dirty, matching `CrateTimeStore::flush_if_dirty`.
       pub fn flush_if_dirty(&self) -> anyhow::Result<bool>;
   }
   ```
   `open()` sanitization rules:
   - Ignore `NotFound`, corrupt JSON, or unsupported `version != LEARNED_ENV_STORE_VERSION` (returning empty `BTreeMap` with debug log, matching `CrateTimeStore::open`).
   - Drop empty crate keys (`k.is_empty()`), strip empty env keys from each entry's `keys`, truncate any entry exceeding `LEARNED_ENV_MAX_KEYS_PER_CRATE` (keeping first `LEARNED_ENV_MAX_KEYS_PER_CRATE` sorted keys), drop entries whose `keys` became empty, and evict oldest `last_updated_unix_secs` (tie-broken by key) down to `LEARNED_ENV_MAX_ENTRIES`.

3. **`src/client/daemon.rs`:**
   - **WAN TLS Connect Timeout:**
     ```rust
     const HTTPS_CHANNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

     fn coordinator_connect_timeout(coordinator_url: &str) -> Duration {
         if crate::transport::is_https_url(coordinator_url) {
             HTTPS_CHANNEL_CONNECT_TIMEOUT
         } else {
             CHANNEL_CONNECT_TIMEOUT
         }
     }
     ```
     Replace `CHANNEL_CONNECT_TIMEOUT` with `coordinator_connect_timeout(coordinator_url)` at all 4 connect sites (`get_or_connect_channel`, `get_or_connect_cas_pool`, `get_or_connect_control_channel`, and `DaemonClient::hydrate_stubs_direct_with_transport`).
   - **Daemon UDS RPCs:**
     - Add to `DaemonRequest`:
       ```rust
       GetLearnedEnv { key: String },
       RecordLearnedEnv { key: String, keys: Vec<String> },
       ```
     - Add to `DaemonResponse`:
       ```rust
       LearnedEnv { keys: Vec<String> },
       LearnedEnvRecorded,
       ```
     - Add `learned_env: Arc<LearnedEnvStore>` to `DaemonState` (initialized via `LearnedEnvStore::open(config.client_learned_env_path())` in `run_daemon_with_shutdown`, via `LearnedEnvStore::open(dir.path().join("learned_env.json"))` in the first 3 `TempDir` unit-test `DaemonState` initializers at lines 9665, 9770, 9949, and via `LearnedEnvStore::open(dir.join("learned_env.json"))` in `make_daemon_state_for_test` at line 10802).
     - Flush `state.learned_env.flush_if_dirty()` alongside `state.crate_times.flush_if_dirty()` in:
       1. `flush_tick` (5s interval)
       2. `DaemonRequest::Shutdown` (lines 3944–3952)
       3. Post-accept-loop exit in `run_daemon_with_shutdown` (lines 2966–2967).
     - Add `DaemonClient::get_learned_env(&self, key: &str) -> anyhow::Result<Vec<String>>` and `DaemonClient::record_learned_env(&self, key: &str, keys: &[String]) -> anyhow::Result<()>`.

4. **`src/client/wrap.rs`:**
   - Import `CrateTimeKind` from `crate::client::classify`, `EnvDiscoveryOptions`, `collect_normalized_env_with_options`, `is_auto_forward_allowed_env`, `is_hard_denied_env`, `is_secret_env` from `crate::client::env`, and `extract_missing_compile_env_keys` from `crate::client::rewrite`.
   - Update Coordinator connect timeouts for `https://`:
     - `run_status` (line 2667): `if crate::transport::is_https_url(&config.client.coordinator_url) { Duration::from_secs(10) } else { Duration::from_secs(5) }`.
     - `try_remote_execute` (line 5260): `if crate::transport::is_https_url(&config.client.coordinator_url) { Duration::from_secs(10) } else { Duration::from_secs(2) }`.
   - Exact `crate_learned_env_key` helper:
     ```rust
     fn crate_learned_env_key(
         manifest_dir: Option<&Path>,
         input_rs_abs: &Path,
         crate_name: Option<&str>,
         kind: CrateTimeKind,
     ) -> String {
         let input_norm = lexical_normalize(input_rs_abs);
         let (root, rel) = if let Some(mdir) = manifest_dir {
             let mdir_norm = lexical_normalize(mdir);
             match input_norm.strip_prefix(&mdir_norm) {
                 Ok(r) => (mdir_norm, r.to_path_buf()),
                 Err(_) => (mdir_norm, input_norm),
             }
         } else {
             (
                 input_norm.parent().unwrap_or(Path::new("")).to_path_buf(),
                 input_norm,
             )
         };
         format!(
             "{}|{}|{}|{}",
             root.to_string_lossy(),
             rel.to_string_lossy(),
             crate_name.unwrap_or(""),
             kind.as_str(),
         )
     }
     ```
   - At `run_wrap` (line 1641, where `daemon: Option<&DaemonClient>` is in scope):
     ```rust
     let direct_extern_crates: Vec<&str> = classified
         .direct_externs
         .iter()
         .map(|e| e.crate_name.as_str())
         .collect();
     let learned_env_key = crate_learned_env_key(
         manifest_dir,
         &classified.input_rs_abs,
         classified.crate_name.as_deref(),
         classified.crate_time_kind,
     );
     let mut learned_keys = if config.client.auto_env_discovery
         && let Some(dc) = daemon
     {
         dc.get_learned_env(&learned_env_key).await.unwrap_or_default()
     } else {
         Vec::new()
     };
     let env_result = collect_normalized_env_with_options(
         client_env,
         manifest_dir,
         out_dir_env,
         &config.client.forward_env,
         &EnvDiscoveryOptions {
             input_rs: Some(&classified.input_rs_abs),
             direct_extern_crates: &direct_extern_crates,
             learned_keys: &learned_keys,
             auto_discovery: config.client.auto_env_discovery,
         },
     );
     for k in &env_result.blocked_secret_keys {
         tracing::warn!(
             key = %k,
             "crate references env var blocked from automatic remote forwarding as a potential secret; add it to client.forward_env to opt in, or compile locally"
         );
     }
     let mut normalized_env = env_result.env_vars;
     ```
   - At `try_client_assembler_sharding` (before `for bundle_attempt in 0..2` around line 4203, where `dc: &DaemonClient` and `manifest_dir: Option<&Path>` are in scope):
     - Compute `direct_extern_crates: Vec<&str>` from `local_link.remote_shard.direct_externs`, and `learned_env_key = crate_learned_env_key(manifest_dir, &local_link.remote_shard.input_rs_abs, local_link.remote_shard.crate_name.as_deref(), local_link.crate_time_kind)` (matching `run_wrap` identically even when `manifest_dir` is `None`, and keeping `learned_env_key` in scope across the entire function including post-`Accepted`!).
     - If `config.client.auto_env_discovery`, fetch `learned_keys = dc.get_learned_env(&learned_env_key).await.unwrap_or_default()` once before the loop.
     - Inside the loop (at line 4305): call `collect_normalized_env_with_options(client_env, Some(&collected.client_src_root), out_dir_env, &config.client.forward_env, &EnvDiscoveryOptions { input_rs: Some(&input_rs_abs), direct_extern_crates: &direct_extern_crates, learned_keys: &learned_keys, auto_discovery: config.client.auto_env_discovery })` and warn on `blocked_secret_keys` (on `bundle_attempt == 0`).
     - In **all three** env-related fallback sites — pre-`Accepted` `ClientShardsEvent::CompileError` (line `4414`, when `should_fallback_on_compile_error` is true), post-`Accepted` `verify_env_dep_lines` `Err(mismatch)` (line `4602`), and post-`Accepted` `ClientShardsEvent::CompileError` (line `4834`, when `should_fallback_on_compile_error` is true): if `config.client.auto_env_discovery`, extract missing/mismatched keys (`extract_missing_compile_env_keys(&stderr, client_env)` for compile errors; `mismatch.key` when `mismatch.expected_local != mismatch.observed_remote && client_env.contains_key(&mismatch.key)` for `EnvDepMismatch`), persist learnable keys (`is_auto_forward_allowed_env(k) && client_env.contains_key(k)`) via `let _ = dc.record_learned_env(&learned_env_key, &learnable).await;`, and warn on secret-blocked keys (`is_secret_env(k) && !is_hard_denied_env(k) && client_env.contains_key(k)`) before returning `Ok(None)`.
   - **Self-learning reactive env retry in `try_finalize_remote` & `'reactive: loop`:**
     - Add `missing_env_keys: Vec<String>` to both `FinalizeRemoteOutcome::Fallback` and `AttemptOutcome::Fallback`:
       ```rust
       Fallback {
           missing_native_libs: Vec<String>,
           missing_env_keys: Vec<String>,
       }
       ```
     - In `try_finalize_remote`:
       - On `Err(MaterializeError::EnvDepMismatch(mismatch))`: if `mismatch.expected_local != mismatch.observed_remote && client_env.contains_key(&mismatch.key)`, set `missing_env_keys = vec![mismatch.key.clone()]`.
       - On non-zero `result.exit_code` where `should_fallback_on_compile_error(&stderr, manifest_dir, cwd, client_env)` returns `true`: set `missing_env_keys = extract_missing_compile_env_keys(&stderr, client_env)`.
     - Propagate `missing_env_keys` through **all** hedge and non-hedge `FinalizeRemoteOutcome::Fallback` / `AttemptOutcome::Fallback` sites (lines `2029`, `2083`, `2094`, `2106`, `2150`, `2237`, `2241–2242`).
     - In the speculative hedge branch (line `2069`), if the hedge wins after remote failed with non-empty `missing_env_keys` and `config.client.auto_env_discovery`, persist any learnable keys via `let _ = dc.record_learned_env(&learned_env_key, &learnable).await;` before `break AttemptOutcome::Completed(out)`.
     - Declare `const MAX_REACTIVE_ENV_RETRIES: u8 = 2;` and `let mut env_retry_count: u8 = 0;` **before** `'reactive: loop` right alongside `let mut reactive_retry_count: u8 = 0;` (line 1860).
     - Inside `'reactive: loop`:
       - On `AttemptOutcome::Fallback { missing_native_libs, missing_env_keys }`:
         - If `config.client.auto_env_discovery && !missing_env_keys.is_empty()`:
           - Partition `missing_env_keys` into `learnable` (`is_auto_forward_allowed_env(k) && client_env.contains_key(k) && !learned_keys.contains(k)`) and `blocked_secrets` (`is_secret_env(k) && !is_hard_denied_env(k) && client_env.contains_key(k)`).
           - Warn for each key in `blocked_secrets`.
           - If `!learnable.is_empty()`:
             - Persist immediately via `let _ = dc.record_learned_env(&learned_env_key, &learnable).await;`.
             - If `env_retry_count < MAX_REACTIVE_ENV_RETRIES && pipelined_emitted.is_none()`:
               - Extend `learned_keys` with `learnable`.
               - Recompute `let updated = collect_normalized_env_with_options(...)`.
               - If `updated.env_vars != req.normalized_env`:
                 - Update **both** `normalized_env = updated.env_vars;` and `req.normalized_env = normalized_env.clone();` (so a subsequent `RetryWithoutTreeBundles` keeps the learned env vars!).
                 - `env_retry_count += 1;`
                 - `continue 'reactive;`
         - Then run existing `missing_native_libs` reactive sysroot retry and finally `break 'reactive AttemptOutcome::Fallback { missing_native_libs, missing_env_keys }`.

**Steps:**
1. Update `src/config.rs` with `ClientConfig.auto_env_discovery`, env var `MANY_RUSTS_CLIENT_AUTO_ENV_DISCOVERY`, and `client_learned_env_path()`, plus unit test.
2. Implement `LearnedEnvStore` (matching `CrateTimeStore` atomic persistence & sanitization) and unit tests in `src/client/cache.rs`.
3. Update `src/client/daemon.rs` with `coordinator_connect_timeout`, `LearnedEnvStore` field + all 3 flush hooks, `GetLearnedEnv`/`RecordLearnedEnv` UDS RPCs, `DaemonClient` methods, and unit tests.
4. Update `src/client/wrap.rs` with `https://` 10s connect timeout (`run_status` & `try_remote_execute`), `crate_learned_env_key`, `EnvDiscoveryOptions` wiring in both `run_wrap` and `try_client_assembler_sharding`, `missing_env_keys` extraction & propagation across all hedge/non-hedge sites, reactive env retry, and unit tests.

**Tests:**
- `config::tests::auto_env_discovery_defaults_true_and_env_overrides`: default `true`, TOML `false`, env `0`/`1`, invalid value error.
- `client::cache::tests::learned_env_store_records_persists_deduplicates_sanitizes_and_caps`: verifies `record_keys` returns `false` on duplicate/cap-exceeded no-op, `flush_if_dirty` atomic write & reload, corrupt/wrong-version sanitization, and `LEARNED_ENV_MAX_KEYS_PER_CRATE` cap.
- `client::daemon::tests::coordinator_connect_timeout_uses_10s_for_https_and_2s_for_http`: asserts `coordinator_connect_timeout("https://1.2.3.4:9876") == Duration::from_secs(10)` and `coordinator_connect_timeout("http://127.0.0.1:9876") == Duration::from_secs(2)`.
- `client::daemon::tests::daemon_get_and_record_learned_env_persists_on_shutdown`: starts in-process daemon (`run_daemon_with_shutdown`), records learned keys, shuts down daemon, reloads `LearnedEnvStore::open`, verifies keys persisted cleanly.
- `client::wrap::tests::crate_learned_env_key_distinguishes_nested_main_targets_and_kinds`: asserts `tests/a/main.rs` and `tests/b/main.rs` produce distinct keys even when `crate_name` is `None`.
- `client::wrap::tests::try_finalize_remote_populates_missing_env_keys_on_env_dep_mismatch_and_compile_error`: verifies `try_finalize_remote` returns `FinalizeRemoteOutcome::Fallback { missing_env_keys, .. }` with the exact missing/mismatched env key in both paths.

**Done when:**
- `cargo test --lib config::tests` passes.
- `cargo test --lib client::cache::tests` passes.
- `cargo test --lib client::daemon::tests` passes.
- `cargo test --lib client::wrap::tests` passes.
- `cargo test --test m8b_binary_action_cache_e2e --test m8f_upload_priority_and_bin_exe_e2e` passes (verifying zero regression on M8b cross-target-dir Warm AC and M8f `CARGO_BIN_EXE_*`!).
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m8g: add LearnedEnvStore, self-learning reactive env retry, and 10s HTTPS connect timeout`

---

## Phase 8g.3 — End-to-End Tests for 4-Layer Env Auto-Discovery, Self-Learning Persistence & Secret Protection

**Goal:** Add dedicated end-to-end tests validating first-try remote compilation from `.cargo/config.toml` `[env]` + `.rs` byte scan, macro-generated `env!()` + `option_env!()` learning & persistence across daemon restarts, and strict secret-env protection unless opted in via `client.forward_env`.

**Edit:**
- `tests/m8g_auto_env_discovery_e2e.rs` (new)

**Steps:**
1. Create `tests/m8g_auto_env_discovery_e2e.rs` gated with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` (matching `tests/m8b_binary_action_cache_e2e.rs` and `tests/m8a_wan_latency_and_prewarm_e2e.rs`), reusing `TestCoordinator` + `RealWorkerHandle` (`run_worker_with_shutdown_with_driver_exe(..., Some(PathBuf::from(MANY_RUSTS_BIN)))`, `worker.allow_root = true`, awaiting `wait_for_worker_sysroot_lld_ready`) + `ClientTestEnv` (isolated per-test `daemon_socket`, `Drop` shutdown, `MANY_RUSTS_COLOCATED_WORKER=1`, and `SANITIZED_ENV_VARS` clearing `MANY_RUSTS_CLIENT_AUTO_ENV_DISCOVERY`, `MANY_RUSTS_TRACE_FILE`, `MANY_RUSTS_CLIENT_CACHE_C_COMPILES`, and all test `M8G_*` vars) behind a recording proxy that records `PrepareAction` calls (`skip_action_cache`, `is_linked_binary`), `Execute` requests (including `normalized_env` and crate name), and worker `AssignJob` calls.
2. Implement **3 E2E tests:**
   - **Test 1 — `m8g_e2e_cargo_config_env_and_source_scan_first_try_remote`**:
     - Workspace with `.cargo/config.toml` `[env]` defining `M8G_CFG_TAG = "from-cfg"`, plus ad-hoc shell vars `M8G_SHELL_SHA = "abc1234"` and `M8G_OPT_BANNER = "hi-m8g"` on `cmd`.
     - `src/main.rs` prints `format!("{}:{}:{}", env!(concat!("M8G_CFG_", "TAG")), env!("M8G_SHELL_SHA"), option_env!("M8G_OPT_BANNER").unwrap_or("none"))` (using `concat!` for `M8G_CFG_TAG` so Layer 1 `.cargo/config.toml` discovery is proven end-to-end independently of Layer 2 on attempt #1!).
     - Run `many-rusts --config <cfg> --bwob cargo build` with explicit `CARGO_TARGET_DIR=target1` and `MANY_RUSTS_TRACE_FILE`.
     - Assert: exit 0, trace for `app` shows `outcome == "remote_miss"` and `fallback_reason.is_none()`, recorded `ExecuteRequest` count for `app` is **1** (proving zero compile-error retry — all 3 vars discovered upfront!), and executing `target1/debug/app` prints `"from-cfg:abc1234:hi-m8g"`.
     - Run `many-rusts --config <cfg> --bwob cargo build` into `CARGO_TARGET_DIR=target2` with fresh daemon `env2`: assert Warm AC hit (`outcome == "remote_hit"`, 0 new worker `AssignJob`s)!
   - **Test 2 — `m8g_e2e_macro_generated_env_learns_retries_and_persists`**:
     - Workspace with a `macro_rules!` that builds env var names dynamically using `concat!`:
       - `env!(concat!("M8G_DYN_", "FIRST"))`
       - `option_env!(concat!("M8G_DYN_", "SECOND"))`
       (so static byte-scanning CANNOT see `"M8G_DYN_FIRST"` or `"M8G_DYN_SECOND"`!)
     - Run 1 (`CARGO_TARGET_DIR=target1`, env `M8G_DYN_FIRST=dyn1`, `M8G_DYN_SECOND=dyn2`):
       - Assert exit 0, trace for `app` shows `outcome == "remote_miss"` and `fallback_reason.is_none()` (proving reactive learning + retry succeeded remotely instead of falling back locally!), and executing `target1/debug/app` prints `"dyn1:dyn2"`.
     - Shut down `env1`'s daemon (`env1.shutdown_daemon().await`), then assert `<client_data_dir>/client/learned_env.json` exists and contains both `"M8G_DYN_FIRST"` and `"M8G_DYN_SECOND"`.
     - Clear proxy observations before Run 2.
     - Run 2 (`CARGO_TARGET_DIR=target2`, using a second `ClientTestEnv` that reuses `env1`'s `client_data_dir` with a **fresh** `daemon2.sock` path — and shuts down `daemon2.sock` on exit/drop — so daemon #2 spawns cleanly with zero socket-teardown race and reloads `learned_env.json` from disk, same `M8G_DYN_FIRST=dyn1`, `M8G_DYN_SECOND=dyn2`):
       - Assert exit 0, trace for `app` shows `outcome == "remote_hit"`, `target2/debug/app` prints `"dyn1:dyn2"`, worker `AssignJob` count is **0**, `execute_requests_for_app <= 1`, and `prepare_actions_for_linked_bin + execute_requests_for_app == 1` (counting `PrepareActionRequest` with `!req.skip_action_cache && req.is_linked_binary`, since Test 2 has only the single binary crate `app` — proving `learned_env.json` persisted across daemon restart and hit Warm AC on attempt #1 regardless of `PrewarmSysroot` timing!).
   - **Test 3 — `m8g_e2e_secret_env_never_auto_forwarded_without_opt_in`**:
     - Workspace whose `src/main.rs` prints `option_env!("M8G_SUPER_API_KEY").unwrap_or("missing")`.
     - Run 1 (NO `forward_env`, `CARGO_TARGET_DIR=target1`, shell has `M8G_SUPER_API_KEY=top-secret-xyz`):
       - Assert exit 0, executing `target1/debug/app` prints `"top-secret-xyz"`, recorded `app` `ExecuteRequest` count is **1** (non-vacuous: remote execution actually ran!), trace for `app` shows `outcome == "local_fallback"` with `fallback_reason == Some("materialize_env_dep_mismatch")`, AND **none** of the proxy's recorded `ExecuteRequest.normalized_env` entries ever contained key `"M8G_SUPER_API_KEY"` (proving the secret never left the laptop!).
     - Run 2 (config sets `forward_env = ["M8G_SUPER_API_KEY"]`, fresh `CARGO_TARGET_DIR=target2`):
       - Assert exit 0, trace for `app` shows `outcome == "remote_miss"` and `fallback_reason.is_none()`, and executing `target2/debug/app` prints `"top-secret-xyz"`!

**Tests:**
- All 3 tests in `tests/m8g_auto_env_discovery_e2e.rs`.

**Done when:**
- `cargo test --test m8g_auto_env_discovery_e2e` passes (3/3) on `x86_64` and `aarch64`.
- `cargo test --lib` and all M8 E2E suites (`m8a`, `m8b`, `m8c1`, `m8d`, `m8e`, `m8f`, `m8g`) pass on `x86_64`.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m8g: add E2E tests for 4-layer env auto-discovery, learned_env persistence, and secret guard`
