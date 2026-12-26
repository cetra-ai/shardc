use crate::proto::ExecuteRequest;

fn write_u32(h: &mut blake3::Hasher, v: u32) {
    h.update(&v.to_le_bytes());
}

fn write_i32(h: &mut blake3::Hasher, v: i32) {
    h.update(&v.to_le_bytes());
}

fn write_u64(h: &mut blake3::Hasher, v: u64) {
    h.update(&v.to_le_bytes());
}

fn write_bool(h: &mut blake3::Hasher, b: bool) {
    h.update(&[u8::from(b)]);
}

fn write_str(h: &mut blake3::Hasher, s: &str) {
    write_u64(h, s.len() as u64);
    h.update(s.as_bytes());
}

pub const CANONICAL_SRC_DIR: &str = "/__shardc__/src";
pub const CANONICAL_WS_DIR: &str = "/__shardc__/ws";
pub const CLIPPY_ARGS_DELIMITER: &str = "__CLIPPY_HACKERY__";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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
    /// When true, run `assign-guid,embed-bitcode<thinlto>` on LLVM 23+ (falling back to
    /// `embed-bitcode<thinlto>` on LLVM 18–22 where `assign-guid` is absent) and rewrite `.llvm.lto` -> `.llvmbc`.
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

impl BitcodeCodeGenSpec {
    pub fn to_proto(&self) -> crate::proto::BitcodeCodeGenSpecProto {
        crate::proto::BitcodeCodeGenSpecProto {
            opt_level: self.opt_level.clone(),
            target_cpu: self.target_cpu.clone(),
            target_features: self.target_features.clone(),
            reloc_model: self.reloc_model,
            code_model: self.code_model,
            embed_bitcode: self.embed_bitcode,
        }
    }

    pub fn try_from_proto(proto: &crate::proto::BitcodeCodeGenSpecProto) -> anyhow::Result<Self> {
        anyhow::ensure!(
            matches!(proto.opt_level.as_str(), "1" | "2" | "3" | "s" | "z"),
            "invalid bitcode codegen opt_level {:?}",
            proto.opt_level
        );
        anyhow::ensure!(
            proto.reloc_model <= 6,
            "invalid bitcode reloc_model {} (must be 0..=6)",
            proto.reloc_model
        );
        anyhow::ensure!(
            proto.code_model == 0 || (2..=6).contains(&proto.code_model),
            "invalid bitcode code_model {} (must be 0 or 2..=6)",
            proto.code_model
        );
        Ok(Self {
            opt_level: proto.opt_level.clone(),
            target_cpu: proto.target_cpu.clone(),
            target_features: proto.target_features.clone(),
            reloc_model: proto.reloc_model,
            code_model: proto.code_model,
            embed_bitcode: proto.embed_bitcode,
        })
    }
}

pub fn request_driver_kind(req: &ExecuteRequest) -> crate::proto::DriverKind {
    crate::proto::DriverKind::try_from(req.driver_kind)
        .unwrap_or(crate::proto::DriverKind::Rustc)
}

pub fn request_requires_clippy(req: &ExecuteRequest) -> bool {
    req.driver_kind == crate::proto::DriverKind::Clippy as i32
}

pub fn request_requires_rustdoc(req: &ExecuteRequest) -> bool {
    req.driver_kind == crate::proto::DriverKind::RustdocTest as i32
}

pub fn request_rustdoc_merge_mode(req: &ExecuteRequest) -> crate::proto::RustdocMergeMode {
    crate::proto::RustdocMergeMode::try_from(req.rustdoc_merge_mode)
        .unwrap_or(crate::proto::RustdocMergeMode::RustdocMergeDefault)
}

pub fn request_thinlto_mode(req: &ExecuteRequest) -> crate::proto::ThinLtoMode {
    crate::proto::ThinLtoMode::try_from(req.thinlto_mode)
        .unwrap_or(crate::proto::ThinLtoMode::Default)
}

pub fn request_is_transparent_dtlto(req: &ExecuteRequest) -> bool {
    request_thinlto_mode(req) == crate::proto::ThinLtoMode::TransparentDtlto
}

pub fn request_is_scoped_rlib_dtlto(req: &ExecuteRequest) -> bool {
    request_thinlto_mode(req) == crate::proto::ThinLtoMode::ScopedRlibDtlto
}

pub fn request_requires_dtlto_leader(req: &ExecuteRequest) -> bool {
    req.link_mode == crate::proto::LinkMode::ClientVirtualSysroot as i32
        && (request_is_transparent_dtlto(req) || request_is_scoped_rlib_dtlto(req))
}

fn parse_rustc_major_minor(rustc_release: &str) -> Option<(u32, u32)> {
    let core = rustc_release.split('-').next()?;
    let mut parts = core.split('.');
    let (maj_s, min_s) = (parts.next()?, parts.next()?);
    if maj_s.is_empty()
        || !maj_s.bytes().all(|b| b.is_ascii_digit())
        || min_s.is_empty()
        || !min_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((maj_s.parse::<u32>().ok()?, min_s.parse::<u32>().ok()?))
}

/// Returns `true` when `rustc_release` supports stable `rustdoc --remap-path-prefix`
/// (parsed `(major, minor) >= (1, 98)` — accepts `1.98.0`, `1.99.1`, `1.100.0-nightly`,
/// while rejecting pre-1.98 stable AND pre-1.98 nightly where `-Z unstable-options` is required).
pub fn rustdoc_supports_remap_path_prefix(rustc_release: &str) -> bool {
    parse_rustc_major_minor(rustc_release).is_some_and(|v| v >= (1, 98))
}

/// Returns `true` when `rustc_release` supports `rustdoc --merge-doctests=yes`
/// (introduced in Rust 1.95: `(major, minor) >= (1, 95)`).
pub fn rustdoc_supports_merge_doctests(rustc_release: &str) -> bool {
    parse_rustc_major_minor(rustc_release).is_some_and(|v| v >= (1, 95))
}

fn is_valid_lint_ident(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s != "help"
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-'))
}

/// Validates `__CLIPPY_HACKERY__`-delimited `CLIPPY_ARGS` using a strict stateful lint pair parser.
/// Allowed tokens (ignoring empty segments around `__CLIPPY_HACKERY__`):
/// - Standalone boolean: `--no-deps`
/// - Lint-level flags (`-A`, `-W`, `-D`, `-F`, `--allow`, `--warn`, `--deny`, `--forbid`, `--force-warn`)
///   paired with a lint ident (either next token or attached `-D<lint>` / `--deny=<lint>`)
///   where `<lint>` is non-empty, does NOT start with `-`, is NOT `"help"`, and contains only
///   ASCII alphanumeric, `_`, `:`, or `-` (after index 0).
/// - `--cap-lints` (next token or `=<val>`) with `<val>` strictly in `allow | warn | deny | forbid`.
pub fn validate_clippy_args(val: &str) -> Result<(), String> {
    let tokens: Vec<&str> = val
        .split(CLIPPY_ARGS_DELIMITER)
        .filter(|s| !s.is_empty())
        .collect();
    for &tok in &tokens {
        if tok.bytes().any(|b| b < 0x20 || b == 0x7f) || tok.chars().any(char::is_whitespace) {
            return Err(format!(
                "CLIPPY_ARGS token contains control byte or whitespace: {tok:?}"
            ));
        }
    }
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "--no-deps" {
            i += 1;
            continue;
        }
        if matches!(
            tok,
            "-A" | "-W" | "-D" | "-F" | "--allow" | "--warn" | "--deny" | "--forbid" | "--force-warn"
        ) {
            let Some(&next) = tokens.get(i + 1) else {
                return Err(format!("missing lint identifier after {tok:?}"));
            };
            if !is_valid_lint_ident(next) {
                return Err(format!("invalid lint identifier {next:?} after {tok:?}"));
            }
            i += 2;
            continue;
        }
        if let Some(lint) = ["--allow=", "--warn=", "--deny=", "--forbid=", "--force-warn="]
            .iter()
            .find_map(|p| tok.strip_prefix(p))
        {
            if !is_valid_lint_ident(lint) {
                return Err(format!("invalid lint identifier in {tok:?}"));
            }
            i += 1;
            continue;
        }
        if let Some(lint) = ["-A", "-W", "-D", "-F"]
            .iter()
            .find_map(|p| tok.strip_prefix(p))
        {
            if !is_valid_lint_ident(lint) {
                return Err(format!("invalid lint identifier in {tok:?}"));
            }
            i += 1;
            continue;
        }
        if tok == "--cap-lints" {
            let Some(&next) = tokens.get(i + 1) else {
                return Err("missing value after \"--cap-lints\"".to_string());
            };
            if !matches!(next, "allow" | "warn" | "deny" | "forbid") {
                return Err(format!("invalid --cap-lints level: {next:?}"));
            }
            i += 2;
            continue;
        }
        if let Some(level) = tok.strip_prefix("--cap-lints=") {
            if !matches!(level, "allow" | "warn" | "deny" | "forbid") {
                return Err(format!("invalid --cap-lints level: {level:?}"));
            }
            i += 1;
            continue;
        }
        return Err(format!("unsupported CLIPPY_ARGS token: {tok:?}"));
    }
    Ok(())
}

pub fn validate_clippy_disable_docs_links(val: &str) -> Result<(), String> {
    if matches!(val, "0" | "1" | "true" | "false") {
        Ok(())
    } else {
        Err(format!(
            "unsupported CLIPPY_DISABLE_DOCS_LINKS value: {val:?}"
        ))
    }
}

pub fn validate_clippy_conf_dir_canonical(val: &str) -> Result<(), String> {
    if matches!(val, "/__shardc__/src" | "/__shardc__/clippy_conf") {
        Ok(())
    } else {
        Err(format!("unsupported canonical CLIPPY_CONF_DIR: {val:?}"))
    }
}

pub fn is_valid_clippy_conf_canonical_path(canonical_path: &str) -> bool {
    matches!(
        canonical_path,
        "clippy_conf/clippy.toml" | "clippy_conf/.clippy.toml"
    )
}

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

pub fn requested_real_ws_manifest_root(req: &ExecuteRequest) -> Option<&str> {
    (!req.real_ws_manifest_root.is_empty()).then_some(req.real_ws_manifest_root.as_str())
}

pub fn request_requires_real_ws_manifest(req: &ExecuteRequest) -> bool {
    requested_real_ws_manifest_root(req).is_some()
        || (requested_manifest_dir_mount(req).is_some() && request_has_ws_manifest(req))
}

pub const WS_EXTRA_PREFIX: &str = "ws_extra/";
pub const MAX_WS_EXTRA_FILES: usize = 64;
pub const MAX_WS_EXTRA_PATH_DEPTH: usize = 16;
pub const MAX_WS_EXTRA_PATH_LEN: usize = 4096;

/// Returns `Some(rel)` (the workspace-root-relative path after `"ws_extra/"`) iff
/// `canonical_path` is a valid `ws_extra/<rel>` staging path:
/// - starts with `"ws_extra/"` with non-empty `rel` (`rel.len() <= MAX_WS_EXTRA_PATH_LEN`)
/// - contains no NUL, backslash, ASCII control chars, or substring `"__shardc__"` (`!rel.contains("__shardc__")`, matching `workspace_relative_subdir`)
/// - every `/`-separated segment is non-empty and not `.` or `..`
/// - depth (segment count) `<= MAX_WS_EXTRA_PATH_DEPTH`
/// - does not equal `"Cargo.toml"` or start with `"Cargo.toml/"`
pub fn parse_valid_ws_extra_rel(canonical_path: &str) -> Option<&str> {
    let rel = canonical_path.strip_prefix(WS_EXTRA_PREFIX)?;
    if rel.is_empty() || rel.len() > MAX_WS_EXTRA_PATH_LEN {
        return None;
    }
    if rel.contains('\0')
        || rel.contains('\\')
        || rel.chars().any(|c| c.is_ascii_control())
        || rel.contains("__shardc__")
    {
        return None;
    }
    if rel == "Cargo.toml" || rel.starts_with("Cargo.toml/") {
        return None;
    }
    let mut depth = 0usize;
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        depth += 1;
        if depth > MAX_WS_EXTRA_PATH_DEPTH {
            return None;
        }
    }
    Some(rel)
}

/// Returns `true` iff `canonical_path` is a valid `ws_extra/<rel>` path.
pub fn is_valid_ws_extra_canonical_path(canonical_path: &str) -> bool {
    parse_valid_ws_extra_rel(canonical_path).is_some()
}

/// Returns `true` iff `extra_rel` (a validated path relative to workspace root)
/// collides with `Cargo.toml` or with the member directory `ws_rel` (either equal to
/// `ws_rel`, nested under `ws_rel/`, or an ancestor prefix of `ws_rel`).
pub fn ws_extra_rel_conflicts_with_ws_rel(extra_rel: &str, ws_rel: &str) -> bool {
    if extra_rel.is_empty()
        || ws_rel.is_empty()
        || extra_rel == "Cargo.toml"
        || extra_rel.starts_with("Cargo.toml/")
        || extra_rel == ws_rel
    {
        return true;
    }
    extra_rel
        .strip_prefix(ws_rel)
        .is_some_and(|rest| rest.starts_with('/'))
        || ws_rel
            .strip_prefix(extra_rel)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns `true` iff `req.input_manifest` contains any `"ws_extra"` or `"ws_extra/..."` entry.
pub fn request_has_ws_extra_files(req: &ExecuteRequest) -> bool {
    req.input_manifest
        .iter()
        .any(|f| f.canonical_path == "ws_extra" || f.canonical_path.starts_with(WS_EXTRA_PREFIX))
}

fn is_safe_rustdoc_filter_token(tok: &str) -> bool {
    !tok.is_empty()
        && !tok.starts_with('-')
        && !tok.starts_with('@')
        && !tok.contains('/')
        && !tok.contains('\\')
        && !tok.contains("..")
}

fn validate_rustdoc_test_threads(val: &str) -> Result<(), String> {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid --test-threads value: {val:?}"));
    }
    let n = val
        .parse::<u32>()
        .map_err(|_| format!("invalid --test-threads value: {val:?}"))?;
    if !(1..=1024).contains(&n) {
        return Err(format!("--test-threads out of range (1..=1024): {n}"));
    }
    Ok(())
}

/// Validates a single `--test-args` value string using a strict stateful `libtest` allowlist.
/// - Empty or ASCII-space-only string: returns `Ok(())` (matches empty `--test-args ""` / no extra args).
/// - Rejects any char `c` where `c.is_control()` OR `(c.is_whitespace() && c != ' ')` (blocks
///   Unicode whitespace smuggling like `\u{3000}` / `\u{00A0}` that `rustdoc`'s `str::split_whitespace()`
///   would split into extra flags!) OR `matches!(c, '\'' | '"' | '\\')`.
/// - Splits on `' '`, ignoring empty segments, then parses sequentially:
///   - 0-arg flags: `--nocapture`, `--show-output`, `--ignored`, `--include-ignored`, `--exact`, `--list`, `--quiet`
///   - `--skip` (next token or `=<tok>`): non-empty safe filter token
///   - `--format` (next token or `=<val>`): strictly `pretty | terse | json`
///   - `--color` (next token or `=<val>`): strictly `auto | always | never`
///   - `--test-threads` (next token or `=<n>`): non-empty ASCII digits ONLY (`n.bytes().all(|b| b.is_ascii_digit())`,
///     rejecting `"+4"`), parsed `u32` in `1..=1024`
///   - Safe filter token (positional): non-empty, does NOT start with `'-'` or `'@'`,
///     contains NO `'/'`, `'\\'`, or `".."`
/// - Any other flag/token is rejected.
pub fn validate_rustdoc_test_args(val: &str) -> Result<(), String> {
    for c in val.chars() {
        if c.is_control() || (c.is_whitespace() && c != ' ') || matches!(c, '\'' | '"' | '\\') {
            return Err(format!("forbidden character {c:?} in --test-args"));
        }
    }
    let tokens: Vec<&str> = val.split(' ').filter(|s| !s.is_empty()).collect();
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if matches!(
            tok,
            "--nocapture"
                | "--show-output"
                | "--ignored"
                | "--include-ignored"
                | "--exact"
                | "--list"
                | "--quiet"
        ) {
            i += 1;
            continue;
        }
        if tok == "--skip" {
            let Some(&next) = tokens.get(i + 1) else {
                return Err("missing filter token after \"--skip\"".to_string());
            };
            if !is_safe_rustdoc_filter_token(next) {
                return Err(format!("invalid --skip filter token: {next:?}"));
            }
            i += 2;
            continue;
        }
        if let Some(v) = tok.strip_prefix("--skip=") {
            if !is_safe_rustdoc_filter_token(v) {
                return Err(format!("invalid --skip filter token: {v:?}"));
            }
            i += 1;
            continue;
        }
        if tok == "--format" {
            let Some(&next) = tokens.get(i + 1) else {
                return Err("missing value after \"--format\"".to_string());
            };
            if !matches!(next, "pretty" | "terse" | "json") {
                return Err(format!("invalid --format value: {next:?}"));
            }
            i += 2;
            continue;
        }
        if let Some(v) = tok.strip_prefix("--format=") {
            if !matches!(v, "pretty" | "terse" | "json") {
                return Err(format!("invalid --format value: {v:?}"));
            }
            i += 1;
            continue;
        }
        if tok == "--color" {
            let Some(&next) = tokens.get(i + 1) else {
                return Err("missing value after \"--color\"".to_string());
            };
            if !matches!(next, "auto" | "always" | "never") {
                return Err(format!("invalid --color value: {next:?}"));
            }
            i += 2;
            continue;
        }
        if let Some(v) = tok.strip_prefix("--color=") {
            if !matches!(v, "auto" | "always" | "never") {
                return Err(format!("invalid --color value: {v:?}"));
            }
            i += 1;
            continue;
        }
        if tok == "--test-threads" {
            let Some(&next) = tokens.get(i + 1) else {
                return Err("missing value after \"--test-threads\"".to_string());
            };
            validate_rustdoc_test_threads(next)?;
            i += 2;
            continue;
        }
        if let Some(v) = tok.strip_prefix("--test-threads=") {
            validate_rustdoc_test_threads(v)?;
            i += 1;
            continue;
        }
        if is_safe_rustdoc_filter_token(tok) {
            i += 1;
            continue;
        }
        return Err(format!("unsupported --test-args token: {tok:?}"));
    }
    Ok(())
}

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

/// Convenience wrapper over `ExecuteRequest.normalized_env`.
pub fn canonical_ws_rel_dir(req: &ExecuteRequest) -> Option<&str> {
    canonical_ws_rel_dir_from_env(&req.normalized_env)
}

/// Returns the requested real `CARGO_MANIFEST_DIR` bind-mount path when
/// `normalized_env` specifies a non-empty `CARGO_MANIFEST_DIR` other than
/// `/__shardc__/src`, `/__shardc__/ws`, and `/__shardc__/ws/...`.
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

/// Convenience wrapper over `ExecuteRequest.normalized_env`.
pub fn requested_manifest_dir_mount(req: &ExecuteRequest) -> Option<&str> {
    requested_manifest_dir_mount_from_env(&req.normalized_env)
}

/// Returns `true` when `value` equals `<CANONICAL_PREFIX>/out` without embedding
/// the contiguous literal in `libshardc`'s `.rodata`.
pub fn is_canonical_out_dir(value: &str) -> bool {
    value.strip_prefix(crate::proto::CANONICAL_PREFIX) == Some("/out")
}

/// Returns the requested real `OUT_DIR` bind-mount path when `normalized_env`
/// specifies a non-empty `OUT_DIR` other than `<CANONICAL_PREFIX>/out`.
pub fn requested_out_dir_mount_from_env(env: &[crate::proto::EnvVar]) -> Option<&str> {
    env.iter()
        .find(|e| e.key == "OUT_DIR")
        .map(|e| e.value.as_str())
        .filter(|v| !v.is_empty() && !is_canonical_out_dir(v))
}

/// Convenience wrapper over `ExecuteRequest.normalized_env`.
pub fn requested_out_dir_mount(req: &ExecuteRequest) -> Option<&str> {
    requested_out_dir_mount_from_env(&req.normalized_env)
}

/// Returns `true` when any manifest entry is a `TreeBundle` archive.
pub fn request_has_tree_bundles(req: &ExecuteRequest) -> bool {
    req.input_manifest
        .iter()
        .any(|f| f.kind == crate::proto::InputKind::TreeBundle as i32)
}

pub fn request_link_mode(req: &ExecuteRequest) -> crate::proto::LinkMode {
    crate::proto::LinkMode::try_from(req.link_mode).unwrap_or(crate::proto::LinkMode::None)
}

/// Returns `true` ONLY when `args` (before `"--"`) has NO `--test` flag AND
/// specifies at least one `--crate-type` / `--crate-type=<csv>` item AND ALL specified crate
/// types are `"proc-macro"` (skipping `"--"` as a `--crate-type` value, matching
/// `analyze_cgu_sharding`). This ensures `--crate-type proc-macro --test` and
/// `--crate-type=bin,proc-macro` are NEVER misclassified as cacheable proc-macros!
pub fn args_are_proc_macro(args: &[String]) -> bool {
    let mut crate_types: Vec<&str> = Vec::new();
    let mut is_test = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "--test" {
            is_test = true;
            i += 1;
            continue;
        }
        if arg == "--crate-type" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                for item in val.split(',').filter(|s| !s.is_empty()) {
                    crate_types.push(item);
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--crate-type=") {
            for item in val.split(',').filter(|s| !s.is_empty()) {
                crate_types.push(item);
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    !is_test && !crate_types.is_empty() && crate_types.iter().all(|ct| *ct == "proc-macro")
}

/// Returns `true` ONLY when `req.normalized_args` is a proc-macro invocation.
/// See [`args_are_proc_macro`] for exact rules.
pub fn request_is_proc_macro(req: &ExecuteRequest) -> bool {
    args_are_proc_macro(&req.normalized_args)
}

/// Returns `true` when `req` is a remote-linked non-`proc-macro` executable
/// (`--crate-type bin` or `--test` with `LinkMode::WorkerNativeLibc` or
/// `LinkMode::ClientVirtualSysroot`).
pub fn request_is_linked_binary(req: &ExecuteRequest) -> bool {
    let Ok(mode) = crate::proto::LinkMode::try_from(req.link_mode) else {
        return false;
    };
    mode != crate::proto::LinkMode::None && !request_is_proc_macro(req)
}

/// Returns `true` when an execution request must bypass the Action Cache.
pub fn should_skip_action_cache(req: &ExecuteRequest) -> bool {
    if req.no_cache {
        return true;
    }
    let Ok(mode) = crate::proto::LinkMode::try_from(req.link_mode) else {
        return true;
    };
    if mode == crate::proto::LinkMode::WorkerNativeLibc
        && (!request_is_proc_macro(req) || req.max_worker_glibc.is_none())
    {
        return true;
    }
    false
}

/// Overlapped live upload (`M7c-2`) is strictly restricted to uncached, materialized
/// outputs (`!req.omit_output_blobs`): cached actions must commit to CAS before AC write,
/// and thin `./target` stub actions (`omit_output_blobs = true`) are not downloaded by the client and
/// could race downstream dependent crates' `FindMissingBlobs` if not yet committed.
pub fn should_allow_overlapped_upload(req: &ExecuteRequest) -> bool {
    should_skip_action_cache(req) && !req.omit_output_blobs
}

/// Returns `true` when any `deps/` manifest input is a host-loaded dynamic library
/// (`.so`, `.dylib`, or `.dll`, e.g. a proc-macro), requiring `worker.host_triple == req.host_triple`.
pub fn request_requires_host_abi(req: &ExecuteRequest) -> bool {
    req.input_manifest.iter().any(|f| {
        f.kind == crate::proto::InputKind::Regular as i32
            && f.canonical_path.starts_with("deps/")
            && (f.canonical_path.ends_with(".so")
                || f.canonical_path.ends_with(".dylib")
                || std::path::Path::new(&f.canonical_path)
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("dll")))
    })
}

/// Returns `true` when any `deps/` manifest input is a Linux `.so` requiring glibc version matching.
pub fn request_needs_glibc(req: &ExecuteRequest) -> bool {
    req.input_manifest.iter().any(|f| {
        f.kind == crate::proto::InputKind::Regular as i32
            && f.canonical_path.starts_with("deps/")
            && f.canonical_path.ends_with(".so")
    })
}

pub fn compute_action_key(req: &ExecuteRequest) -> String {
    let mut h = blake3::Hasher::new();
    let requires_host_abi = request_requires_host_abi(req);

    write_str(&mut h, "shardc-action-key-v2");
    write_u32(&mut h, req.protocol_version);
    write_str(&mut h, &req.rustc_release);
    write_str(&mut h, &req.rustc_commit_hash);
    write_bool(&mut h, requires_host_abi);
    if requires_host_abi {
        write_str(&mut h, &req.host_triple);
    }
    write_str(&mut h, &req.target_triple);
    write_str(&mut h, &req.llvm_version);

    write_u64(&mut h, req.normalized_args.len() as u64);
    for arg in &req.normalized_args {
        write_str(&mut h, arg);
    }

    let mut env = req.normalized_env.clone();
    env.sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.value.cmp(&b.value)));
    write_u64(&mut h, env.len() as u64);
    for entry in &env {
        write_str(&mut h, &entry.key);
        write_str(&mut h, &entry.value);
    }

    let mut manifest = req.input_manifest.clone();
    manifest.sort_by(|a, b| {
        a.canonical_path
            .cmp(&b.canonical_path)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.is_executable.cmp(&b.is_executable))
            .then_with(|| a.digest.cmp(&b.digest))
            .then_with(|| a.symlink_target.cmp(&b.symlink_target))
    });
    write_u64(&mut h, manifest.len() as u64);
    for entry in &manifest {
        write_str(&mut h, &entry.canonical_path);
        write_i32(&mut h, entry.kind);
        write_bool(&mut h, entry.is_executable);
        write_str(&mut h, &entry.digest);
        write_str(&mut h, &entry.symlink_target);
    }

    if req.link_mode != crate::proto::LinkMode::None as i32 {
        write_i32(&mut h, req.link_mode);
        if req.link_mode == crate::proto::LinkMode::WorkerNativeLibc as i32 {
            if request_is_proc_macro(req) {
                write_str(&mut h, "proc-macro-cross-glibc");
            } else {
                match &req.max_worker_glibc {
                    Some(g) => {
                        write_bool(&mut h, true);
                        write_u32(&mut h, g.major);
                        write_u32(&mut h, g.minor);
                    }
                    None => {
                        write_bool(&mut h, false);
                    }
                }
            }
        }
    }

    if req.driver_kind != crate::proto::DriverKind::Rustc as i32 {
        write_str(&mut h, "driver-kind");
        write_i32(&mut h, req.driver_kind);
        if req.driver_kind == crate::proto::DriverKind::RustdocTest as i32 {
            write_str(&mut h, "rustdoc-merge-mode");
            write_i32(&mut h, req.rustdoc_merge_mode);
        }
    }

    if !req.real_ws_manifest_root.is_empty() {
        write_str(&mut h, "real-ws-manifest-root");
        write_str(&mut h, &req.real_ws_manifest_root);
    }

    if req.thinlto_mode != crate::proto::ThinLtoMode::Default as i32 {
        write_str(&mut h, "thinlto-mode");
        write_i32(&mut h, req.thinlto_mode);
    }

    h.finalize().to_hex().to_string()
}

pub const REMOTE_C_CACHE_KEY_DOMAIN: &str = "shardc-cc-remote-v1";

/// Computes the Coordinator-side tenant-private remote C action cache key.
/// Strictly separate from client-side local `shardc-cc-key-v1`: hashes executing
/// worker `clang` identity (version + banner) instead of local compiler identity
/// or raw `SDKROOT` path.
pub fn compute_remote_c_action_key(
    req: &crate::proto::ExecuteCRequest,
    worker_clang: &crate::proto::ClangToolchainInfo,
) -> String {
    let mut h = blake3::Hasher::new();
    write_str(&mut h, REMOTE_C_CACHE_KEY_DOMAIN);
    write_u32(&mut h, req.protocol_version);
    write_str(&mut h, &worker_clang.clang_version);
    write_str(&mut h, &worker_clang.version_banner);
    write_str(&mut h, &req.target_triple);
    write_str(&mut h, &req.deployment_target);
    if !req.msvc_compat_version.is_empty() {
        h.update(b"msvc_compat_version\0");
        h.update(req.msvc_compat_version.as_bytes());
        h.update(b"\0");
    }
    write_str(&mut h, &req.language);
    write_u64(&mut h, req.compile_flags.len() as u64);
    for flag in &req.compile_flags {
        write_str(&mut h, flag);
    }
    write_str(&mut h, &req.preprocessed_digest);
    h.finalize().to_hex().to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodegenBackend {
    Default,
    Llvm,
    Cranelift,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedCodegenBackend {
    pub effective: CodegenBackend,
    pub has_explicit_flag: bool,
}

/// Scans `args` up to `"--"` and extracts the effective `-Z codegen-backend=<val>`
/// (accepting `-Z <val>`, `-Z<val>`, and underscore spelling `codegen_backend`)
/// using `rustc`'s last-wins rule.
///
/// Only exact lowercase `"cranelift"` and `"llvm"` are recognized as valid backend
/// values; any `-Z codegen-backend...` occurrence still sets `has_explicit_flag = true`.
pub fn parse_effective_codegen_backend(args: &[String]) -> ParsedCodegenBackend {
    let mut effective = CodegenBackend::Default;
    let mut has_explicit_flag = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        let (z_val, step) = if arg == "-Z" {
            match args.get(i + 1) {
                Some(next) => (next.as_str(), 2),
                None => break,
            }
        } else if let Some(rest) = arg.strip_prefix("-Z")
            && !rest.is_empty()
        {
            (rest, 1)
        } else if matches!(
            arg.as_str(),
            "-C" | "--codegen"
                | "-L"
                | "-l"
                | "-A"
                | "--allow"
                | "-W"
                | "--warn"
                | "-D"
                | "--deny"
                | "-F"
                | "--forbid"
                | "--force-warn"
                | "--cfg"
                | "--check-cfg"
                | "--crate-name"
                | "--crate-type"
                | "--out-dir"
                | "--emit"
                | "--extern"
                | "--remap-path-prefix"
                | "--remap-path-scope"
                | "--edition"
                | "--error-format"
                | "--json"
                | "--color"
                | "--diagnostic-width"
                | "--cap-lints"
                | "--target"
                | "-o"
                | "--sysroot"
        ) {
            i += 2;
            continue;
        } else {
            i += 1;
            continue;
        };

        let (raw_key, opt_val) = match z_val.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (z_val, None),
        };
        if raw_key.replace('_', "-") == "codegen-backend" {
            has_explicit_flag = true;
            match opt_val {
                Some("cranelift") => effective = CodegenBackend::Cranelift,
                Some("llvm") => effective = CodegenBackend::Llvm,
                _ => {}
            }
        }
        i += step;
    }
    ParsedCodegenBackend {
        effective,
        has_explicit_flag,
    }
}

pub fn request_requires_cranelift(req: &ExecuteRequest) -> bool {
    parse_effective_codegen_backend(&req.normalized_args).effective == CodegenBackend::Cranelift
}

pub(crate) enum ScannedArg<'a> {
    Codegen(&'a str, Option<&'a str>),
    Flag(&'a str),
}

pub(crate) fn scan_codegen_flags_until_dashdash(
    args: &[String],
    mut on_item: impl FnMut(ScannedArg<'_>),
) {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "-C" || arg == "--codegen" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                let (raw_key, opt_val) = match val.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (val.as_str(), None),
                };
                on_item(ScannedArg::Codegen(&raw_key.replace('_', "-"), opt_val));
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=") {
            let (raw_key, opt_val) = match val.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (val, None),
            };
            on_item(ScannedArg::Codegen(&raw_key.replace('_', "-"), opt_val));
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C")
            && !val.is_empty()
        {
            let (raw_key, opt_val) = match val.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (val, None),
            };
            on_item(ScannedArg::Codegen(&raw_key.replace('_', "-"), opt_val));
            i += 1;
            continue;
        }
        on_item(ScannedArg::Flag(arg));
        if is_non_codegen_two_arg_flag(arg)
            && let Some(next) = args.get(i + 1)
            && next != "--"
        {
            i += 2;
        } else {
            i += 1;
        }
    }
}

/// Returns `true` when `args` (stopping at `"--"`) enable debuginfo (last flag wins):
/// `-g` enables debuginfo; `-C`/`--codegen` `debuginfo` or `debug-info` (with `_` normalized
/// to `-`, matching `src/client/classify.rs:546`) sets `false` for `"0"` / `"none"`
/// (case-insensitive) and `true` for any other value or bare flag.
pub fn args_enable_debuginfo(args: &[String]) -> bool {
    let mut enabled = false;
    scan_codegen_flags_until_dashdash(args, |item| match item {
        ScannedArg::Codegen("debuginfo" | "debug-info", opt_val) => {
            enabled = match opt_val {
                None => true,
                Some(v) => !matches!(v.to_ascii_lowercase().as_str(), "0" | "none"),
            };
        }
        ScannedArg::Flag("-g") => {
            enabled = true;
        }
        _ => {}
    });
    enabled
}

/// Returns `true` when `args` (stopping at `"--"`) set `-C`/`--codegen` `split-debuginfo=packed`
/// (or `split_debuginfo=packed`, last flag wins, case-insensitive).
pub fn args_request_packed_split_debuginfo(args: &[String]) -> bool {
    let mut packed = false;
    scan_codegen_flags_until_dashdash(args, |item| {
        if let ScannedArg::Codegen("split-debuginfo", opt_val) = item {
            packed = opt_val.is_some_and(|v| v.eq_ignore_ascii_case("packed"));
        }
    });
    packed
}

/// Returns `true` when `args` (stopping at `"--"`) set `-C`/`--codegen` `split-debuginfo=unpacked`
/// (or `split_debuginfo=unpacked`, last flag wins, case-insensitive).
pub fn args_request_unpacked_split_debuginfo(args: &[String]) -> bool {
    let mut unpacked = false;
    scan_codegen_flags_until_dashdash(args, |item| {
        if let ScannedArg::Codegen("split-debuginfo", opt_val) = item {
            unpacked = opt_val.is_some_and(|v| v.eq_ignore_ascii_case("unpacked"));
        }
    });
    unpacked
}

/// Extracts the last `--remap-path-prefix` target for `/__shardc__/emit=<target>` (stopping at
/// `"--"`), skipping values of `-C`/`--codegen` and `is_non_codegen_two_arg_flag` (guarding
/// `next != "--"`) so flag values cannot spoof `--remap-path-prefix`.
/// Handles both two-token `["--remap-path-prefix", "/__shardc__/emit=<target>"]` and single-token
/// `"--remap-path-prefix=/__shardc__/emit=<target>"`. Last matching `/__shardc__/emit=` wins; an
/// empty target resets the result to `None`.
pub fn extract_emit_dir_remap_target(args: &[String]) -> Option<String> {
    let prefix = format!("{}/emit=", crate::proto::CANONICAL_PREFIX);
    let mut out: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "--remap-path-prefix" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                if let Some(target) = val.strip_prefix(&prefix) {
                    out = (!target.is_empty()).then(|| target.to_string());
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--remap-path-prefix=") {
            if let Some(target) = val.strip_prefix(&prefix) {
                out = (!target.is_empty()).then(|| target.to_string());
            }
            i += 1;
            continue;
        }
        if (arg == "-C" || arg == "--codegen" || is_non_codegen_two_arg_flag(arg))
            && args.get(i + 1).is_some_and(|next| next != "--")
        {
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

/// Extracts the sanitized per-binary `.dwo` scope directory `<crate_name><extra_filename>` from
/// `args` (stopping at `"--"`):
/// - Reads last `--crate-name <v>` / `--crate-name=<v>` using the same two-arg skip loop
///   (defaults to `"crate"` if absent).
/// - Reads last `-C`/`--codegen` `extra-filename` (with `_` normalized to `-` by
///   `scan_codegen_flags_until_dashdash`; `opt_val.unwrap_or("")`, defaults to `""`).
/// - Returns `None` if the combined `<crate_name><extra_filename>` is empty, equals `"."` or
///   `".."`, exceeds 255 bytes, or contains `/`, `\`, NUL, ASCII control characters, or
///   whitespace.
pub fn extract_dtlto_dwo_scope_dir(args: &[String]) -> Option<String> {
    let mut crate_name = "crate".to_string();
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "--crate-name" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                crate_name = val.clone();
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--crate-name=") {
            crate_name = val.to_string();
            i += 1;
            continue;
        }
        if (arg == "-C" || arg == "--codegen" || is_non_codegen_two_arg_flag(arg))
            && args.get(i + 1).is_some_and(|next| next != "--")
        {
            i += 2;
            continue;
        }
        i += 1;
    }

    let mut extra_filename = String::new();
    scan_codegen_flags_until_dashdash(args, |item| {
        if let ScannedArg::Codegen("extra-filename", opt_val) = item {
            extra_filename = opt_val.unwrap_or("").to_string();
        }
    });

    let scope = format!("{crate_name}{extra_filename}");
    if scope.is_empty()
        || scope == "."
        || scope == ".."
        || scope.len() > 255
        || scope.chars().any(|c| {
            c == '/' || c == '\\' || c == '\0' || c.is_ascii_control() || c.is_whitespace()
        })
    {
        return None;
    }
    Some(scope)
}

/// Returns `true` when `req` is a Darwin `ClientVirtualSysroot` link invocation requesting
/// packed split-debuginfo WITH debuginfo enabled (`args_request_packed_split_debuginfo` &&
/// `args_enable_debuginfo`), requiring a Linux worker with `dsymutil` installed
/// (`supports_darwin_dsymutil == true`).
pub fn request_requires_darwin_dsymutil(req: &ExecuteRequest) -> bool {
    req.link_mode == crate::proto::LinkMode::ClientVirtualSysroot as i32
        && crate::toolchain::is_darwin_target(&req.target_triple)
        && args_request_packed_split_debuginfo(&req.normalized_args)
        && args_enable_debuginfo(&req.normalized_args)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CguShardingAnalysis {
    pub eligible: bool,
    pub inject_lto_off: bool,
    pub explicit_codegen_units: Option<u32>,
}

const SHARDED_LTO_OFF_DOMAIN: &str = "shardc-action-key-v2-sharded-lto-off";

fn is_off_value(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "off" | "false" | "no" | "n")
}

/// Returns `true` when `args` enables Rust/LLVM LTO (`-C lto`, `-C lto=thin`,
/// `-C lto=yes`, `-C lto=fat`, `-C lto=true`, `-C lto=y`) or `-C linker-plugin-lto`
/// (honoring last-flag-wins semantics, stopping at `--`).
pub fn args_have_lto_enabled(args: &[String]) -> bool {
    let mut lto_enabled = false;
    let mut linker_plugin_lto = false;
    scan_codegen_flags_until_dashdash(args, |item| match item {
        ScannedArg::Codegen("lto", v) => {
            lto_enabled = v.is_none_or(|s| !is_off_value(s));
        }
        ScannedArg::Codegen("linker-plugin-lto", v) => {
            linker_plugin_lto = v.is_none_or(|s| !is_off_value(s));
        }
        _ => {}
    });
    lto_enabled || linker_plugin_lto
}

/// Returns `true` when normalized rustc args enable `-C linker-plugin-lto`
/// (bare, `yes`, `true`, `y`, `on`, or any non-off value), using last-flag-wins
/// semantics and stopping at `--`.
pub fn args_have_linker_plugin_lto(args: &[String]) -> bool {
    let mut enabled = false;
    scan_codegen_flags_until_dashdash(args, |flag| {
        if let ScannedArg::Codegen("linker-plugin-lto", v) = flag {
            enabled = v.is_none_or(|val| !is_off_value(val));
        }
    });
    enabled
}

/// Determines `extract_embedded_llvmbc` for proactively pre-unpacking a compiled `.rlib`
/// from the crate's normalized `rustc` args (stopping at `"--"`, last-flag-wins):
/// - `Some(false)` when `-C linker-plugin-lto` is enabled (raw LLVM bitcode members),
/// - `None` when `-C embed-bitcode=no|off|false|n` is set without `-C linker-plugin-lto`,
/// - `Some(true)` otherwise (standard embedded `.llvmbc` inside ELF `.o` members).
pub fn args_rlib_extract_embedded_llvmbc(args: &[String]) -> Option<bool> {
    let mut linker_plugin_lto = false;
    let mut embed_bitcode = true;
    scan_codegen_flags_until_dashdash(args, |item| match item {
        ScannedArg::Codegen("linker-plugin-lto", v) => {
            linker_plugin_lto = v.is_none_or(|val| !is_off_value(val));
        }
        ScannedArg::Codegen("embed-bitcode", v) => {
            embed_bitcode = v.is_none_or(|val| !is_off_value(val));
        }
        _ => {}
    });
    if linker_plugin_lto {
        Some(false)
    } else if embed_bitcode {
        Some(true)
    } else {
        None
    }
}

/// Returns `true` when the execute request is a `ClientVirtualSysroot` link
/// with `-C linker-plugin-lto` enabled, requiring toolchain-bundled `rust-lld`.
pub fn request_requires_bundled_rust_lld(req: &ExecuteRequest) -> bool {
    req.link_mode == crate::proto::LinkMode::ClientVirtualSysroot as i32
        && args_have_linker_plugin_lto(&req.normalized_args)
}

pub(crate) fn is_non_codegen_two_arg_flag(arg: &str) -> bool {
    matches!(
        arg,
        "-L" | "-l"
            | "-A"
            | "--allow"
            | "-W"
            | "--warn"
            | "-D"
            | "--deny"
            | "-F"
            | "--forbid"
            | "--force-warn"
            | "--cfg"
            | "--check-cfg"
            | "--crate-name"
            | "--crate-type"
            | "--out-dir"
            | "--emit"
            | "--extern"
            | "--remap-path-prefix"
            | "--remap-path-scope"
            | "--edition"
            | "--error-format"
            | "--json"
            | "--color"
            | "--diagnostic-width"
            | "--cap-lints"
            | "--target"
            | "-o"
            | "--sysroot"
            | "--print"
            | "--explain"
            | "-Z"
    )
}

/// Returns `true` when normalized rustc args (before `--`) have an effective
/// `-C lto=thin` setting (last-flag-wins), without `-C linker-plugin-lto`,
/// without `-C instrument-coverage`, and without `-Z codegen-backend=cranelift`.
/// Non-`-C` two-argument flag values (e.g. `--cfg -Clto=thin`) are skipped so
/// flag values never spoof codegen options.
pub fn args_have_effective_thin_lto_only(args: &[String]) -> bool {
    let mut effective_lto: Option<&str> = None;
    let mut linker_plugin_lto = false;
    let mut instrument_coverage = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        let (codegen_val, step) = if arg == "-C" || arg == "--codegen" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                (val.as_str(), 2usize)
            } else {
                i += 1;
                continue;
            }
        } else if let Some(val) = arg.strip_prefix("--codegen=") {
            (val, 1usize)
        } else if let Some(val) = arg.strip_prefix("-C")
            && !val.is_empty()
        {
            (val, 1usize)
        } else if is_non_codegen_two_arg_flag(arg) {
            if let Some(next) = args.get(i + 1)
                && next != "--"
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        } else {
            i += 1;
            continue;
        };

        let (raw_key, opt_val) = match codegen_val.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (codegen_val, None),
        };
        match raw_key.replace('_', "-").as_str() {
            "lto" => {
                effective_lto = Some(opt_val.unwrap_or("yes"));
            }
            "linker-plugin-lto" => {
                linker_plugin_lto = opt_val.is_none_or(|v| !is_off_value(v));
            }
            "instrument-coverage" => {
                instrument_coverage = opt_val.is_none_or(|v| !is_off_value(v));
            }
            _ => {}
        }
        i += step;
    }

    effective_lto == Some("thin")
        && !linker_plugin_lto
        && !instrument_coverage
        && parse_effective_codegen_backend(args).effective != CodegenBackend::Cranelift
}

/// Returns `true` iff `args` effectively disable embedded `.rmeta` inside `.rlib` via
/// `-Z embed-metadata=no` (or `=false`/`=off`/`=n`, last-flag-wins, stopping at `--`).
///
/// Used when validating or classifying `-Z embed-metadata` flags; `.rmeta` pipelining
/// supports both embedded and `-Z embed-metadata=no` crates by preserving matching
/// `--remap-path-prefix` flags on local fallback so SVH matches.
pub fn args_disable_embed_metadata(args: &[String]) -> bool {
    let mut disabled = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        let (z_val, step) = if arg == "-Z" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                (val.as_str(), 2usize)
            } else {
                i += 1;
                continue;
            }
        } else if let Some(val) = arg.strip_prefix("-Z")
            && !val.is_empty()
        {
            (val, 1usize)
        } else if matches!(arg, "-C" | "--codegen") || is_non_codegen_two_arg_flag(arg) {
            if let Some(next) = args.get(i + 1)
                && next != "--"
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        } else {
            i += 1;
            continue;
        };

        let (raw_key, opt_val) = match z_val.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (z_val, None),
        };
        if raw_key.replace('_', "-") == "embed-metadata" {
            disabled = opt_val.is_some_and(is_off_value);
        }
        i += step;
    }
    disabled
}

/// Returns `true` when normalized rustc args (before `--`) represent a compiled
/// `bin` or `--test` target (mirroring `client/classify.rs` crate-type and emit rules).
pub fn args_are_compiled_bin_or_test(args: &[String]) -> bool {
    let mut is_test = false;
    let mut crate_types: Vec<&str> = Vec::new();
    let mut emit_kinds: Vec<&str> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "--test" {
            is_test = true;
            i += 1;
            continue;
        }
        if arg == "--crate-type" {
            let Some(val) = args.get(i + 1) else {
                return false;
            };
            if val == "--" || val.is_empty() {
                return false;
            }
            for ct in val.split(',') {
                if ct.is_empty() {
                    return false;
                }
                crate_types.push(ct);
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--crate-type=") {
            if val.is_empty() {
                return false;
            }
            for ct in val.split(',') {
                if ct.is_empty() {
                    return false;
                }
                crate_types.push(ct);
            }
            i += 1;
            continue;
        }
        if arg == "--emit" {
            let Some(val) = args.get(i + 1) else {
                return false;
            };
            if val == "--" || val.is_empty() {
                return false;
            }
            for item in val.split(',') {
                let kind = item.split_once('=').map_or(item, |(k, _)| k);
                if kind.is_empty() {
                    return false;
                }
                emit_kinds.push(kind);
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--emit=") {
            if val.is_empty() {
                return false;
            }
            for item in val.split(',') {
                let kind = item.split_once('=').map_or(item, |(k, _)| k);
                if kind.is_empty() {
                    return false;
                }
                emit_kinds.push(kind);
            }
            i += 1;
            continue;
        }
        if arg == "-C" || arg == "--codegen" || is_non_codegen_two_arg_flag(arg) {
            if let Some(next) = args.get(i + 1)
                && next != "--"
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        i += 1;
    }

    let emit_ok = emit_kinds.is_empty()
        || (emit_kinds
            .iter()
            .all(|k| matches!(*k, "dep-info" | "metadata" | "link"))
            && emit_kinds.iter().any(|k| *k == "link"));
    let crate_type_ok = (is_test && crate_types.iter().all(|ct| *ct == "bin"))
        || (!is_test
            && (crate_types.is_empty()
                || (crate_types.len() == 1 && crate_types[0] == "bin")));
    emit_ok && crate_type_ok
}

/// Returns `true` when normalized rustc args enable LTO, `linker-plugin-lto`, or
/// an optimizing level (`-O` / `opt-level=2|3|s|z`) combined with `codegen-units=1`
/// (using last-flag-wins semantics via `scan_codegen_flags_until_dashdash`).
pub fn args_indicate_high_memory_compile(args: &[String]) -> bool {
    if args_have_lto_enabled(args) {
        return true;
    }
    let mut codegen_units: Option<u32> = None;
    let mut high_opt_level = false;
    scan_codegen_flags_until_dashdash(args, |item| match item {
        ScannedArg::Flag("-O") => {
            high_opt_level = true;
        }
        ScannedArg::Codegen("opt-level", Some(v)) => {
            high_opt_level = matches!(v, "2" | "3" | "s" | "z");
        }
        ScannedArg::Codegen("codegen-units", v) => {
            codegen_units = v.and_then(|s| s.parse::<u32>().ok());
        }
        _ => {}
    });
    codegen_units == Some(1) && high_opt_level
}

pub fn request_indicates_high_memory_compile(req: &ExecuteRequest) -> bool {
    args_indicate_high_memory_compile(&req.normalized_args)
}

pub fn analyze_cgu_sharding(req: &ExecuteRequest) -> CguShardingAnalysis {
    let ineligible = || CguShardingAnalysis {
        eligible: false,
        inject_lto_off: false,
        explicit_codegen_units: None,
    };

    if req.driver_kind != crate::proto::DriverKind::Rustc as i32
        || !req.allow_cgu_sharding
        || !req.rustc_release.contains("-nightly")
        || req.link_mode != crate::proto::LinkMode::None as i32
    {
        return ineligible();
    }
    if parse_effective_codegen_backend(&req.normalized_args).has_explicit_flag {
        return ineligible();
    }

    let mut opt_level = "0".to_string();
    let mut explicit_lto: Option<String> = None;
    let mut linker_plugin_lto = false;
    let mut has_save_temps = false;
    let mut is_test = false;
    let mut explicit_codegen_units: Option<u32> = None;
    let mut crate_types: Vec<String> = Vec::new();
    let mut emit_kinds: Vec<String> = Vec::new();

    let mut apply_codegen = |val: &str| {
        let (raw_key, opt_val) = match val.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (val, None),
        };
        let key = raw_key.replace('_', "-");
        match key.as_str() {
            "opt-level" => {
                if let Some(v) = opt_val {
                    opt_level = v.to_string();
                }
            }
            "lto" => {
                explicit_lto = Some(
                    opt_val
                        .map(|v| v.to_ascii_lowercase())
                        .unwrap_or_else(|| "yes".to_string()),
                );
            }
            "linker-plugin-lto" => {
                linker_plugin_lto = opt_val.is_none_or(|v| !is_off_value(v));
            }
            "save-temps" => {
                has_save_temps = opt_val.is_none_or(|v| !is_off_value(v));
            }
            "codegen-units" => {
                explicit_codegen_units =
                    opt_val.and_then(|v| v.parse::<u32>().ok()).or(Some(1));
            }
            _ => {}
        }
    };

    let args = &req.normalized_args;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "-O" {
            apply_codegen("opt-level=2");
            i += 1;
            continue;
        }
        if arg == "--test" {
            is_test = true;
            i += 1;
            continue;
        }
        if arg == "-C" || arg == "--codegen" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                apply_codegen(val);
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=") {
            apply_codegen(val);
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C")
            && !val.is_empty()
        {
            apply_codegen(val);
            i += 1;
            continue;
        }
        if arg == "--crate-type" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                for item in val.split(',').filter(|s| !s.is_empty()) {
                    crate_types.push(item.to_string());
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--crate-type=") {
            for item in val.split(',').filter(|s| !s.is_empty()) {
                crate_types.push(item.to_string());
            }
            i += 1;
            continue;
        }
        if arg == "--emit" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                for item in val.split(',').filter(|s| !s.is_empty()) {
                    emit_kinds.push(item.to_string());
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--emit=") {
            for item in val.split(',').filter(|s| !s.is_empty()) {
                emit_kinds.push(item.to_string());
            }
            i += 1;
            continue;
        }
        i += 1;
    }

    let crate_type_ok = !crate_types.is_empty()
        && crate_types.iter().all(|ct| ct == "lib" || ct == "rlib");
    let emit_ok = emit_kinds.is_empty()
        || (emit_kinds.iter().any(|e| e == "link")
            && !emit_kinds.iter().any(|e| {
                matches!(e.as_str(), "asm" | "llvm-ir" | "llvm-bc" | "obj") || e.contains('=')
            }));
    let codegen_units_ok = !matches!(explicit_codegen_units, Some(0 | 1));
    let lto_ok = explicit_lto.as_deref().is_none_or(is_off_value);

    if is_test
        || !crate_type_ok
        || !emit_ok
        || has_save_temps
        || linker_plugin_lto
        || !codegen_units_ok
        || !lto_ok
    {
        return ineligible();
    }

    let opt_level_optimized = matches!(opt_level.as_str(), "1" | "2" | "3" | "s" | "z");
    let inject_lto_off = opt_level_optimized && explicit_lto.is_none();

    CguShardingAnalysis {
        eligible: true,
        inject_lto_off,
        explicit_codegen_units,
    }
}

pub fn compute_sharded_action_key(req: &ExecuteRequest) -> Option<String> {
    let analysis = analyze_cgu_sharding(req);
    if !analysis.eligible || !analysis.inject_lto_off {
        return None;
    }
    let normal_key = compute_action_key(req);
    let mut hasher = blake3::Hasher::new();
    write_str(&mut hasher, SHARDED_LTO_OFF_DOMAIN);
    write_str(&mut hasher, &normal_key);
    Some(hasher.finalize().to_hex().to_string())
}

pub const BITCODE_SHARDED_DOMAIN: &str = "shardc-action-key-v2-bitcode-sharded";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcodeShardingAnalysis {
    pub eligible: bool,
    pub codegen_spec: BitcodeCodeGenSpec,
    pub explicit_codegen_units: Option<u32>,
}

pub fn analyze_bitcode_sharding(req: &ExecuteRequest) -> BitcodeShardingAnalysis {
    let ineligible = || BitcodeShardingAnalysis {
        eligible: false,
        codegen_spec: BitcodeCodeGenSpec::default(),
        explicit_codegen_units: None,
    };

    let link_mode_ok = req.link_mode == crate::proto::LinkMode::None as i32
        || req.link_mode == crate::proto::LinkMode::ClientVirtualSysroot as i32;
    if req.driver_kind != crate::proto::DriverKind::Rustc as i32
        || !req.allow_cgu_sharding
        || !link_mode_ok
        || !(req.target_triple.contains("-linux-")
            || req.target_triple == "aarch64-apple-darwin"
            || req.target_triple == "x86_64-pc-windows-msvc")
        || req.rustc_commit_hash.is_empty()
        || req.rustc_commit_hash == "unknown"
        || req.llvm_version.is_empty()
        || req.llvm_version == "unknown"
    {
        return ineligible();
    }
    if request_requires_cranelift(req) {
        return ineligible();
    }
    let is_client_virtual_sysroot =
        req.link_mode == crate::proto::LinkMode::ClientVirtualSysroot as i32;

    let mut opt_level = "0".to_string();
    let mut explicit_lto: Option<String> = None;
    let mut linker_plugin_lto = false;
    let mut has_save_temps = false;
    let mut instrument_coverage = false;
    let mut has_sticky_reject = false;
    let mut split_debuginfo: Option<String> = None;
    let mut target_cpu: Result<String, ()> = Ok(String::new());
    let mut target_feature_parts: Vec<String> = Vec::new();
    let mut embed_bitcode = true;
    let mut reloc_model: Result<u32, ()> = Ok(2);
    let mut code_model: Result<u32, ()> = Ok(0);
    let mut is_test = false;
    let mut explicit_codegen_units: Option<u32> = None;
    let mut crate_types: Vec<String> = Vec::new();
    let mut emit_kinds: Vec<String> = Vec::new();

    let mut apply_codegen = |val: &str| {
        let (raw_key, opt_val) = match val.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (val, None),
        };
        let key = raw_key.replace('_', "-");
        match key.as_str() {
            "opt-level" => {
                if let Some(v) = opt_val {
                    opt_level = v.to_string();
                }
            }
            "lto" => {
                explicit_lto = Some(
                    opt_val
                        .map(|v| v.to_ascii_lowercase())
                        .unwrap_or_else(|| "yes".to_string()),
                );
            }
            "linker-plugin-lto" => {
                linker_plugin_lto = opt_val.is_none_or(|v| !is_off_value(v));
            }
            "save-temps" => {
                has_save_temps = opt_val.is_none_or(|v| !is_off_value(v));
            }
            "instrument-coverage" => {
                instrument_coverage = opt_val.is_none_or(|v| !is_off_value(v));
            }
            "llvm-args" | "profile-generate" | "profile-use" => {
                has_sticky_reject = true;
            }
            "split-debuginfo" => {
                split_debuginfo = opt_val.map(|v| v.to_ascii_lowercase());
            }
            "target-cpu" => {
                target_cpu = match opt_val {
                    Some(v) if !v.eq_ignore_ascii_case("native") => Ok(v.to_string()),
                    _ => Err(()),
                };
            }
            "target-feature" => {
                if let Some(v) = opt_val
                    && !v.is_empty()
                {
                    target_feature_parts.push(v.to_string());
                }
            }
            "embed-bitcode" => {
                embed_bitcode = opt_val.is_none_or(|v| !is_off_value(v));
            }
            "relocation-model" => {
                reloc_model = match opt_val.map(|v| v.to_ascii_lowercase()).as_deref() {
                    Some("default") => Ok(0),
                    Some("static") => Ok(1),
                    Some("pic" | "pie") => Ok(2),
                    Some("dynamic-no-pic") => Ok(3),
                    Some("ropi") => Ok(4),
                    Some("rwpi") => Ok(5),
                    Some("ropi-rwpi") => Ok(6),
                    _ => Err(()),
                };
            }
            "code-model" => {
                code_model = match opt_val.map(|v| v.to_ascii_lowercase()).as_deref() {
                    Some("tiny") => Ok(2),
                    Some("small") => Ok(3),
                    Some("kernel") => Ok(4),
                    Some("medium") => Ok(5),
                    Some("large") => Ok(6),
                    _ => Err(()),
                };
            }
            "codegen-units" => {
                explicit_codegen_units =
                    opt_val.and_then(|v| v.parse::<u32>().ok()).or(Some(1));
            }
            _ => {}
        }
    };

    let args = &req.normalized_args;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "-O" {
            apply_codegen("opt-level=2");
            i += 1;
            continue;
        }
        if arg == "--test" {
            is_test = true;
            i += 1;
            continue;
        }
        if arg == "-C" || arg == "--codegen" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                apply_codegen(val);
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=") {
            apply_codegen(val);
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C")
            && !val.is_empty()
        {
            apply_codegen(val);
            i += 1;
            continue;
        }
        if arg == "--crate-type" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                for item in val.split(',').filter(|s| !s.is_empty()) {
                    crate_types.push(item.to_string());
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--crate-type=") {
            for item in val.split(',').filter(|s| !s.is_empty()) {
                crate_types.push(item.to_string());
            }
            i += 1;
            continue;
        }
        if arg == "--emit" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                for item in val.split(',').filter(|s| !s.is_empty()) {
                    emit_kinds.push(item.to_string());
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--emit=") {
            for item in val.split(',').filter(|s| !s.is_empty()) {
                emit_kinds.push(item.to_string());
            }
            i += 1;
            continue;
        }
        i += 1;
    }

    let opt_level_ok = matches!(opt_level.as_str(), "1" | "2" | "3" | "s" | "z");
    let crate_type_ok = if is_client_virtual_sysroot {
        !args_are_proc_macro(&req.normalized_args)
            && ((!is_test
                && (crate_types.is_empty()
                    || (crate_types.len() == 1 && crate_types[0] == "bin")))
                || (is_test && crate_types.iter().all(|ct| ct == "bin")))
    } else {
        !is_test
            && !crate_types.is_empty()
            && crate_types.iter().all(|ct| ct == "lib" || ct == "rlib")
    };
    let emit_ok = emit_kinds.is_empty()
        || (emit_kinds.iter().any(|e| e == "link")
            && !emit_kinds.iter().any(|e| {
                matches!(e.as_str(), "asm" | "llvm-ir" | "llvm-bc" | "obj") || e.contains('=')
            }));
    let codegen_units_ok = !matches!(explicit_codegen_units, Some(0 | 1));
    let lto_ok = explicit_lto.as_deref().is_none_or(is_off_value);
    let is_darwin = crate::toolchain::is_darwin_target(&req.target_triple);
    let is_windows_msvc = crate::toolchain::is_windows_msvc_target(&req.target_triple);
    let split_debuginfo_ok = if is_darwin {
        !matches!(split_debuginfo.as_deref(), Some("unpacked" | "packed"))
            && !(is_client_virtual_sysroot
                && args_enable_debuginfo(&req.normalized_args)
                && split_debuginfo.as_deref() != Some("off"))
    } else if is_windows_msvc {
        matches!(split_debuginfo.as_deref(), None | Some("off" | "packed"))
    } else {
        !matches!(split_debuginfo.as_deref(), Some("unpacked" | "packed"))
    };

    let (Ok(target_cpu), Ok(reloc_model), Ok(code_model)) = (target_cpu, reloc_model, code_model)
    else {
        return ineligible();
    };

    let effective_embed_bitcode = if is_client_virtual_sysroot {
        false
    } else {
        embed_bitcode
    };

    if !opt_level_ok
        || !crate_type_ok
        || !emit_ok
        || has_save_temps
        || linker_plugin_lto
        || instrument_coverage
        || has_sticky_reject
        || !split_debuginfo_ok
        || !codegen_units_ok
        || !lto_ok
        || (is_windows_msvc && effective_embed_bitcode)
    {
        return ineligible();
    }

    BitcodeShardingAnalysis {
        eligible: true,
        codegen_spec: BitcodeCodeGenSpec {
            opt_level,
            target_cpu,
            target_features: target_feature_parts.join(","),
            reloc_model,
            code_model,
            embed_bitcode: effective_embed_bitcode,
        },
        explicit_codegen_units,
    }
}

pub fn compute_bitcode_sharded_action_key(req: &ExecuteRequest) -> Option<String> {
    let link_mode_ok = req.link_mode == crate::proto::LinkMode::None as i32
        || req.link_mode == crate::proto::LinkMode::ClientVirtualSysroot as i32;
    if !link_mode_ok {
        return None;
    }
    let analysis = analyze_bitcode_sharding(req);
    if !analysis.eligible {
        return None;
    }
    let normal_key = compute_action_key(req);
    let mut hasher = blake3::Hasher::new();
    write_str(&mut hasher, BITCODE_SHARDED_DOMAIN);
    write_str(&mut hasher, &normal_key);
    Some(hasher.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{EnvVar, GlibcVersion, InlineBlob, InputFile, InputKind, PROTOCOL_VERSION};

    fn sample_request() -> ExecuteRequest {
        ExecuteRequest {
            protocol_version: PROTOCOL_VERSION,
            rustc_release: "1.85.0".to_string(),
            rustc_commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "19.1".to_string(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "foo".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
            normalized_env: vec![
                EnvVar {
                    key: "CARGO_CRATE_NAME".to_string(),
                    value: "foo".to_string(),
                },
                EnvVar {
                    key: "CARGO_PKG_VERSION".to_string(),
                    value: "0.1.0".to_string(),
                },
            ],
            input_manifest: vec![
                InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: "a".repeat(64),
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "src/link.rs".to_string(),
                    kind: InputKind::Symlink as i32,
                    is_executable: false,
                    digest: String::new(),
                    symlink_target: "lib.rs".to_string(),
                },
            ],
            no_cache: false,
            client_glibc: Some(GlibcVersion {
                major: 2,
                minor: 39,
            }),
            local_idle_slots: 4,
            rustup_toolchain_hint: Some("stable".to_string()),
            rustc_commit_date: "2025-02-17".to_string(),
            local_speed_score: 0.0,
            inline_inputs: Vec::new(),
            estimated_duration_ms: 0,
            allow_cgu_sharding: false,
            crates_io_hints: Vec::new(),
            omit_output_blobs: false,
            session_id: String::new(),
            prefer_remote_queue: false,
            link_mode: crate::proto::LinkMode::None as i32,
            min_worker_glibc: None,
            max_worker_glibc: None,
            source_bytes: 0,
            is_workspace_crate: false,
            parallel_frontend_threads: 0,
            driver_kind: crate::proto::DriverKind::Rustc as i32,
            rustdoc_merge_mode: crate::proto::RustdocMergeMode::RustdocMergeDefault as i32,
            real_ws_manifest_root: String::new(),
            thinlto_mode: 0,
            delta_base_digest: String::new(),
            disable_fast_rmeta: false,
        }
    }

    #[test]
    fn action_key_deterministic_across_env_and_manifest_order() {
        let req1 = sample_request();
        let mut req2 = sample_request();
        req2.normalized_env.reverse();
        req2.input_manifest.reverse();

        let key1 = compute_action_key(&req1);
        let key2 = compute_action_key(&req2);
        assert_eq!(key1.len(), 64);
        assert!(key1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(key1, key2);
    }

    #[test]
    fn action_key_ignores_non_keyed_fields() {
        let req1 = sample_request();
        let mut req2 = sample_request();
        req2.no_cache = true;
        req2.client_glibc = Some(GlibcVersion {
            major: 2,
            minor: 31,
        });
        req2.local_idle_slots = 0;
        req2.local_speed_score = 4.5;
        req2.rustup_toolchain_hint = Some("nightly-2026-01-01".to_string());
        req2.inline_inputs = vec![InlineBlob {
            digest: "b".repeat(64),
            data: b"inline-payload".to_vec(),
            is_zstd: false,
            raw_len: 0,
        }];
        req2.estimated_duration_ms = 12_345;

        assert_eq!(compute_action_key(&req1), compute_action_key(&req2));
    }

    #[test]
    fn action_key_ignores_commit_date() {
        let req1 = sample_request();
        let mut req2 = sample_request();
        req2.rustc_commit_date = "2026-11-03".to_string();
        req2.local_speed_score = 9.25;

        assert_eq!(compute_action_key(&req1), compute_action_key(&req2));
    }

    #[test]
    fn action_key_length_prefix_prevents_collision() {
        let mut req1 = sample_request();
        req1.normalized_args = vec!["ab".to_string(), "c".to_string()];

        let mut req2 = sample_request();
        req2.normalized_args = vec!["a".to_string(), "bc".to_string()];

        assert_ne!(compute_action_key(&req1), compute_action_key(&req2));

        let mut req_exec = sample_request();
        req_exec.input_manifest[0].is_executable = true;
        assert_ne!(compute_action_key(&sample_request()), compute_action_key(&req_exec));

        let mut req_kind = sample_request();
        req_kind.input_manifest[0].kind = InputKind::Symlink as i32;
        assert_ne!(compute_action_key(&sample_request()), compute_action_key(&req_kind));
    }

    #[test]
    fn action_key_v2_cross_host_pure_rust_matches_and_host_abi_differs() {
        let mut mac_req = sample_request();
        mac_req.host_triple = "aarch64-apple-darwin".to_string();
        mac_req.target_triple = "aarch64-apple-darwin".to_string();
        assert!(!request_requires_host_abi(&mac_req));
        assert!(!request_needs_glibc(&mac_req));

        let mut linux_req = sample_request();
        linux_req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        linux_req.target_triple = "aarch64-apple-darwin".to_string();
        assert!(!request_requires_host_abi(&linux_req));
        assert!(!request_needs_glibc(&linux_req));

        // Pure-Rust cross-host requests for the same target share an ActionKey.
        assert_eq!(compute_action_key(&mac_req), compute_action_key(&linux_req));

        // Adding a .dylib input requires host ABI (without glibc matching).
        let dylib_input = InputFile {
            canonical_path: "deps/0/libpm.dylib".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: "c".repeat(64),
            symlink_target: String::new(),
        };
        let mut mac_dylib = mac_req.clone();
        mac_dylib.input_manifest.push(dylib_input.clone());
        let mut linux_dylib = linux_req.clone();
        linux_dylib.input_manifest.push(dylib_input);
        assert!(request_requires_host_abi(&mac_dylib));
        assert!(!request_needs_glibc(&mac_dylib));
        assert_ne!(compute_action_key(&mac_dylib), compute_action_key(&linux_dylib));

        // Adding a .so input requires both host ABI and glibc matching.
        let so_input = InputFile {
            canonical_path: "deps/0/libpm.so".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: "d".repeat(64),
            symlink_target: String::new(),
        };
        let mut mac_so = mac_req;
        mac_so.input_manifest.push(so_input.clone());
        let mut linux_so = linux_req;
        linux_so.input_manifest.push(so_input);
        assert!(request_requires_host_abi(&mac_so));
        assert!(request_needs_glibc(&mac_so));
        assert_ne!(compute_action_key(&mac_so), compute_action_key(&linux_so));
    }

    #[test]
    fn action_key_cgu_sharding_analysis_eligibility_lto_and_two_key() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        let base_nightly = |args: Vec<String>| -> ExecuteRequest {
            let mut req = sample_request();
            req.rustc_release = "1.101.0-nightly".to_string();
            req.allow_cgu_sharding = true;
            req.normalized_args = args;
            req
        };

        // 1. allow_cgu_sharding does NOT change compute_action_key (K_normal unchanged).
        let mut req_no_shard = base_nightly(s(&["--crate-type", "rlib", "-O", "/__shardc__/src/lib.rs"]));
        req_no_shard.allow_cgu_sharding = false;
        let req_shard = base_nightly(s(&["--crate-type", "rlib", "-O", "/__shardc__/src/lib.rs"]));
        let k_normal = compute_action_key(&req_no_shard);
        assert_eq!(k_normal, compute_action_key(&req_shard));

        // 2. Stable toolchain or allow_cgu_sharding = false -> ineligible & None.
        let mut stable_req = req_shard.clone();
        stable_req.rustc_release = "1.85.0".to_string();
        assert_eq!(
            analyze_cgu_sharding(&stable_req),
            CguShardingAnalysis {
                eligible: false,
                inject_lto_off: false,
                explicit_codegen_units: None,
            }
        );
        assert_eq!(compute_sharded_action_key(&stable_req), None);
        assert_eq!(
            analyze_cgu_sharding(&req_no_shard),
            CguShardingAnalysis {
                eligible: false,
                inject_lto_off: false,
                explicit_codegen_units: None,
            }
        );
        assert_eq!(compute_sharded_action_key(&req_no_shard), None);

        // 3. Nightly rlib at opt-level=0 -> eligible, inject_lto_off = false, None.
        let opt0_req = base_nightly(s(&["--crate-type", "rlib", "/__shardc__/src/lib.rs"]));
        assert_eq!(
            analyze_cgu_sharding(&opt0_req),
            CguShardingAnalysis {
                eligible: true,
                inject_lto_off: false,
                explicit_codegen_units: None,
            }
        );
        assert_eq!(compute_sharded_action_key(&opt0_req), None);

        // 4. Nightly rlib at -O / -C opt-level=3 / --codegen=opt_level=s without explicit -C lto -> inject_lto_off = true, Some(k != K_normal).
        for opt_args in [
            s(&["--crate-type", "rlib", "-O", "lib.rs"]),
            s(&["--crate-type=lib", "-C", "opt-level=3", "lib.rs"]),
            s(&["--crate-type", "lib,rlib", "--codegen=opt_level=s", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Copt-level=z", "lib.rs"]),
            s(&["--crate-type", "rlib", "--codegen", "opt-level=1", "lib.rs"]),
        ] {
            let r = base_nightly(opt_args);
            let a = analyze_cgu_sharding(&r);
            assert!(a.eligible && a.inject_lto_off, "expected eligible+inject_lto_off for {r:?}");
            let k_sharded = compute_sharded_action_key(&r).expect("expected sharded key");
            assert_eq!(k_sharded.len(), 64);
            assert_ne!(k_sharded, compute_action_key(&r));
        }

        // 5. Explicit -C lto=off/false/no/n -> eligible, inject_lto_off = false, None.
        for lto_off in ["off", "false", "no", "n", "OFF"] {
            let r = base_nightly(s(&[
                "--crate-type",
                "rlib",
                "-O",
                "-C",
                &format!("lto={lto_off}"),
                "lib.rs",
            ]));
            assert_eq!(
                analyze_cgu_sharding(&r),
                CguShardingAnalysis {
                    eligible: true,
                    inject_lto_off: false,
                    explicit_codegen_units: None,
                }
            );
            assert_eq!(compute_sharded_action_key(&r), None);
        }

        // 6. Last-flag-wins for -C lto.
        let lto_thin_then_off = base_nightly(s(&[
            "--crate-type",
            "rlib",
            "-O",
            "-C",
            "lto=thin",
            "-C",
            "lto=off",
            "lib.rs",
        ]));
        assert_eq!(
            analyze_cgu_sharding(&lto_thin_then_off),
            CguShardingAnalysis {
                eligible: true,
                inject_lto_off: false,
                explicit_codegen_units: None,
            }
        );

        let lto_off_then_thin = base_nightly(s(&[
            "--crate-type",
            "rlib",
            "-O",
            "-C",
            "lto=off",
            "-C",
            "lto=thin",
            "lib.rs",
        ]));
        assert!(!analyze_cgu_sharding(&lto_off_then_thin).eligible);

        let lto_bare = base_nightly(s(&["--crate-type", "rlib", "-O", "-C", "lto", "lib.rs"]));
        assert!(!analyze_cgu_sharding(&lto_bare).eligible);

        // 7. linker-plugin-lto, codegen-units, emit, crate-type, save-temps.
        assert!(!analyze_cgu_sharding(&base_nightly(s(&[
            "--crate-type",
            "rlib",
            "-C",
            "linker-plugin-lto",
            "lib.rs",
        ]))).eligible);
        assert!(!analyze_cgu_sharding(&base_nightly(s(&[
            "--crate-type",
            "rlib",
            "-Clinker-plugin-lto=on",
            "lib.rs",
        ]))).eligible);
        assert!(analyze_cgu_sharding(&base_nightly(s(&[
            "--crate-type",
            "rlib",
            "-C",
            "linker-plugin-lto=off",
            "lib.rs",
        ]))).eligible);

        assert!(!analyze_cgu_sharding(&base_nightly(s(&[
            "--crate-type",
            "rlib",
            "-C",
            "codegen-units=1",
            "lib.rs",
        ]))).eligible);
        assert_eq!(
            analyze_cgu_sharding(&base_nightly(s(&[
                "--crate-type",
                "rlib",
                "-O",
                "-C",
                "codegen-units=6",
                "lib.rs",
            ]))),
            CguShardingAnalysis {
                eligible: true,
                inject_lto_off: true,
                explicit_codegen_units: Some(6),
            }
        );

        assert!(!analyze_cgu_sharding(&base_nightly(s(&[
            "--crate-type",
            "rlib",
            "--emit=metadata",
            "lib.rs",
        ]))).eligible);
        assert!(!analyze_cgu_sharding(&base_nightly(s(&[
            "--crate-type",
            "rlib",
            "--emit=asm",
            "lib.rs",
        ]))).eligible);
        assert!(analyze_cgu_sharding(&base_nightly(s(&[
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "lib.rs",
        ]))).eligible);

        assert!(!analyze_cgu_sharding(&base_nightly(s(&[
            "--crate-type",
            "bin",
            "main.rs",
        ]))).eligible);
        assert!(!analyze_cgu_sharding(&base_nightly(s(&[
            "--crate-type",
            "rlib",
            "-C",
            "save-temps",
            "lib.rs",
        ]))).eligible);

        // Flags after `--` are ignored.
        let after_sep = base_nightly(s(&[
            "--crate-type",
            "rlib",
            "-O",
            "--",
            "-C",
            "lto=fat",
            "--crate-type",
            "bin",
        ]));
        assert!(analyze_cgu_sharding(&after_sep).eligible);
    }

    #[test]
    fn action_key_tree_bundle_detection_and_deterministic_hashing() {
        let regular_req = sample_request();
        assert!(!request_has_tree_bundles(&regular_req));
        assert!(!request_requires_host_abi(&regular_req));
        assert!(!request_needs_glibc(&regular_req));

        let mut bundle_req = sample_request();
        bundle_req.input_manifest[0] = InputFile {
            canonical_path: "src".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: "a".repeat(64),
            symlink_target: String::new(),
        };
        assert!(request_has_tree_bundles(&bundle_req));
        assert_ne!(
            compute_action_key(&regular_req),
            compute_action_key(&bundle_req)
        );

        let mut bundle_same_path_as_regular = sample_request();
        bundle_same_path_as_regular.input_manifest[0].kind = InputKind::TreeBundle as i32;
        assert_ne!(
            compute_action_key(&regular_req),
            compute_action_key(&bundle_same_path_as_regular)
        );

        // TreeBundle entries must never trigger host ABI or glibc matching even if named .so/.dylib.
        let mut bundle_so_dylib = sample_request();
        bundle_so_dylib.input_manifest = vec![
            InputFile {
                canonical_path: "fake.so".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: "b".repeat(64),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "fake.dylib".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: "c".repeat(64),
                symlink_target: String::new(),
            },
        ];
        assert!(request_has_tree_bundles(&bundle_so_dylib));
        assert!(!request_requires_host_abi(&bundle_so_dylib));
        assert!(!request_needs_glibc(&bundle_so_dylib));
    }

    #[test]
    fn action_key_ignores_crates_io_hints() {
        let req1 = sample_request();
        let mut req2 = sample_request();
        req2.crates_io_hints = vec![crate::proto::CratesIoHint {
            bundle_digest: "e".repeat(64),
            crate_name: "serde".to_string(),
            crate_version: "1.0.229".to_string(),
            package_sha256: "f".repeat(64),
        }];

        assert_eq!(compute_action_key(&req1), compute_action_key(&req2));
    }

    #[test]
    fn action_key_ignores_omit_output_blobs() {
        let mut req_false = sample_request();
        req_false.omit_output_blobs = false;
        let mut req_true = sample_request();
        req_true.omit_output_blobs = true;

        assert_eq!(compute_action_key(&req_false), compute_action_key(&req_true));
    }

    #[test]
    fn action_key_ignores_session_id_and_prefer_remote_queue() {
        let mut base = sample_request();
        base.rustc_release = "1.101.0-nightly".to_string();
        base.allow_cgu_sharding = true;
        base.normalized_args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "-O".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];

        let base_key = compute_action_key(&base);
        let base_sharded = compute_sharded_action_key(&base);
        assert!(base_sharded.is_some());

        let mut mutated = base.clone();
        mutated.session_id = "mr-session-12345".to_string();
        mutated.prefer_remote_queue = true;

        assert_eq!(compute_action_key(&mutated), base_key);
        assert_eq!(compute_sharded_action_key(&mutated), base_sharded);
    }

    #[test]
    fn host_abi_and_glibc_scoped_strictly_to_deps_prefix() {
        let mut deps_req = sample_request();
        deps_req.input_manifest.push(InputFile {
            canonical_path: "deps/0/libfoo.so".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: "1".repeat(64),
            symlink_target: String::new(),
        });
        assert!(request_requires_host_abi(&deps_req));
        assert!(request_needs_glibc(&deps_req));

        let mut native_req = sample_request();
        native_req.input_manifest.push(InputFile {
            canonical_path: "native/0/libfoo.so".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: "2".repeat(64),
            symlink_target: String::new(),
        });
        assert!(!request_requires_host_abi(&native_req));
        assert!(!request_needs_glibc(&native_req));

        let mut sysroot_req = sample_request();
        sysroot_req.input_manifest.push(InputFile {
            canonical_path: "sysroot/lib/libc.so.6".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: "3".repeat(64),
            symlink_target: String::new(),
        });
        assert!(!request_requires_host_abi(&sysroot_req));
        assert!(!request_needs_glibc(&sysroot_req));
    }

    #[test]
    fn action_key_unchanged_for_link_mode_none_and_keys_worker_native_libc_max_glibc() {
        let base_none = sample_request();
        let base_none_key = compute_action_key(&base_none);

        let mut none_with_glibc = sample_request();
        none_with_glibc.min_worker_glibc = Some(GlibcVersion {
            major: 2,
            minor: 31,
        });
        none_with_glibc.max_worker_glibc = Some(GlibcVersion {
            major: 2,
            minor: 39,
        });
        assert_eq!(compute_action_key(&none_with_glibc), base_none_key);

        let mut link_235 = sample_request();
        link_235.link_mode = crate::proto::LinkMode::WorkerNativeLibc as i32;
        link_235.max_worker_glibc = Some(GlibcVersion {
            major: 2,
            minor: 35,
        });
        let key_235 = compute_action_key(&link_235);
        assert_ne!(key_235, base_none_key);

        let mut link_239 = link_235.clone();
        link_239.max_worker_glibc = Some(GlibcVersion {
            major: 2,
            minor: 39,
        });
        let key_239 = compute_action_key(&link_239);
        assert_ne!(key_235, key_239);
        assert_ne!(key_239, base_none_key);

        let mut link_no_max = link_235.clone();
        link_no_max.max_worker_glibc = None;
        assert_ne!(compute_action_key(&link_no_max), key_235);

        // min_worker_glibc is a scheduler constraint, not part of ActionKey.
        let mut link_235_with_min = link_235.clone();
        link_235_with_min.min_worker_glibc = Some(GlibcVersion {
            major: 2,
            minor: 31,
        });
        assert_eq!(compute_action_key(&link_235_with_min), key_235);

        // request_is_proc_macro detects both flag spellings and rejects --test / mixed crate types.
        let mut pm_space = sample_request();
        pm_space.normalized_args = vec![
            "--crate-type".to_string(),
            "proc-macro".to_string(),
            "src/lib.rs".to_string(),
        ];
        assert!(request_is_proc_macro(&pm_space));

        let mut pm_eq = sample_request();
        pm_eq.normalized_args = vec![
            "--crate-type=proc-macro".to_string(),
            "src/lib.rs".to_string(),
        ];
        assert!(request_is_proc_macro(&pm_eq));

        let mut pm_test = pm_space.clone();
        pm_test.normalized_args.push("--test".to_string());
        assert!(!request_is_proc_macro(&pm_test));

        let mut pm_mixed = sample_request();
        pm_mixed.normalized_args = vec![
            "--crate-type=bin,proc-macro".to_string(),
            "src/lib.rs".to_string(),
        ];
        assert!(!request_is_proc_macro(&pm_mixed));
    }

    #[test]
    fn cgu_sharding_rejects_link_mode_nonzero_and_test_flag() {
        let mut base = sample_request();
        base.rustc_release = "1.101.0-nightly".to_string();
        base.allow_cgu_sharding = true;
        base.normalized_args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "-O".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        assert!(analyze_cgu_sharding(&base).eligible);
        assert!(compute_sharded_action_key(&base).is_some());

        let mut with_link_mode = base.clone();
        with_link_mode.link_mode = crate::proto::LinkMode::WorkerNativeLibc as i32;
        assert!(!analyze_cgu_sharding(&with_link_mode).eligible);
        assert_eq!(compute_sharded_action_key(&with_link_mode), None);

        let mut with_test = base.clone();
        with_test.normalized_args.push("--test".to_string());
        assert!(!analyze_cgu_sharding(&with_test).eligible);
        assert_eq!(compute_sharded_action_key(&with_test), None);

        // `--test` after `--` is a pass-through test runner arg, not rustc `--test`.
        let mut test_after_sep = base;
        test_after_sep.normalized_args.push("--".to_string());
        test_after_sep.normalized_args.push("--test".to_string());
        assert!(analyze_cgu_sharding(&test_after_sep).eligible);
        assert!(compute_sharded_action_key(&test_after_sep).is_some());
    }

    #[test]
    fn args_are_proc_macro_matches_proc_macro_and_excludes_test_and_bin() {
        let s = |items: &[&str]| items.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();

        assert!(args_are_proc_macro(&s(&[
            "--crate-type",
            "proc-macro",
            "src/lib.rs"
        ])));
        assert!(args_are_proc_macro(&s(&[
            "--crate-type=proc-macro",
            "src/lib.rs"
        ])));
        assert!(args_are_proc_macro(&s(&[
            "--crate-type",
            "proc-macro",
            "--",
            "--test",
            "--crate-type=bin"
        ])));

        assert!(!args_are_proc_macro(&s(&["src/lib.rs"])));
        assert!(!args_are_proc_macro(&s(&["--crate-type", "bin", "src/main.rs"])));
        assert!(!args_are_proc_macro(&s(&["--crate-type=rlib", "src/lib.rs"])));
        assert!(!args_are_proc_macro(&s(&[
            "--crate-type",
            "proc-macro",
            "--test",
            "src/lib.rs"
        ])));
        assert!(!args_are_proc_macro(&s(&[
            "--crate-type=bin,proc-macro",
            "src/lib.rs"
        ])));
        assert!(!args_are_proc_macro(&s(&[
            "--crate-type",
            "--",
            "proc-macro"
        ])));
    }

    #[test]
    fn bitcode_sharding_analysis_stable_nightly_opt_flags_and_exclusions() {
        let mut base = sample_request();
        base.allow_cgu_sharding = true;
        base.rustc_release = "1.99.1".to_string();
        base.normalized_args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "-C".to_string(),
            "opt-level=2".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];

        // Stable and nightly Linux ELF rlib with opt levels 1/2/3/s/z are eligible.
        for opt in ["1", "2", "3", "s", "z"] {
            for rel in ["1.99.1", "1.102.0-nightly"] {
                let mut req = base.clone();
                req.rustc_release = rel.to_string();
                req.normalized_args[3] = format!("opt-level={opt}");
                let analysis = analyze_bitcode_sharding(&req);
                assert!(analysis.eligible, "expected eligible for {rel} opt={opt}");
                assert_eq!(analysis.codegen_spec.opt_level, opt);
                assert!(analysis.codegen_spec.embed_bitcode);
                assert_eq!(analysis.codegen_spec.reloc_model, 2);
                assert_eq!(analysis.codegen_spec.code_model, 0);
            }
        }

        // Underscore spellings, -O, target-feature accumulation, embed-bitcode=no.
        let mut custom = base.clone();
        custom.normalized_args = vec![
            "--crate-type=lib".to_string(),
            "-O".to_string(),
            "-C".to_string(),
            "opt_level=3".to_string(),
            "-Cembed_bitcode=no".to_string(),
            "--codegen=target_feature=+avx2".to_string(),
            "-C".to_string(),
            "target-feature=".to_string(),
            "-C".to_string(),
            "target-feature".to_string(),
            "-C".to_string(),
            "target-feature=+fma".to_string(),
            "-C".to_string(),
            "target-cpu=znver3".to_string(),
            "-C".to_string(),
            "relocation-model=static".to_string(),
            "-C".to_string(),
            "code-model=small".to_string(),
            "-C".to_string(),
            "codegen-units=8".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        let custom_analysis = analyze_bitcode_sharding(&custom);
        assert!(custom_analysis.eligible);
        assert_eq!(custom_analysis.explicit_codegen_units, Some(8));
        assert_eq!(custom_analysis.codegen_spec.opt_level, "3");
        assert!(!custom_analysis.codegen_spec.embed_bitcode);
        assert_eq!(custom_analysis.codegen_spec.target_features, "+avx2,+fma");
        assert_eq!(custom_analysis.codegen_spec.target_cpu, "znver3");
        assert_eq!(custom_analysis.codegen_spec.reloc_model, 1);
        assert_eq!(custom_analysis.codegen_spec.code_model, 3);

        // Exclusions: -O0, non-Linux targets, unknown commit/llvm, --test, unsupported codegen flags, cgu=1, link_mode.
        let mut opt0 = base.clone();
        opt0.normalized_args[3] = "opt-level=0".to_string();
        assert!(!analyze_bitcode_sharding(&opt0).eligible);

        for non_linux in ["x86_64-apple-darwin", "x86_64-pc-windows-msvc"] {
            let mut req = base.clone();
            req.target_triple = non_linux.to_string();
            assert!(!analyze_bitcode_sharding(&req).eligible);
        }

        let mut bad_commit = base.clone();
        bad_commit.rustc_commit_hash = "unknown".to_string();
        assert!(!analyze_bitcode_sharding(&bad_commit).eligible);

        let mut bad_llvm = base.clone();
        bad_llvm.llvm_version = "unknown".to_string();
        assert!(!analyze_bitcode_sharding(&bad_llvm).eligible);

        for bad_flag in [
            "--test",
            "-C linker-plugin-lto",
            "-C save-temps",
            "-C lto=thin",
            "-C target-cpu=native",
            "-C llvm-args=-foo",
            "-C instrument-coverage",
            "-C profile-generate",
            "-C split-debuginfo=unpacked",
            "-C codegen-units=1",
        ] {
            let mut req = base.clone();
            for part in bad_flag.split_whitespace() {
                req.normalized_args.push(part.to_string());
            }
            assert!(
                !analyze_bitcode_sharding(&req).eligible,
                "expected {bad_flag} to be rejected"
            );
        }

        // Allowed negative/safe forms of coverage and split-debuginfo.
        let mut allowed_variants = base.clone();
        allowed_variants
            .normalized_args
            .extend(["-C", "instrument-coverage=off", "-C", "split-debuginfo=off"].map(String::from));
        assert!(analyze_bitcode_sharding(&allowed_variants).eligible);

        let mut bad_link_mode = base.clone();
        bad_link_mode.link_mode = crate::proto::LinkMode::WorkerNativeLibc as i32;
        assert!(!analyze_bitcode_sharding(&bad_link_mode).eligible);

        // Bitcode sharded action key is distinct from primary and M5a-2 sharded keys.
        let mut nightly = base.clone();
        nightly.rustc_release = "1.102.0-nightly".to_string();
        let primary_key = compute_action_key(&nightly);
        let m5a2_key = compute_sharded_action_key(&nightly).expect("m5a2 key");
        let bc_key = compute_bitcode_sharded_action_key(&nightly).expect("bc key");
        assert_ne!(bc_key, primary_key);
        assert_ne!(bc_key, m5a2_key);
        assert_eq!(compute_bitcode_sharded_action_key(&opt0), None);
    }

    #[test]
    fn bitcode_sharding_analysis_client_virtual_sysroot_bin_and_test() {
        let mut base = sample_request();
        base.allow_cgu_sharding = true;
        base.rustc_release = "1.99.1".to_string();
        base.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;

        // Eligible: explicit --crate-type bin with opt-level=2 -> embed_bitcode=false, bitcode action key Some.
        let mut explicit_bin = base.clone();
        explicit_bin.normalized_args = vec![
            "--crate-type".to_string(),
            "bin".to_string(),
            "-C".to_string(),
            "opt-level=2".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        let a_bin = analyze_bitcode_sharding(&explicit_bin);
        assert!(a_bin.eligible);
        assert!(!a_bin.codegen_spec.embed_bitcode);
        assert_eq!(a_bin.codegen_spec.opt_level, "2");
        let k_bin = compute_bitcode_sharded_action_key(&explicit_bin)
            .expect("ClientVirtualSysroot bin should produce bitcode_action_key");
        assert_eq!(k_bin.len(), 64);
        assert_ne!(k_bin, compute_action_key(&explicit_bin));

        // Eligible: implicit empty crate-types (defaults to bin) with opt-level=2.
        let mut implicit_bin = base.clone();
        implicit_bin.normalized_args = vec![
            "-C".to_string(),
            "opt-level=2".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        let a_imp = analyze_bitcode_sharding(&implicit_bin);
        assert!(a_imp.eligible);
        assert!(!a_imp.codegen_spec.embed_bitcode);
        assert!(compute_bitcode_sharded_action_key(&implicit_bin).is_some());

        // Eligible: --test (both with explicit --crate-type bin and implicit empty crate-types).
        let mut test_explicit = explicit_bin.clone();
        test_explicit.normalized_args.push("--test".to_string());
        let a_test_exp = analyze_bitcode_sharding(&test_explicit);
        assert!(a_test_exp.eligible);
        assert!(!a_test_exp.codegen_spec.embed_bitcode);
        assert!(compute_bitcode_sharded_action_key(&test_explicit).is_some());

        let mut test_implicit = implicit_bin.clone();
        test_implicit.normalized_args.push("--test".to_string());
        let a_test_imp = analyze_bitcode_sharding(&test_implicit);
        assert!(a_test_imp.eligible);
        assert!(!a_test_imp.codegen_spec.embed_bitcode);
        assert!(compute_bitcode_sharded_action_key(&test_implicit).is_some());

        // Rejects proc-macro under ClientVirtualSysroot.
        let mut proc_macro = base.clone();
        proc_macro.normalized_args = vec![
            "--crate-type".to_string(),
            "proc-macro".to_string(),
            "-C".to_string(),
            "opt-level=2".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        assert!(!analyze_bitcode_sharding(&proc_macro).eligible);
        assert_eq!(compute_bitcode_sharded_action_key(&proc_macro), None);

        // Rejects WorkerNativeLibc even for valid bin args.
        let mut native_libc = explicit_bin.clone();
        native_libc.link_mode = crate::proto::LinkMode::WorkerNativeLibc as i32;
        assert!(!analyze_bitcode_sharding(&native_libc).eligible);
        assert_eq!(compute_bitcode_sharded_action_key(&native_libc), None);

        // Rejects -C lto=thin, -C lto=fat, -C codegen-units=1, -C opt-level=0.
        for bad_flag in [
            "-C lto=thin",
            "-C lto=fat",
            "-C codegen-units=1",
            "-C opt-level=0",
        ] {
            let mut req = explicit_bin.clone();
            for part in bad_flag.split_whitespace() {
                req.normalized_args.push(part.to_string());
            }
            assert!(
                !analyze_bitcode_sharding(&req).eligible,
                "expected {bad_flag} to be rejected"
            );
        }

        // Rejects LinkMode::None for --test and bin.
        let mut none_bin = explicit_bin.clone();
        none_bin.link_mode = crate::proto::LinkMode::None as i32;
        assert!(!analyze_bitcode_sharding(&none_bin).eligible);

        let mut none_test = test_explicit.clone();
        none_test.link_mode = crate::proto::LinkMode::None as i32;
        assert!(!analyze_bitcode_sharding(&none_test).eligible);
    }

    #[test]
    fn should_allow_overlapped_upload_gates_on_uncached_and_non_thin_target() {
        // 1. WorkerNativeLibc non-proc-macro binary (omit_output_blobs = false) -> true.
        let mut native_link_bin = sample_request();
        native_link_bin.link_mode = crate::proto::LinkMode::WorkerNativeLibc as i32;
        native_link_bin.normalized_args = vec![
            "--crate-type".to_string(),
            "bin".to_string(),
            "src/main.rs".to_string(),
        ];
        native_link_bin.omit_output_blobs = false;
        assert!(should_skip_action_cache(&native_link_bin));
        assert!(should_allow_overlapped_upload(&native_link_bin));

        // 1b. ClientVirtualSysroot non-proc-macro binary with no_cache = false -> cacheable;
        // unconditional should_allow_overlapped_upload is false (worker uses conditional cap).
        let mut client_link_bin = sample_request();
        client_link_bin.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        client_link_bin.normalized_args = vec![
            "--crate-type".to_string(),
            "bin".to_string(),
            "src/main.rs".to_string(),
        ];
        client_link_bin.omit_output_blobs = false;
        assert!(!should_skip_action_cache(&client_link_bin));
        assert!(!should_allow_overlapped_upload(&client_link_bin));

        // 2. no_cache = true non-thin-target build -> true.
        let mut no_cache_rlib = sample_request();
        no_cache_rlib.no_cache = true;
        no_cache_rlib.omit_output_blobs = false;
        assert!(should_skip_action_cache(&no_cache_rlib));
        assert!(should_allow_overlapped_upload(&no_cache_rlib));

        // 3. Cached .rlib -> false.
        let cached_rlib = sample_request();
        assert!(!should_skip_action_cache(&cached_rlib));
        assert!(!should_allow_overlapped_upload(&cached_rlib));

        // 4. Cached proc-macro (even with ClientVirtualSysroot link_mode) -> false.
        let mut cached_proc_macro = sample_request();
        cached_proc_macro.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        cached_proc_macro.normalized_args = vec![
            "--crate-type".to_string(),
            "proc-macro".to_string(),
            "src/lib.rs".to_string(),
        ];
        cached_proc_macro.omit_output_blobs = false;
        assert!(!should_skip_action_cache(&cached_proc_macro));
        assert!(!should_allow_overlapped_upload(&cached_proc_macro));

        // 5. no_cache = true with omit_output_blobs = true (thin-target stub action) -> false.
        let mut no_cache_thin_target = sample_request();
        no_cache_thin_target.no_cache = true;
        no_cache_thin_target.omit_output_blobs = true;
        assert!(should_skip_action_cache(&no_cache_thin_target));
        assert!(!should_allow_overlapped_upload(&no_cache_thin_target));
    }

    #[test]
    fn request_is_linked_binary_and_m8b_cache_rules() {
        // 1. LinkMode::None (rlib or even --crate-type bin without remote linking) -> not linked binary.
        let mut rlib_req = sample_request();
        rlib_req.normalized_args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "src/lib.rs".to_string(),
        ];
        assert!(!request_is_linked_binary(&rlib_req));
        assert!(!should_skip_action_cache(&rlib_req));

        let mut invalid_mode = rlib_req.clone();
        invalid_mode.link_mode = 999;
        assert!(!request_is_linked_binary(&invalid_mode));
        assert!(should_skip_action_cache(&invalid_mode));

        // 2. ClientVirtualSysroot bin and --test -> linked binary, cacheable iff !no_cache.
        for args in [
            vec![
                "--crate-type".to_string(),
                "bin".to_string(),
                "-C".to_string(),
                "opt-level=2".to_string(),
                "src/main.rs".to_string(),
            ],
            vec![
                "--test".to_string(),
                "-C".to_string(),
                "opt-level=2".to_string(),
                "tests/it.rs".to_string(),
            ],
        ] {
            let mut req = sample_request();
            req.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
            req.allow_cgu_sharding = true;
            req.normalized_args = args;

            assert!(request_is_linked_binary(&req));
            assert!(!should_skip_action_cache(&req));
            let bc_key = compute_bitcode_sharded_action_key(&req);
            assert!(
                bc_key.is_some(),
                "non-LTO ClientVirtualSysroot bin/test must compute bitcode_action_key"
            );

            let mut req_nocache = req.clone();
            req_nocache.no_cache = true;
            assert!(request_is_linked_binary(&req_nocache));
            assert!(should_skip_action_cache(&req_nocache));
            // compute_bitcode_sharded_action_key is a pure key function independent of no_cache.
            assert_eq!(compute_bitcode_sharded_action_key(&req_nocache), bc_key);
        }

        // 3. ClientVirtualSysroot proc-macro -> NOT a linked binary, cacheable when !no_cache.
        let mut cvs_pm = sample_request();
        cvs_pm.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        cvs_pm.normalized_args = vec![
            "--crate-type".to_string(),
            "proc-macro".to_string(),
            "src/lib.rs".to_string(),
        ];
        assert!(!request_is_linked_binary(&cvs_pm));
        assert!(!should_skip_action_cache(&cvs_pm));

        // 4. WorkerNativeLibc bin and --test -> linked binary, ALWAYS skipped even with max_worker_glibc.
        for args in [
            vec![
                "--crate-type".to_string(),
                "bin".to_string(),
                "src/main.rs".to_string(),
            ],
            vec!["--test".to_string(), "tests/it.rs".to_string()],
        ] {
            let mut req = sample_request();
            req.link_mode = crate::proto::LinkMode::WorkerNativeLibc as i32;
            req.max_worker_glibc = Some(GlibcVersion {
                major: 2,
                minor: 35,
            });
            req.normalized_args = args;

            assert!(request_is_linked_binary(&req));
            assert!(should_skip_action_cache(&req));
            assert_eq!(compute_bitcode_sharded_action_key(&req), None);
        }

        // 5. WorkerNativeLibc proc-macro -> NOT a linked binary, cacheable iff max_worker_glibc is Some.
        let mut native_pm = sample_request();
        native_pm.link_mode = crate::proto::LinkMode::WorkerNativeLibc as i32;
        native_pm.normalized_args = vec![
            "--crate-type".to_string(),
            "proc-macro".to_string(),
            "src/lib.rs".to_string(),
        ];
        assert!(!request_is_linked_binary(&native_pm));
        assert!(should_skip_action_cache(&native_pm));
        native_pm.max_worker_glibc = Some(GlibcVersion {
            major: 2,
            minor: 35,
        });
        assert!(!should_skip_action_cache(&native_pm));
    }

    #[test]
    fn m8d_non_keyed_fields_do_not_change_action_key_or_bitcode_key() {
        let mut req1 = sample_request();
        req1.allow_cgu_sharding = true;
        req1.normalized_args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "-C".to_string(),
            "opt-level=2".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];

        let mut req2 = req1.clone();
        req2.source_bytes = 2 * 1024 * 1024;
        req2.is_workspace_crate = true;
        req2.parallel_frontend_threads = 6;

        assert_eq!(compute_action_key(&req1), compute_action_key(&req2));
        let bc1 = compute_bitcode_sharded_action_key(&req1).expect("bitcode eligible");
        let bc2 = compute_bitcode_sharded_action_key(&req2).expect("bitcode eligible");
        assert_eq!(bc1, bc2);
    }

    #[test]
    fn proc_macro_worker_native_libc_key_is_cross_glibc_and_non_pm_still_keys_glibc() {
        let g235 = GlibcVersion {
            major: 2,
            minor: 35,
        };
        let g239 = GlibcVersion {
            major: 2,
            minor: 39,
        };
        let g243 = GlibcVersion {
            major: 2,
            minor: 43,
        };

        let mut pm_base = sample_request();
        pm_base.normalized_args = vec![
            "--crate-type".to_string(),
            "proc-macro".to_string(),
            "src/lib.rs".to_string(),
        ];
        pm_base.link_mode = crate::proto::LinkMode::None as i32;
        let pm_none_key = compute_action_key(&pm_base);

        let mut pm_sysroot = pm_base.clone();
        pm_sysroot.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        let pm_sysroot_key = compute_action_key(&pm_sysroot);

        let mut pm_235 = pm_base.clone();
        pm_235.link_mode = crate::proto::LinkMode::WorkerNativeLibc as i32;
        pm_235.max_worker_glibc = Some(g235);
        let pm_key_235 = compute_action_key(&pm_235);

        let mut pm_239 = pm_235.clone();
        pm_239.max_worker_glibc = Some(g239);
        let mut pm_243 = pm_235.clone();
        pm_243.max_worker_glibc = Some(g243);
        let mut pm_none_glibc = pm_235.clone();
        pm_none_glibc.max_worker_glibc = None;

        assert_eq!(compute_action_key(&pm_239), pm_key_235);
        assert_eq!(compute_action_key(&pm_243), pm_key_235);
        assert_eq!(compute_action_key(&pm_none_glibc), pm_key_235);
        assert_ne!(pm_key_235, pm_none_key);
        assert_ne!(pm_key_235, pm_sysroot_key);
        assert!(should_skip_action_cache(&pm_none_glibc));
        assert!(!should_skip_action_cache(&pm_235));

        // Non-proc-macro invocations (including --crate-type proc-macro --test and mixed crate types)
        // under WorkerNativeLibc still include max_worker_glibc in compute_action_key.
        for args in [
            vec![
                "--crate-type".to_string(),
                "bin".to_string(),
                "src/main.rs".to_string(),
            ],
            vec![
                "--crate-type".to_string(),
                "proc-macro".to_string(),
                "--test".to_string(),
                "src/lib.rs".to_string(),
            ],
            vec![
                "--crate-type=bin,proc-macro".to_string(),
                "src/lib.rs".to_string(),
            ],
        ] {
            let mut req_235 = sample_request();
            req_235.normalized_args = args;
            req_235.link_mode = crate::proto::LinkMode::WorkerNativeLibc as i32;
            req_235.max_worker_glibc = Some(g235);

            let mut req_239 = req_235.clone();
            req_239.max_worker_glibc = Some(g239);

            let mut req_none = req_235.clone();
            req_none.max_worker_glibc = None;

            let k235 = compute_action_key(&req_235);
            let k239 = compute_action_key(&req_239);
            let knone = compute_action_key(&req_none);
            assert_ne!(k235, k239);
            assert_ne!(k235, knone);
            assert_ne!(k239, knone);
        }
    }

    #[test]
    fn parse_effective_codegen_backend_handles_all_spellings_and_last_wins() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        assert_eq!(
            parse_effective_codegen_backend(&s(&["--crate-type", "rlib", "lib.rs"])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Default,
                has_explicit_flag: false,
            }
        );

        assert_eq!(
            parse_effective_codegen_backend(&s(&["-Z", "codegen-backend=cranelift", "lib.rs"])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Cranelift,
                has_explicit_flag: true,
            }
        );

        assert_eq!(
            parse_effective_codegen_backend(&s(&["-Zcodegen-backend=cranelift", "lib.rs"])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Cranelift,
                has_explicit_flag: true,
            }
        );

        assert_eq!(
            parse_effective_codegen_backend(&s(&["-Z", "codegen_backend=cranelift", "lib.rs"])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Cranelift,
                has_explicit_flag: true,
            }
        );

        assert_eq!(
            parse_effective_codegen_backend(&s(&["-Z", "codegen-backend=llvm", "lib.rs"])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Llvm,
                has_explicit_flag: true,
            }
        );

        // Last-wins semantics.
        assert_eq!(
            parse_effective_codegen_backend(&s(&[
                "-Z",
                "codegen-backend=cranelift",
                "-Zcodegen-backend=llvm",
                "lib.rs",
            ])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Llvm,
                has_explicit_flag: true,
            }
        );
        assert_eq!(
            parse_effective_codegen_backend(&s(&[
                "-Z",
                "codegen-backend=llvm",
                "-Z",
                "codegen_backend=cranelift",
                "lib.rs",
            ])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Cranelift,
                has_explicit_flag: true,
            }
        );

        // Stops at "--".
        assert_eq!(
            parse_effective_codegen_backend(&s(&[
                "--crate-type",
                "rlib",
                "--",
                "-Z",
                "codegen-backend=cranelift",
            ])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Default,
                has_explicit_flag: false,
            }
        );

        // Ignores unrelated -Z embed-metadata=no.
        assert_eq!(
            parse_effective_codegen_backend(&s(&["-Z", "embed-metadata=no", "lib.rs"])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Default,
                has_explicit_flag: false,
            }
        );

        // Uppercase CRANELIFT is not classified as Cranelift, though has_explicit_flag is true.
        assert_eq!(
            parse_effective_codegen_backend(&s(&["-Z", "codegen-backend=CRANELIFT", "lib.rs"])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Default,
                has_explicit_flag: true,
            }
        );
    }

    #[test]
    fn parse_effective_codegen_backend_skips_two_arg_flag_values() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        // "--" as a two-arg flag value must not terminate scanning early.
        assert_eq!(
            parse_effective_codegen_backend(&s(&[
                "--crate-type",
                "rlib",
                "-A",
                "--",
                "-Z",
                "codegen-backend=cranelift",
                "lib.rs",
            ])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Cranelift,
                has_explicit_flag: true,
            }
        );

        // "-Zcodegen-backend=..." as a two-arg flag value must be skipped.
        assert_eq!(
            parse_effective_codegen_backend(&s(&[
                "--crate-type",
                "rlib",
                "-Z",
                "codegen-backend=cranelift",
                "-A",
                "-Zcodegen-backend=llvm",
                "lib.rs",
            ])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Cranelift,
                has_explicit_flag: true,
            }
        );

        assert_eq!(
            parse_effective_codegen_backend(&s(&[
                "--crate-type",
                "rlib",
                "--cfg",
                "-Zcodegen-backend=cranelift",
                "lib.rs",
            ])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Default,
                has_explicit_flag: false,
            }
        );

        // "-Z --" consumes "--" as -Z's value rather than stopping or falling through.
        assert_eq!(
            parse_effective_codegen_backend(&s(&[
                "--crate-type",
                "rlib",
                "-Z",
                "--",
                "-Z",
                "codegen-backend=cranelift",
                "lib.rs",
            ])),
            ParsedCodegenBackend {
                effective: CodegenBackend::Cranelift,
                has_explicit_flag: true,
            }
        );
    }

    #[test]
    fn analyze_cgu_sharding_rejects_explicit_codegen_backend() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        let make_nightly = |extra: &[&str]| {
            let mut req = sample_request();
            req.rustc_release = "1.101.0-nightly".to_string();
            req.allow_cgu_sharding = true;
            let mut args = s(&["--crate-type", "rlib", "-O", "/__shardc__/src/lib.rs"]);
            args.extend(extra.iter().map(|x| (*x).to_string()));
            req.normalized_args = args;
            req
        };

        assert!(analyze_cgu_sharding(&make_nightly(&[])).eligible);
        assert!(
            !analyze_cgu_sharding(&make_nightly(&["-Z", "codegen-backend=cranelift"])).eligible
        );
        assert!(!analyze_cgu_sharding(&make_nightly(&["-Zcodegen-backend=llvm"])).eligible);
    }

    #[test]
    fn analyze_bitcode_sharding_rejects_cranelift_and_allows_explicit_llvm() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        let make_release = |extra: &[&str]| {
            let mut req = sample_request();
            req.allow_cgu_sharding = true;
            let mut args = s(&["--crate-type", "rlib", "-O", "/__shardc__/src/lib.rs"]);
            args.extend(extra.iter().map(|x| (*x).to_string()));
            req.normalized_args = args;
            req
        };

        assert!(analyze_bitcode_sharding(&make_release(&[])).eligible);
        assert!(
            !analyze_bitcode_sharding(&make_release(&["-Z", "codegen-backend=cranelift"])).eligible
        );
        assert!(
            analyze_bitcode_sharding(&make_release(&["-Z", "codegen-backend=llvm"])).eligible
        );
        assert!(
            analyze_bitcode_sharding(&make_release(&[
                "-Z",
                "codegen-backend=cranelift",
                "-Zcodegen-backend=llvm",
            ]))
            .eligible
        );
    }

    #[test]
    fn compute_action_key_separates_cranelift_from_llvm() {
        let mut req_llvm = sample_request();
        req_llvm.normalized_args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "src/lib.rs".to_string(),
        ];

        let mut req_clif = req_llvm.clone();
        req_clif.normalized_args.push("-Z".to_string());
        req_clif
            .normalized_args
            .push("codegen-backend=cranelift".to_string());

        assert_ne!(
            compute_action_key(&req_llvm),
            compute_action_key(&req_clif)
        );
    }

    #[test]
    fn canonical_ws_rel_dir_and_requested_manifest_dir_mount_matrix() {
        use crate::proto::EnvVar;

        let make_env = |val: &str| {
            vec![EnvVar {
                key: "CARGO_MANIFEST_DIR".to_string(),
                value: val.to_string(),
            }]
        };

        // Empty value -> neither canonical ws nor real mount.
        let empty = make_env("");
        assert_eq!(canonical_ws_rel_dir_from_env(&empty), None);
        assert_eq!(requested_manifest_dir_mount_from_env(&empty), None);

        // /__shardc__/src -> neither canonical ws nor real mount.
        let canonical_src = make_env("/__shardc__/src");
        assert_eq!(canonical_ws_rel_dir_from_env(&canonical_src), None);
        assert_eq!(requested_manifest_dir_mount_from_env(&canonical_src), None);

        // /__shardc__/ws -> canonical ws root (""), NOT a real mount.
        let ws_root = make_env("/__shardc__/ws");
        assert_eq!(canonical_ws_rel_dir_from_env(&ws_root), Some(""));
        assert_eq!(requested_manifest_dir_mount_from_env(&ws_root), None);

        // /__shardc__/ws/crates/foo -> canonical ws member ("crates/foo"), NOT a real mount.
        let ws_member = make_env("/__shardc__/ws/crates/foo");
        assert_eq!(
            canonical_ws_rel_dir_from_env(&ws_member),
            Some("crates/foo")
        );
        assert_eq!(requested_manifest_dir_mount_from_env(&ws_member), None);

        // Malformed /__shardc__/ws/ -> neither canonical ws nor real mount (caught by validator).
        let ws_trailing_slash = make_env("/__shardc__/ws/");
        assert_eq!(canonical_ws_rel_dir_from_env(&ws_trailing_slash), None);
        assert_eq!(
            requested_manifest_dir_mount_from_env(&ws_trailing_slash),
            None
        );

        // Real host path -> real mount, NOT canonical ws.
        let real_path = make_env("/home/u/ws");
        assert_eq!(canonical_ws_rel_dir_from_env(&real_path), None);
        assert_eq!(
            requested_manifest_dir_mount_from_env(&real_path),
            Some("/home/u/ws")
        );

        // Convenience wrapper on ExecuteRequest.
        let mut req = sample_request();
        req.normalized_env = ws_member;
        assert_eq!(canonical_ws_rel_dir(&req), Some("crates/foo"));
        assert_eq!(requested_manifest_dir_mount(&req), None);
    }

    #[test]
    fn remote_c_action_key_uses_worker_clang_identity_and_diverges_from_local_key() {
        use std::collections::HashMap;
        use std::path::PathBuf;

        let pp_bytes = b"int main(void) { return 0; }\n";
        let pp_digest = blake3::hash(pp_bytes).to_hex().to_string();

        let req = crate::proto::ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: "aarch64-apple-darwin".to_string(),
            deployment_target: "14.0".to_string(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string(), "-fPIC".to_string()],
            preprocessed_digest: pp_digest.clone(),
            preprocessed_size_bytes: pp_bytes.len() as u64,
            inline_preprocessed: Some(InlineBlob {
                digest: pp_digest.clone(),
                data: pp_bytes.to_vec(),
                is_zstd: false,
                raw_len: pp_bytes.len() as u64,
            }),
            output_rel_path: "main.o".to_string(),
            no_cache: false,
            session_id: "sess-a".to_string(),
            local_idle_slots: 4,
            prefer_remote_queue: false,
            msvc_compat_version: String::new(),
        };
        let clang_19 = crate::proto::ClangToolchainInfo {
            clang_version: "19.1.7".to_string(),
            version_banner: "Debian clang version 19.1.7".to_string(),
            supported_targets: vec!["aarch64-apple-darwin".to_string()],
            supported_languages: vec!["c".to_string()],
            target_capabilities: Vec::new(),
        };
        let key_19 = compute_remote_c_action_key(&req, &clang_19);

        // Changing non-keyed fields leaves the remote cache key invariant.
        let mut req_non_keyed = req.clone();
        req_non_keyed.preprocessed_size_bytes = 999_999;
        req_non_keyed.inline_preprocessed = None;
        req_non_keyed.output_rel_path = "other.o".to_string();
        req_non_keyed.no_cache = true;
        req_non_keyed.session_id = "sess-b".to_string();
        req_non_keyed.local_idle_slots = 0;
        req_non_keyed.prefer_remote_queue = true;
        assert_eq!(key_19, compute_remote_c_action_key(&req_non_keyed, &clang_19));

        // Worker clang identity changes (version or banner) produce distinct keys.
        let mut clang_20 = clang_19.clone();
        clang_20.clang_version = "20.1.0".to_string();
        assert_ne!(key_19, compute_remote_c_action_key(&req, &clang_20));

        let mut clang_banner = clang_19.clone();
        clang_banner.version_banner = "Ubuntu clang version 19.1.7".to_string();
        assert_ne!(key_19, compute_remote_c_action_key(&req, &clang_banner));

        // Keyed request fields affect the key.
        let mut req_flag = req.clone();
        req_flag.compile_flags.push("-Wall".to_string());
        assert_ne!(key_19, compute_remote_c_action_key(&req_flag, &clang_19));

        let mut req_deploy = req.clone();
        req_deploy.deployment_target = "15.0".to_string();
        assert_ne!(key_19, compute_remote_c_action_key(&req_deploy, &clang_19));

        // Strictly diverges from local shardc-cc-key-v1 even with identical banner/target/lang/flags.
        let inv = crate::client::cc_wrap::CcInvocation {
            input_path: PathBuf::from("main.c"),
            output_path: PathBuf::from("main.o"),
            language_mode: "c".to_string(),
            depfile_path: None,
            has_mt_or_mq: false,
            debuginfo_enabled: false,
            explicit_target: None,
            explicit_arch: None,
            deployment_target: None,
        };
        let local_id = crate::client::cc_wrap::CompilerIdentity {
            version_banner: clang_19.version_banner.clone(),
            target_triple: req.target_triple.clone(),
            default_defines_digest: "b".repeat(64),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };
        let local_args = vec![
            "-O2".to_string(),
            "-fPIC".to_string(),
            "-c".to_string(),
            "main.c".to_string(),
            "-o".to_string(),
            "main.o".to_string(),
        ];
        let local_key = crate::client::cc_wrap::compute_cc_cache_key(
            &local_args,
            &inv,
            &local_id,
            &[],
            &HashMap::new(),
            pp_bytes,
        );
        assert_ne!(key_19, local_key);
    }

    #[test]
    fn remote_c_action_key_changes_with_msvc_compat_version_and_preserves_unix_key() {
        let pp_bytes = b"int msvc_fn(void) { return 7; }\n";
        let pp_digest = blake3::hash(pp_bytes).to_hex().to_string();
        let clang = crate::proto::ClangToolchainInfo {
            clang_version: "19.1.7".to_string(),
            version_banner: "Debian clang version 19.1.7".to_string(),
            supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            supported_languages: vec!["c".to_string()],
            target_capabilities: Vec::new(),
        };

        // 1. Existing Unix key with empty msvc_compat_version matches the exact pre-W3a layout.
        let unix_req = crate::proto::ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            deployment_target: String::new(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: pp_digest.clone(),
            preprocessed_size_bytes: pp_bytes.len() as u64,
            inline_preprocessed: None,
            output_rel_path: "m.o".to_string(),
            no_cache: false,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
            msvc_compat_version: String::new(),
        };
        let mut expected_unix = blake3::Hasher::new();
        write_str(&mut expected_unix, REMOTE_C_CACHE_KEY_DOMAIN);
        write_u32(&mut expected_unix, unix_req.protocol_version);
        write_str(&mut expected_unix, &clang.clang_version);
        write_str(&mut expected_unix, &clang.version_banner);
        write_str(&mut expected_unix, &unix_req.target_triple);
        write_str(&mut expected_unix, &unix_req.deployment_target);
        write_str(&mut expected_unix, &unix_req.language);
        write_u64(&mut expected_unix, 1);
        write_str(&mut expected_unix, "-O2");
        write_str(&mut expected_unix, &unix_req.preprocessed_digest);
        assert_eq!(
            compute_remote_c_action_key(&unix_req, &clang),
            expected_unix.finalize().to_hex().to_string()
        );

        // 2. MSVC keys diverge when msvc_compat_version changes.
        let msvc_a = crate::proto::ExecuteCRequest {
            target_triple: "x86_64-pc-windows-msvc".to_string(),
            compile_flags: vec!["/O2".to_string()],
            output_rel_path: "m.obj".to_string(),
            msvc_compat_version: "19.44.35207".to_string(),
            ..unix_req.clone()
        };
        let mut msvc_b = msvc_a.clone();
        msvc_b.msvc_compat_version = "19.43.34808".to_string();
        assert_ne!(
            compute_remote_c_action_key(&msvc_a, &clang),
            compute_remote_c_action_key(&msvc_b, &clang)
        );
    }

    #[test]
    fn request_requires_darwin_dsymutil_checks_link_mode_target_debuginfo_and_last_flag() {
        let mut req = sample_request();
        req.target_triple = "aarch64-apple-darwin".to_string();
        req.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        req.normalized_args = vec![
            "-C".to_string(),
            "debuginfo=2".to_string(),
            "-C".to_string(),
            "split-debuginfo=packed".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        assert!(request_requires_darwin_dsymutil(&req));

        let mut short_g = req.clone();
        short_g.normalized_args = vec![
            "-g".to_string(),
            "-Csplit_debuginfo=packed".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        assert!(request_requires_darwin_dsymutil(&short_g));

        let mut dbg0 = req.clone();
        dbg0.normalized_args = vec![
            "-C".to_string(),
            "debuginfo=0".to_string(),
            "-C".to_string(),
            "split-debuginfo=packed".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        assert!(!request_requires_darwin_dsymutil(&dbg0));

        let mut last_wins_off = req.clone();
        last_wins_off.normalized_args = vec![
            "-C".to_string(),
            "debuginfo=2".to_string(),
            "-C".to_string(),
            "split-debuginfo=packed".to_string(),
            "-C".to_string(),
            "split-debuginfo=off".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        assert!(!request_requires_darwin_dsymutil(&last_wins_off));

        let mut linux_req = req.clone();
        linux_req.target_triple = "x86_64-unknown-linux-gnu".to_string();
        assert!(!request_requires_darwin_dsymutil(&linux_req));

        let mut none_link = req.clone();
        none_link.link_mode = crate::proto::LinkMode::None as i32;
        assert!(!request_requires_darwin_dsymutil(&none_link));

        let mut after_sep = req.clone();
        after_sep.normalized_args = vec![
            "-C".to_string(),
            "debuginfo=2".to_string(),
            "/__shardc__/src/main.rs".to_string(),
            "--".to_string(),
            "-C".to_string(),
            "split-debuginfo=packed".to_string(),
        ];
        assert!(!request_requires_darwin_dsymutil(&after_sep));
    }

    #[test]
    fn analyze_bitcode_sharding_allows_darwin_arm64_and_rejects_darwin_debug_split_debuginfo() {
        let mut rlib_req = sample_request();
        rlib_req.allow_cgu_sharding = true;
        rlib_req.rustc_release = "1.99.1".to_string();
        rlib_req.target_triple = "aarch64-apple-darwin".to_string();
        rlib_req.link_mode = crate::proto::LinkMode::None as i32;
        rlib_req.normalized_args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "-O".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        assert!(analyze_bitcode_sharding(&rlib_req).eligible);

        let mut bin_req = sample_request();
        bin_req.allow_cgu_sharding = true;
        bin_req.rustc_release = "1.99.1".to_string();
        bin_req.target_triple = "aarch64-apple-darwin".to_string();
        bin_req.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        bin_req.normalized_args = vec![
            "--crate-type".to_string(),
            "bin".to_string(),
            "-O".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        assert!(analyze_bitcode_sharding(&bin_req).eligible);

        let mut bin_debug_implicit = bin_req.clone();
        bin_debug_implicit.normalized_args.extend(["-C".to_string(), "debuginfo=2".to_string()]);
        assert!(!analyze_bitcode_sharding(&bin_debug_implicit).eligible);

        let mut bin_debug_packed = bin_debug_implicit.clone();
        bin_debug_packed
            .normalized_args
            .extend(["-C".to_string(), "split-debuginfo=packed".to_string()]);
        assert!(!analyze_bitcode_sharding(&bin_debug_packed).eligible);

        let mut darwin_x86 = rlib_req.clone();
        darwin_x86.target_triple = "x86_64-apple-darwin".to_string();
        assert!(!analyze_bitcode_sharding(&darwin_x86).eligible);
    }

    #[test]
    fn analyze_bitcode_sharding_linux_accepts_off_and_rejects_unpacked_or_packed() {
        let mut base = sample_request();
        base.allow_cgu_sharding = true;
        base.target_triple = "x86_64-unknown-linux-gnu".to_string();
        base.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        base.normalized_args = vec![
            "--crate-type".to_string(),
            "bin".to_string(),
            "-O".to_string(),
            "-C".to_string(),
            "debuginfo=2".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];

        let mut linux_off = base.clone();
        linux_off
            .normalized_args
            .extend(["-C".to_string(), "split-debuginfo=off".to_string()]);
        assert!(analyze_bitcode_sharding(&linux_off).eligible);

        for mode in ["unpacked", "packed"] {
            let mut rejected = base.clone();
            rejected
                .normalized_args
                .extend(["-C".to_string(), format!("split-debuginfo={mode}")]);
            assert!(
                !analyze_bitcode_sharding(&rejected).eligible,
                "expected Linux split-debuginfo={mode} to be rejected by analyze_bitcode_sharding"
            );
        }
    }

    #[test]
    fn compute_action_key_separates_driver_kind_and_rustdoc_merge_mode_while_preserving_rustc() {
        let rustc_req = sample_request();
        let k_rustc = compute_action_key(&rustc_req);

        // Verify DriverKind::Rustc preserves the exact pre-M14a ActionKey byte-for-byte.
        let mut h = blake3::Hasher::new();
        write_str(&mut h, "shardc-action-key-v2");
        write_u32(&mut h, rustc_req.protocol_version);
        write_str(&mut h, &rustc_req.rustc_release);
        write_str(&mut h, &rustc_req.rustc_commit_hash);
        let requires_host_abi = request_requires_host_abi(&rustc_req);
        write_bool(&mut h, requires_host_abi);
        if requires_host_abi {
            write_str(&mut h, &rustc_req.host_triple);
        }
        write_str(&mut h, &rustc_req.target_triple);
        write_str(&mut h, &rustc_req.llvm_version);
        write_u64(&mut h, rustc_req.normalized_args.len() as u64);
        for arg in &rustc_req.normalized_args {
            write_str(&mut h, arg);
        }
        let mut env = rustc_req.normalized_env.clone();
        env.sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.value.cmp(&b.value)));
        write_u64(&mut h, env.len() as u64);
        for entry in &env {
            write_str(&mut h, &entry.key);
            write_str(&mut h, &entry.value);
        }
        let mut manifest = rustc_req.input_manifest.clone();
        manifest.sort_by(|a, b| {
            a.canonical_path
                .cmp(&b.canonical_path)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.is_executable.cmp(&b.is_executable))
                .then_with(|| a.digest.cmp(&b.digest))
                .then_with(|| a.symlink_target.cmp(&b.symlink_target))
        });
        write_u64(&mut h, manifest.len() as u64);
        for entry in &manifest {
            write_str(&mut h, &entry.canonical_path);
            write_i32(&mut h, entry.kind);
            write_bool(&mut h, entry.is_executable);
            write_str(&mut h, &entry.digest);
            write_str(&mut h, &entry.symlink_target);
        }
        assert_eq!(k_rustc, h.finalize().to_hex().to_string());

        let mut clippy_req = rustc_req.clone();
        clippy_req.driver_kind = crate::proto::DriverKind::Clippy as i32;
        let k_clippy = compute_action_key(&clippy_req);
        assert_ne!(k_clippy, k_rustc);

        // RustdocMergeMode is ignored for non-RustdocTest driver_kind.
        let mut clippy_force = clippy_req.clone();
        clippy_force.rustdoc_merge_mode =
            crate::proto::RustdocMergeMode::RustdocMergeForceMerged as i32;
        assert_eq!(compute_action_key(&clippy_force), k_clippy);

        let mut rustdoc_default = rustc_req.clone();
        rustdoc_default.driver_kind = crate::proto::DriverKind::RustdocTest as i32;
        rustdoc_default.rustdoc_merge_mode =
            crate::proto::RustdocMergeMode::RustdocMergeDefault as i32;
        let k_rustdoc_default = compute_action_key(&rustdoc_default);
        assert_ne!(k_rustdoc_default, k_rustc);
        assert_ne!(k_rustdoc_default, k_clippy);

        let mut rustdoc_merged = rustdoc_default.clone();
        rustdoc_merged.rustdoc_merge_mode =
            crate::proto::RustdocMergeMode::RustdocMergeForceMerged as i32;
        let k_rustdoc_merged = compute_action_key(&rustdoc_merged);
        assert_ne!(k_rustdoc_merged, k_rustdoc_default);
        assert_ne!(k_rustdoc_merged, k_clippy);
        assert_ne!(k_rustdoc_merged, k_rustc);
    }

    #[test]
    fn sharding_analysis_rejects_non_rustc_driver_kind() {
        let mut cgu_req = sample_request();
        cgu_req.rustc_release = "1.101.0-nightly".to_string();
        cgu_req.allow_cgu_sharding = true;
        cgu_req.normalized_args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "-O".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        assert!(analyze_cgu_sharding(&cgu_req).eligible);
        assert!(analyze_bitcode_sharding(&cgu_req).eligible);

        for kind in [
            crate::proto::DriverKind::Clippy as i32,
            crate::proto::DriverKind::RustdocTest as i32,
        ] {
            let mut non_rustc = cgu_req.clone();
            non_rustc.driver_kind = kind;
            assert!(
                !analyze_cgu_sharding(&non_rustc).eligible,
                "CGU sharding must reject driver_kind={kind}"
            );
            assert!(
                !analyze_bitcode_sharding(&non_rustc).eligible,
                "Bitcode sharding must reject driver_kind={kind}"
            );
        }
    }

    #[test]
    fn validate_clippy_args_enforces_stateful_lint_allowlist() {
        let valid_cases = [
            "",
            "__CLIPPY_HACKERY__",
            "--no-deps",
            "-D__CLIPPY_HACKERY__warnings",
            "-Dwarnings",
            "--deny=clippy::eq-op",
            "-W__CLIPPY_HACKERY__clippy::all",
            "--cap-lints__CLIPPY_HACKERY__warn",
            "--cap-lints=allow",
            "__CLIPPY_HACKERY__-D__CLIPPY_HACKERY__warnings__CLIPPY_HACKERY__",
            "--allow__CLIPPY_HACKERY__clippy::needless_return__CLIPPY_HACKERY__--forbid=unsafe_code__CLIPPY_HACKERY__--force-warn__CLIPPY_HACKERY__clippy::pedantic__CLIPPY_HACKERY__--no-deps",
        ];
        for case in valid_cases {
            assert!(
                validate_clippy_args(case).is_ok(),
                "expected valid CLIPPY_ARGS {case:?}, got {:?}",
                validate_clippy_args(case)
            );
        }

        let invalid_cases = [
            "-C__CLIPPY_HACKERY__linker=sh",
            "-Z__CLIPPY_HACKERY__unstable-options",
            "-L__CLIPPY_HACKERY__/etc",
            "-o__CLIPPY_HACKERY__foo",
            "@rsp",
            "--rustc",
            "--fix",
            "-D__CLIPPY_HACKERY__-C",
            "-D",
            "-W__CLIPPY_HACKERY__help",
            "--cap-lints=bogus",
            "-D\x1fwarnings",
            "-D__CLIPPY_HACKERY__warnings\x1f-A__CLIPPY_HACKERY__all",
            "-D-warnings",
            "--deny=",
            "-D__CLIPPY_HACKERY__warnings foo",
        ];
        for case in invalid_cases {
            assert!(
                validate_clippy_args(case).is_err(),
                "expected invalid CLIPPY_ARGS {case:?} to be rejected"
            );
        }
    }

    #[test]
    fn validate_rustdoc_test_args_and_remap_version_checks() {
        let valid_cases = [
            "",
            "   ",
            "--nocapture",
            "--show-output",
            "--exact my_mod::test_fn",
            "--skip slow",
            "--skip=slow",
            "--format=json",
            "--format terse",
            "--format pretty",
            "--color always",
            "--color=auto",
            "--color=never",
            "--test-threads 1",
            "--test-threads=4",
            "--test-threads=1024",
            "--ignored",
            "--include-ignored",
            "--list",
            "--quiet",
            "  --nocapture  --skip=flaky  my_crate::doc  ",
        ];
        for case in valid_cases {
            assert!(
                validate_rustdoc_test_args(case).is_ok(),
                "expected valid --test-args {case:?}, got {:?}",
                validate_rustdoc_test_args(case)
            );
        }

        let invalid_cases = [
            "foo\u{3000}--logfile=evil.txt",
            "foo\u{00A0}--nocapture",
            "foo\t--nocapture",
            "foo\n--nocapture",
            "--test-threads=+4",
            "--test-threads +4",
            "--logfile=/tmp/x",
            "-Z unstable-options",
            "--report-time",
            "--test-threads=0",
            "--test-threads=9999",
            "--test-threads",
            "--format=junit",
            "--color=bogus",
            "--skip -x",
            "--skip=",
            "--skip",
            "../escape",
            "/etc/passwd",
            "@rsp",
            "foo'bar",
            "foo\"bar",
            "foo\\bar",
            "foo\x1fbar",
            "--",
        ];
        for case in invalid_cases {
            assert!(
                validate_rustdoc_test_args(case).is_err(),
                "expected invalid --test-args {case:?} to be rejected"
            );
        }

        for rejected in ["1.88.0", "1.95.0", "1.95.0-nightly", "1.97.9", "+1.98.0", "1.+98.0", "nightly"] {
            assert!(
                !rustdoc_supports_remap_path_prefix(rejected),
                "expected rustdoc_supports_remap_path_prefix({rejected:?}) == false"
            );
        }
        for accepted in ["1.98.0", "1.99.1", "1.100.0-nightly"] {
            assert!(
                rustdoc_supports_remap_path_prefix(accepted),
                "expected rustdoc_supports_remap_path_prefix({accepted:?}) == true"
            );
        }
    }

    #[test]
    fn rustdoc_supports_merge_doctests_version_bounds() {
        for rejected in ["1.88.0", "1.94.9", "+1.95.0", "", "1"] {
            assert!(
                !rustdoc_supports_merge_doctests(rejected),
                "expected rustdoc_supports_merge_doctests({rejected:?}) == false"
            );
        }
        for accepted in ["1.95.0", "1.95.0-nightly", "1.99.1", "2.0.0"] {
            assert!(
                rustdoc_supports_merge_doctests(accepted),
                "expected rustdoc_supports_merge_doctests({accepted:?}) == true"
            );
        }
    }

    #[test]
    fn requested_out_dir_mount_matrix() {
        use crate::proto::EnvVar;

        assert!(!is_canonical_out_dir(""));
        assert!(is_canonical_out_dir("/__shardc__/out"));
        assert!(!is_canonical_out_dir("/__shardc__/out/sub"));
        assert!(!is_canonical_out_dir("/Users/dev/proj/target/debug/build/foo/out"));

        let empty_req = ExecuteRequest::default();
        assert_eq!(requested_out_dir_mount(&empty_req), None);

        let empty_val = vec![EnvVar {
            key: "OUT_DIR".to_string(),
            value: String::new(),
        }];
        assert_eq!(requested_out_dir_mount_from_env(&empty_val), None);

        let canonical_val = vec![EnvVar {
            key: "OUT_DIR".to_string(),
            value: "/__shardc__/out".to_string(),
        }];
        assert_eq!(requested_out_dir_mount_from_env(&canonical_val), None);

        let real_path = "/Users/dev/proj/target/debug/build/foo/out";
        let real_req = ExecuteRequest {
            normalized_env: vec![EnvVar {
                key: "OUT_DIR".to_string(),
                value: real_path.to_string(),
            }],
            ..Default::default()
        };
        assert_eq!(requested_out_dir_mount(&real_req), Some(real_path));
    }

    #[test]
    fn compute_action_key_keys_real_ws_manifest_root_only_when_non_empty() {
        use crate::proto::{EnvVar, InputFile, InputKind};

        let mut base = ExecuteRequest {
            protocol_version: crate::proto::PROTOCOL_VERSION,
            rustc_release: "1.90.0".to_string(),
            rustc_commit_hash: "abcdef0123456789".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "20.1.0".to_string(),
            normalized_args: vec!["--crate-type".to_string(), "lib".to_string()],
            ..Default::default()
        };
        assert_eq!(requested_real_ws_manifest_root(&base), None);
        assert!(!request_requires_real_ws_manifest(&base));
        let k_empty = compute_action_key(&base);

        // Combining real CARGO_MANIFEST_DIR mount + ws_manifest/Cargo.toml triggers real_ws_manifest
        // even before real_ws_manifest_root is populated.
        base.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/workspace/crates/core".to_string(),
        }];
        base.input_manifest = vec![InputFile {
            canonical_path: WS_MANIFEST_CANONICAL_PATH.to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: "a".repeat(64),
            symlink_target: String::new(),
        }];
        assert!(request_requires_real_ws_manifest(&base));
        let k_with_env_empty_root = compute_action_key(&base);

        let mut req_a = base.clone();
        req_a.real_ws_manifest_root = "/workspace".to_string();
        assert_eq!(requested_real_ws_manifest_root(&req_a), Some("/workspace"));
        assert!(request_requires_real_ws_manifest(&req_a));
        let k_a = compute_action_key(&req_a);

        let mut req_b = base.clone();
        req_b.real_ws_manifest_root = "/other_workspace".to_string();
        let k_b = compute_action_key(&req_b);

        assert_ne!(k_with_env_empty_root, k_a);
        assert_ne!(k_a, k_b);
        assert_ne!(k_empty, k_a);

        // Empty real_ws_manifest_root stays identical to default (no extra domain tag).
        let mut base2 = ExecuteRequest {
            real_ws_manifest_root: String::new(),
            normalized_env: Vec::new(),
            input_manifest: Vec::new(),
            ..base
        };
        assert_eq!(compute_action_key(&base2), k_empty);
        base2.real_ws_manifest_root = "/ws".to_string();
        assert_ne!(compute_action_key(&base2), k_empty);
    }

    #[test]
    fn args_have_lto_enabled_handles_all_lto_values_and_last_flag_wins() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        assert!(!args_have_lto_enabled(&s(&[])));

        for args in [
            &["-C", "lto"][..],
            &["-Clto"][..],
            &["-C", "lto=thin"][..],
            &["-Clto=fat"][..],
            &["-C", "lto=yes"][..],
            &["-C", "lto=true"][..],
            &["-C", "lto=y"][..],
        ] {
            assert!(args_have_lto_enabled(&s(args)), "expected true for {args:?}");
        }

        for args in [
            &["-C", "lto=off"][..],
            &["-C", "lto=no"][..],
            &["-C", "lto=false"][..],
            &["-C", "lto=n"][..],
        ] {
            assert!(
                !args_have_lto_enabled(&s(args)),
                "expected false for {args:?}"
            );
        }

        assert!(!args_have_lto_enabled(&s(&[
            "-C", "lto=thin", "-C", "lto=off"
        ])));
        assert!(args_have_lto_enabled(&s(&[
            "-C", "lto=off", "-C", "lto=thin"
        ])));

        assert!(args_have_lto_enabled(&s(&["-C", "linker-plugin-lto"])));
        assert!(!args_have_lto_enabled(&s(&[
            "-C",
            "linker-plugin-lto",
            "-C",
            "linker-plugin-lto=no"
        ])));

        assert!(!args_have_lto_enabled(&s(&["--", "-C", "lto=thin"])));
    }

    #[test]
    fn args_have_linker_plugin_lto_handles_bare_bool_last_flag_wins_and_dashdash() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        assert!(!args_have_linker_plugin_lto(&s(&[])));
        assert!(!args_have_linker_plugin_lto(&s(&["-C", "lto=thin"])));

        for args in [
            &["-C", "linker-plugin-lto"][..],
            &["-Clinker-plugin-lto"][..],
            &["-Clinker-plugin-lto=yes"][..],
            &["--codegen=linker-plugin-lto=on"][..],
            &["-C", "linker_plugin_lto=true"][..],
            &["-C", "linker-plugin-lto=y"][..],
        ] {
            assert!(
                args_have_linker_plugin_lto(&s(args)),
                "expected true for {args:?}"
            );
        }

        for args in [
            &["-C", "linker-plugin-lto=off"][..],
            &["-C", "linker-plugin-lto=no"][..],
            &["-C", "linker-plugin-lto=false"][..],
            &["-C", "linker-plugin-lto=n"][..],
        ] {
            assert!(
                !args_have_linker_plugin_lto(&s(args)),
                "expected false for {args:?}"
            );
        }

        assert!(!args_have_linker_plugin_lto(&s(&[
            "-C",
            "linker-plugin-lto",
            "-C",
            "linker-plugin-lto=off"
        ])));
        assert!(args_have_linker_plugin_lto(&s(&[
            "-C",
            "linker-plugin-lto=off",
            "-C",
            "linker-plugin-lto=yes"
        ])));
        assert!(!args_have_linker_plugin_lto(&s(&[
            "--",
            "-C",
            "linker-plugin-lto"
        ])));
        assert!(!args_have_linker_plugin_lto(&s(&[
            "--cfg",
            "-Clinker-plugin-lto",
            "-C",
            "lto=thin"
        ])));
        assert!(args_have_linker_plugin_lto(&s(&[
            "-C",
            "linker-plugin-lto",
            "--cfg",
            "-Clinker-plugin-lto=off"
        ])));
    }

    #[test]
    fn request_requires_bundled_rust_lld_only_for_client_virtual_sysroot() {
        let mut req = sample_request();
        req.normalized_args = vec!["-C".to_string(), "linker-plugin-lto".to_string()];

        req.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        assert!(request_requires_bundled_rust_lld(&req));

        for link_mode in [
            crate::proto::LinkMode::None,
            crate::proto::LinkMode::WorkerNativeLibc,
            crate::proto::LinkMode::SelfContained,
        ] {
            req.link_mode = link_mode as i32;
            assert!(
                !request_requires_bundled_rust_lld(&req),
                "expected false for link_mode={link_mode:?}"
            );
        }

        req.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        req.normalized_args = vec!["-C".to_string(), "lto=thin".to_string()];
        assert!(!request_requires_bundled_rust_lld(&req));
    }

    #[test]
    fn args_indicate_high_memory_compile_handles_lto_opt_cgu1_and_last_flag_wins() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        assert!(args_indicate_high_memory_compile(&s(&["-C", "lto"])));
        assert!(args_indicate_high_memory_compile(&s(&["-Clto=thin"])));
        assert!(!args_indicate_high_memory_compile(&s(&[
            "-C", "lto", "-C", "lto=off"
        ])));
        assert!(args_indicate_high_memory_compile(&s(&[
            "-C",
            "linker-plugin-lto"
        ])));
        assert!(!args_indicate_high_memory_compile(&s(&[
            "-C",
            "linker-plugin-lto=no"
        ])));
        assert!(args_indicate_high_memory_compile(&s(&[
            "-O",
            "-C",
            "codegen-units=1"
        ])));
        assert!(args_indicate_high_memory_compile(&s(&[
            "-C",
            "opt-level=3",
            "-C",
            "codegen-units=1"
        ])));
        assert!(!args_indicate_high_memory_compile(&s(&[
            "-C",
            "opt-level=0",
            "-C",
            "codegen-units=1"
        ])));
        assert!(!args_indicate_high_memory_compile(&s(&[
            "-O",
            "-C",
            "opt-level=0",
            "-C",
            "codegen-units=1"
        ])));
        assert!(!args_indicate_high_memory_compile(&s(&[
            "-C",
            "opt-level=3",
            "-C",
            "codegen-units=16"
        ])));
        assert!(!args_indicate_high_memory_compile(&s(&[
            "-O",
            "--",
            "-C",
            "codegen-units=1"
        ])));

        let req = ExecuteRequest {
            normalized_args: s(&["--codegen=opt_level=s", "--codegen=codegen_units=1"]),
            ..Default::default()
        };
        assert!(request_indicates_high_memory_compile(&req));
    }

    #[test]
    fn request_requires_host_abi_detects_windows_dll() {
        let mut win_req = sample_request();
        win_req.host_triple = "x86_64-pc-windows-msvc".to_string();
        win_req.target_triple = "x86_64-pc-windows-msvc".to_string();

        let mut linux_req = sample_request();
        linux_req.host_triple = "x86_64-unknown-linux-gnu".to_string();
        linux_req.target_triple = "x86_64-pc-windows-msvc".to_string();

        // Lowercase and uppercase `.dll`/`.DLL` under `deps/` trigger host ABI without glibc matching.
        for dll_path in ["deps/0/pm-123.dll", "deps/0/PM-123.DLL"] {
            let dll_input = InputFile {
                canonical_path: dll_path.to_string(),
                kind: InputKind::Regular as i32,
                is_executable: true,
                digest: "e".repeat(64),
                symlink_target: String::new(),
            };
            let mut req_win = win_req.clone();
            req_win.input_manifest.push(dll_input.clone());
            let mut req_linux = linux_req.clone();
            req_linux.input_manifest.push(dll_input);

            assert!(request_requires_host_abi(&req_win), "path={dll_path}");
            assert!(!request_needs_glibc(&req_win), "path={dll_path}");
            assert_ne!(
                compute_action_key(&req_win),
                compute_action_key(&req_linux),
                "path={dll_path}"
            );
        }

        // Non-deps `.dll` (e.g. `native/` or `src/`) must not trigger host ABI.
        let mut native_req = win_req;
        native_req.input_manifest.push(InputFile {
            canonical_path: "native/0/foo.dll".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: "f".repeat(64),
            symlink_target: String::new(),
        });
        assert!(!request_requires_host_abi(&native_req));
        assert!(!request_needs_glibc(&native_req));
    }

    #[test]
    fn bitcode_sharding_windows_msvc_requires_no_embed_bitcode_and_allows_packed_split_debuginfo() {
        let mut base = sample_request();
        base.allow_cgu_sharding = true;
        base.rustc_release = "1.99.1".to_string();
        base.target_triple = "x86_64-pc-windows-msvc".to_string();
        base.link_mode = crate::proto::LinkMode::None as i32;
        base.normalized_args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "-O".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];

        // Default embed_bitcode=true on windows-msvc must be ineligible.
        assert!(!analyze_bitcode_sharding(&base).eligible);

        // `-C embed-bitcode=no` enables COFF bitcode sharding on windows-msvc.
        let mut no_embed = base.clone();
        no_embed
            .normalized_args
            .extend(["-C".to_string(), "embed-bitcode=no".to_string()]);
        let analysis = analyze_bitcode_sharding(&no_embed);
        assert!(analysis.eligible);
        assert!(!analysis.codegen_spec.embed_bitcode);

        // `split-debuginfo=packed` and `split-debuginfo=off` are allowed on windows-msvc.
        for mode in ["off", "packed"] {
            let mut req = no_embed.clone();
            req.normalized_args
                .extend(["-C".to_string(), format!("split-debuginfo={mode}")]);
            assert!(
                analyze_bitcode_sharding(&req).eligible,
                "expected windows-msvc split-debuginfo={mode} to be eligible"
            );
        }

        // `split-debuginfo=unpacked` is rejected on windows-msvc.
        let mut unpacked = no_embed.clone();
        unpacked
            .normalized_args
            .extend(["-C".to_string(), "split-debuginfo=unpacked".to_string()]);
        assert!(!analyze_bitcode_sharding(&unpacked).eligible);

        // `ClientVirtualSysroot` forces effective_embed_bitcode=false on windows-msvc too.
        let mut virtual_sysroot_bin = base.clone();
        virtual_sysroot_bin.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        virtual_sysroot_bin.normalized_args = vec![
            "--crate-type".to_string(),
            "bin".to_string(),
            "-O".to_string(),
            "-C".to_string(),
            "split-debuginfo=packed".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        let bin_analysis = analyze_bitcode_sharding(&virtual_sysroot_bin);
        assert!(bin_analysis.eligible);
        assert!(!bin_analysis.codegen_spec.embed_bitcode);

        // Other Windows targets (e.g. aarch64-pc-windows-msvc, x86_64-pc-windows-gnu) stay ineligible.
        for other_target in ["aarch64-pc-windows-msvc", "x86_64-pc-windows-gnu"] {
            let mut other = no_embed.clone();
            other.target_triple = other_target.to_string();
            assert!(!analyze_bitcode_sharding(&other).eligible);
        }
    }

    #[test]
    fn ws_extra_path_validation_conflict_and_action_key_sensitivity() {
        assert_eq!(parse_valid_ws_extra_rel("ws_extra/README.md"), Some("README.md"));
        assert_eq!(
            parse_valid_ws_extra_rel("ws_extra/docs/shared/info.md"),
            Some("docs/shared/info.md")
        );
        assert!(is_valid_ws_extra_canonical_path("ws_extra/README.md"));
        assert!(is_valid_ws_extra_canonical_path("ws_extra/docs/shared/info.md"));

        let depth_16 = format!("ws_extra/{}", vec!["d"; MAX_WS_EXTRA_PATH_DEPTH].join("/"));
        assert!(is_valid_ws_extra_canonical_path(&depth_16));
        let depth_17 = format!("ws_extra/{}", vec!["d"; MAX_WS_EXTRA_PATH_DEPTH + 1].join("/"));
        assert!(!is_valid_ws_extra_canonical_path(&depth_17));

        for bad in [
            "ws_extra",
            "ws_extra/",
            "ws_extra/Cargo.toml",
            "ws_extra/Cargo.toml/x",
            "ws_extra/../README.md",
            "ws_extra/./README.md",
            "ws_extra/a//b",
            "ws_extra/a\\b",
            "ws_extra/__shardc__/a",
            "ws_extra/a\0b",
            "ws_extra/a\nb",
            &depth_17,
        ] {
            assert_eq!(parse_valid_ws_extra_rel(bad), None, "bad={bad:?}");
            assert!(!is_valid_ws_extra_canonical_path(bad), "bad={bad:?}");
        }

        // Conflict checks against ws_rel = "src/cmd"
        for conflict in ["src/cmd", "src/cmd/foo", "src", "Cargo.toml", "Cargo.toml/x", ""] {
            assert!(
                ws_extra_rel_conflicts_with_ws_rel(conflict, "src/cmd"),
                "expected conflict for {conflict:?}"
            );
        }
        assert!(ws_extra_rel_conflicts_with_ws_rel("README.md", ""));
        for ok in ["README.md", "src/other/file.txt", "src2/file.txt"] {
            assert!(
                !ws_extra_rel_conflicts_with_ws_rel(ok, "src/cmd"),
                "unexpected conflict for {ok:?}"
            );
        }

        let base = sample_request();
        assert!(!request_has_ws_extra_files(&base));
        let base_key = compute_action_key(&base);

        let mut with_extra_a = base.clone();
        with_extra_a.input_manifest.push(InputFile {
            canonical_path: "ws_extra/README.md".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: "a".repeat(64),
            symlink_target: String::new(),
        });
        assert!(request_has_ws_extra_files(&with_extra_a));
        let key_a = compute_action_key(&with_extra_a);
        assert_ne!(base_key, key_a);

        let mut with_extra_b = base.clone();
        with_extra_b.input_manifest.push(InputFile {
            canonical_path: "ws_extra/README.md".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: "b".repeat(64),
            symlink_target: String::new(),
        });
        let key_b = compute_action_key(&with_extra_b);
        assert_ne!(key_a, key_b);
    }

    #[test]
    fn thinlto_mode_action_key_separation_and_effective_thin_lto_parsing() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        // ActionKey separation: Default preserves byte-identical key; TransparentDtlto differs.
        let mut req_default = sample_request();
        req_default.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        req_default.normalized_args = s(&[
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "--out-dir",
            "/__shardc__/emit",
            "-C",
            "lto=thin",
            "/__shardc__/src/main.rs",
        ]);
        let key_default = compute_action_key(&req_default);
        assert_eq!(
            request_thinlto_mode(&req_default),
            crate::proto::ThinLtoMode::Default
        );
        assert!(!request_is_transparent_dtlto(&req_default));
        assert!(!request_requires_dtlto_leader(&req_default));

        let mut req_dtlto = req_default.clone();
        req_dtlto.thinlto_mode = crate::proto::ThinLtoMode::TransparentDtlto as i32;
        let key_dtlto = compute_action_key(&req_dtlto);
        assert_ne!(key_default, key_dtlto);
        assert_eq!(
            request_thinlto_mode(&req_dtlto),
            crate::proto::ThinLtoMode::TransparentDtlto
        );
        assert!(request_is_transparent_dtlto(&req_dtlto));
        assert!(request_requires_dtlto_leader(&req_dtlto));

        let mut req_scoped = req_default.clone();
        req_scoped.thinlto_mode = crate::proto::ThinLtoMode::ScopedRlibDtlto as i32;
        let key_scoped = compute_action_key(&req_scoped);
        assert_ne!(key_default, key_scoped);
        assert_ne!(key_dtlto, key_scoped);
        assert_eq!(
            request_thinlto_mode(&req_scoped),
            crate::proto::ThinLtoMode::ScopedRlibDtlto
        );
        assert!(!request_is_transparent_dtlto(&req_scoped));
        assert!(request_is_scoped_rlib_dtlto(&req_scoped));
        assert!(request_requires_dtlto_leader(&req_scoped));

        let mut req_none_link = req_dtlto.clone();
        req_none_link.link_mode = crate::proto::LinkMode::None as i32;
        assert!(!request_requires_dtlto_leader(&req_none_link));

        // args_have_effective_thin_lto_only: last-flag-wins, spoofing, coverage, cranelift, linker-plugin-lto.
        assert!(args_have_effective_thin_lto_only(&s(&["-C", "lto=thin"])));
        assert!(args_have_effective_thin_lto_only(&s(&["-Clto=thin"])));
        assert!(args_have_effective_thin_lto_only(&s(&[
            "--codegen=lto=thin"
        ])));
        assert!(args_have_effective_thin_lto_only(&s(&[
            "-C", "lto=fat", "-C", "lto=thin"
        ])));
        assert!(!args_have_effective_thin_lto_only(&s(&[
            "-C", "lto=thin", "-C", "lto=off"
        ])));
        assert!(!args_have_effective_thin_lto_only(&s(&[
            "-C", "lto=thin", "-C", "lto"
        ])));
        assert!(!args_have_effective_thin_lto_only(&s(&["-C", "lto"])));
        assert!(!args_have_effective_thin_lto_only(&s(&[])));
        assert!(!args_have_effective_thin_lto_only(&s(&[
            "--cfg",
            "-Clto=thin"
        ])));
        assert!(args_have_effective_thin_lto_only(&s(&[
            "-C",
            "lto=thin",
            "--cfg",
            "-Clto=off"
        ])));
        assert!(!args_have_effective_thin_lto_only(&s(&[
            "-C",
            "lto=thin",
            "-C",
            "instrument-coverage"
        ])));
        assert!(args_have_effective_thin_lto_only(&s(&[
            "-C",
            "lto=thin",
            "-C",
            "instrument-coverage",
            "-C",
            "instrument-coverage=off"
        ])));
        assert!(!args_have_effective_thin_lto_only(&s(&[
            "-C",
            "lto=thin",
            "-Z",
            "codegen-backend=cranelift"
        ])));
        assert!(!args_have_effective_thin_lto_only(&s(&[
            "-C",
            "lto=thin",
            "-C",
            "linker-plugin-lto"
        ])));
        assert!(args_have_effective_thin_lto_only(&s(&[
            "-C",
            "lto=thin",
            "-C",
            "linker-plugin-lto",
            "-C",
            "linker-plugin-lto=off"
        ])));
        assert!(!args_have_effective_thin_lto_only(&s(&[
            "--",
            "-C",
            "lto=thin"
        ])));
        assert!(!args_have_linker_plugin_lto(&s(&[
            "--cfg",
            "-Clinker-plugin-lto",
            "-C",
            "lto=thin"
        ])));
        assert!(args_have_effective_thin_lto_only(&s(&[
            "--cfg",
            "-Clinker-plugin-lto",
            "-C",
            "lto=thin"
        ])));

        // args_are_compiled_bin_or_test: bin / --test / emit / crate-type / flag-spoof checks.
        assert!(args_are_compiled_bin_or_test(&s(&[
            "--crate-name",
            "app",
            "/__shardc__/src/main.rs"
        ])));
        assert!(args_are_compiled_bin_or_test(&s(&[
            "--crate-type",
            "bin",
            "--emit=dep-info,link,metadata"
        ])));
        assert!(args_are_compiled_bin_or_test(&s(&[
            "--test",
            "--emit=link=/tmp/testbin"
        ])));
        assert!(args_are_compiled_bin_or_test(&s(&[
            "--test",
            "--crate-type=bin"
        ])));
        assert!(!args_are_compiled_bin_or_test(&s(&[
            "--crate-type",
            "lib"
        ])));
        assert!(!args_are_compiled_bin_or_test(&s(&[
            "--crate-type=rlib"
        ])));
        assert!(!args_are_compiled_bin_or_test(&s(&[
            "--crate-type=cdylib"
        ])));
        assert!(!args_are_compiled_bin_or_test(&s(&[
            "--crate-type=proc-macro"
        ])));
        assert!(!args_are_compiled_bin_or_test(&s(&[
            "--crate-type=bin,rlib"
        ])));
        assert!(!args_are_compiled_bin_or_test(&s(&[
            "--crate-type=bin",
            "--emit=obj"
        ])));
        assert!(!args_are_compiled_bin_or_test(&s(&[
            "--crate-type=bin",
            "--emit=metadata"
        ])));
        assert!(!args_are_compiled_bin_or_test(&s(&[
            "--crate-type=bin",
            "--emit=llvm-bc"
        ])));
        assert!(!args_are_compiled_bin_or_test(&s(&[
            "--crate-type=bin",
            "--emit=link,obj"
        ])));
        assert!(!args_are_compiled_bin_or_test(&s(&[
            "--crate-type=bin",
            "--emit=dep-info"
        ])));
        assert!(!args_are_compiled_bin_or_test(&s(&[
            "--crate-type=lib",
            "--cfg",
            "--test"
        ])));
    }

    #[test]
    fn args_disable_embed_metadata_handles_forms_and_last_flag_wins() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert!(!args_disable_embed_metadata(&s(&["--crate-type=lib", "src/lib.rs"])));
        assert!(args_disable_embed_metadata(&s(&["-Z", "embed-metadata=no", "src/lib.rs"])));
        assert!(args_disable_embed_metadata(&s(&["-Zembed_metadata=false", "src/lib.rs"])));
        assert!(!args_disable_embed_metadata(&s(&[
            "-Z",
            "embed-metadata=no",
            "-Z",
            "embed-metadata=yes",
            "src/lib.rs"
        ])));
        assert!(!args_disable_embed_metadata(&s(&[
            "-Z",
            "embed-metadata=no",
            "-Zembed-metadata",
            "src/lib.rs"
        ])));
        assert!(!args_disable_embed_metadata(&s(&[
            "--cfg",
            "-Zembed-metadata=no",
            "src/lib.rs"
        ])));
        assert!(!args_disable_embed_metadata(&s(&[
            "src/lib.rs",
            "--",
            "-Z",
            "embed-metadata=no"
        ])));
    }

    #[test]
    fn compute_action_key_ignores_delta_base_digest() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        // 1. compute_action_key on a linked binary request ignores delta_base_digest.
        let mut req_bin = sample_request();
        req_bin.normalized_args = s(&[
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "/__shardc__/src/main.rs",
        ]);
        let k_empty = compute_action_key(&req_bin);
        let mut req_bin_with_base = req_bin.clone();
        req_bin_with_base.delta_base_digest = "b".repeat(64);
        assert_eq!(k_empty, compute_action_key(&req_bin_with_base));

        // 2. compute_sharded_action_key on an eligible nightly rlib ignores delta_base_digest.
        let mut req_cgu = sample_request();
        req_cgu.rustc_release = "1.101.0-nightly".to_string();
        req_cgu.allow_cgu_sharding = true;
        req_cgu.normalized_args = s(&["--crate-type", "rlib", "-O", "/__shardc__/src/lib.rs"]);
        let k_cgu = compute_sharded_action_key(&req_cgu).expect("cgu sharding eligible");
        let mut req_cgu_with_base = req_cgu.clone();
        req_cgu_with_base.delta_base_digest = "c".repeat(64);
        assert_eq!(
            Some(k_cgu),
            compute_sharded_action_key(&req_cgu_with_base)
        );

        // 3. compute_bitcode_sharded_action_key on an eligible thin-target bin ignores delta_base_digest.
        let mut req_bc = sample_request();
        req_bc.rustc_release = "1.101.0-nightly".to_string();
        req_bc.allow_cgu_sharding = true;
        req_bc.link_mode = crate::proto::LinkMode::ClientVirtualSysroot as i32;
        req_bc.normalized_args = s(&[
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-C",
            "opt-level=2",
            "/__shardc__/src/main.rs",
        ]);
        let k_bc = compute_bitcode_sharded_action_key(&req_bc).expect("bitcode sharding eligible");
        let mut req_bc_with_base = req_bc.clone();
        req_bc_with_base.delta_base_digest = "d".repeat(64);
        assert_eq!(
            Some(k_bc),
            compute_bitcode_sharded_action_key(&req_bc_with_base)
        );
    }

    #[test]
    fn args_rlib_extract_embedded_llvmbc_handles_all_spellings_and_last_flag_wins() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        // Default (no flags): standard embedded `.llvmbc` in ELF `.o` members.
        assert_eq!(args_rlib_extract_embedded_llvmbc(&s(&["src/lib.rs"])), Some(true));

        // `-C linker-plugin-lto` / `--codegen linker_plugin_lto=yes` -> raw bitcode members.
        assert_eq!(
            args_rlib_extract_embedded_llvmbc(&s(&["-C", "linker-plugin-lto", "src/lib.rs"])),
            Some(false)
        );
        assert_eq!(
            args_rlib_extract_embedded_llvmbc(&s(&[
                "--codegen",
                "linker_plugin_lto=yes",
                "src/lib.rs"
            ])),
            Some(false)
        );
        // Even with `-C embed-bitcode=no`, `-C linker-plugin-lto` produces raw bitcode members.
        assert_eq!(
            args_rlib_extract_embedded_llvmbc(&s(&[
                "-C",
                "embed-bitcode=no",
                "-Clinker-plugin-lto",
                "src/lib.rs"
            ])),
            Some(false)
        );

        // `-C embed-bitcode=no|off|false|n` without linker-plugin-lto -> None.
        assert_eq!(
            args_rlib_extract_embedded_llvmbc(&s(&["-C", "embed-bitcode=no", "src/lib.rs"])),
            None
        );
        assert_eq!(
            args_rlib_extract_embedded_llvmbc(&s(&["--codegen=embed_bitcode=off", "src/lib.rs"])),
            None
        );
        assert_eq!(
            args_rlib_extract_embedded_llvmbc(&s(&["-Cembed-bitcode=FALSE", "src/lib.rs"])),
            None
        );
        assert_eq!(
            args_rlib_extract_embedded_llvmbc(&s(&["-Cembed_bitcode=n", "src/lib.rs"])),
            None
        );

        // Two-arg non-codegen flag (`--cfg`) must not swallow next arg as codegen, or rather
        // `--cfg -Cembed-bitcode=no` treats `-Cembed-bitcode=no` as `--cfg`'s value? Wait:
        // scan_codegen_flags_until_dashdash calls on_item(Flag("--cfg")) then skips i+2,
        // so `-Cembed-bitcode=no` after `--cfg` is ignored as cfg value.
        assert_eq!(
            args_rlib_extract_embedded_llvmbc(&s(&[
                "--cfg",
                "-Cembed-bitcode=no",
                "src/lib.rs"
            ])),
            Some(true)
        );

        // `--` stops codegen flag scanning.
        assert_eq!(
            args_rlib_extract_embedded_llvmbc(&s(&[
                "src/lib.rs",
                "--",
                "-C",
                "embed-bitcode=no",
                "-C",
                "linker-plugin-lto"
            ])),
            Some(true)
        );

        // Last-flag-wins overrides.
        assert_eq!(
            args_rlib_extract_embedded_llvmbc(&s(&[
                "-C",
                "embed-bitcode=no",
                "-C",
                "embed_bitcode=yes",
                "src/lib.rs"
            ])),
            Some(true)
        );
        assert_eq!(
            args_rlib_extract_embedded_llvmbc(&s(&[
                "-C",
                "linker-plugin-lto",
                "-C",
                "linker-plugin-lto=no",
                "src/lib.rs"
            ])),
            Some(true)
        );
        assert_eq!(
            args_rlib_extract_embedded_llvmbc(&s(&[
                "-C",
                "embed-bitcode=no",
                "-C",
                "linker-plugin-lto",
                "-C",
                "linker-plugin-lto=off",
                "src/lib.rs"
            ])),
            None
        );
    }

    #[test]
    fn args_request_unpacked_split_debuginfo_handles_spellings_and_last_wins() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        assert!(!args_request_unpacked_split_debuginfo(&s(&["src/lib.rs"])));
        assert!(args_request_unpacked_split_debuginfo(&s(&[
            "-C",
            "split-debuginfo=unpacked",
            "src/lib.rs"
        ])));
        assert!(args_request_unpacked_split_debuginfo(&s(&[
            "--codegen=split_debuginfo=UNPACKED",
            "src/lib.rs"
        ])));
        assert!(args_request_unpacked_split_debuginfo(&s(&[
            "-Csplit-debuginfo=off",
            "-C",
            "split-debuginfo=unpacked",
            "src/lib.rs"
        ])));
        assert!(!args_request_unpacked_split_debuginfo(&s(&[
            "-C",
            "split-debuginfo=unpacked",
            "-C",
            "split-debuginfo=off",
            "src/lib.rs"
        ])));
        assert!(!args_request_unpacked_split_debuginfo(&s(&[
            "src/lib.rs",
            "--",
            "-C",
            "split-debuginfo=unpacked"
        ])));
    }

    #[test]
    fn extract_emit_dir_remap_target_handles_forms_spoofing_and_reset() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        assert_eq!(
            extract_emit_dir_remap_target(&s(&[
                "--remap-path-prefix",
                "/__shardc__/emit=/ws/target/release/deps",
                "src/main.rs"
            ])),
            Some("/ws/target/release/deps".to_string())
        );
        assert_eq!(
            extract_emit_dir_remap_target(&s(&[
                "--remap-path-prefix=/__shardc__/emit=/first",
                "--remap-path-prefix",
                "/__shardc__/emit=/second",
                "src/main.rs"
            ])),
            Some("/second".to_string())
        );
        // Empty target resets result to None.
        assert_eq!(
            extract_emit_dir_remap_target(&s(&[
                "--remap-path-prefix=/__shardc__/emit=/first",
                "--remap-path-prefix=/__shardc__/emit=",
                "src/main.rs"
            ])),
            None
        );
        // Spoofed inside `--cfg` value is ignored; unrelated remaps are ignored.
        assert_eq!(
            extract_emit_dir_remap_target(&s(&[
                "--cfg",
                "--remap-path-prefix=/__shardc__/emit=/evil",
                "--remap-path-prefix=/__shardc__/src=/ws",
                "src/main.rs"
            ])),
            None
        );
        // Stops at `--`, including `["--remap-path-prefix", "--", ...]`.
        assert_eq!(
            extract_emit_dir_remap_target(&s(&[
                "--remap-path-prefix",
                "--",
                "/__shardc__/emit=/after"
            ])),
            None
        );
        assert_eq!(
            extract_emit_dir_remap_target(&s(&[
                "src/main.rs",
                "--",
                "--remap-path-prefix=/__shardc__/emit=/after"
            ])),
            None
        );
    }

    #[test]
    fn extract_dtlto_dwo_scope_dir_validates_and_combines_crate_and_extra() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        assert_eq!(
            extract_dtlto_dwo_scope_dir(&s(&[
                "--crate-name",
                "my_bin",
                "-C",
                "extra-filename=-abc123",
                "src/main.rs"
            ])),
            Some("my_bin-abc123".to_string())
        );
        assert_eq!(
            extract_dtlto_dwo_scope_dir(&s(&["--crate-name=app", "src/main.rs"])),
            Some("app".to_string())
        );
        // Defaults to "crate" if `--crate-name` is absent.
        assert_eq!(
            extract_dtlto_dwo_scope_dir(&s(&["-Cextra_filename=-123", "src/main.rs"])),
            Some("crate-123".to_string())
        );
        // Bare `-C extra-filename` resets extra-filename to empty.
        assert_eq!(
            extract_dtlto_dwo_scope_dir(&s(&[
                "--crate-name",
                "app",
                "-C",
                "extra-filename=-abc",
                "-C",
                "extra-filename",
                "src/main.rs"
            ])),
            Some("app".to_string())
        );
        // Spoofed `--cfg --crate-name=evil` is ignored.
        assert_eq!(
            extract_dtlto_dwo_scope_dir(&s(&[
                "--cfg",
                "--crate-name=evil",
                "--crate-name",
                "good",
                "src/main.rs"
            ])),
            Some("good".to_string())
        );
        // Rejects unsafe scope names: `/`, `..`, whitespace, > 255 bytes.
        assert_eq!(
            extract_dtlto_dwo_scope_dir(&s(&["--crate-name=bad/name"])),
            None
        );
        assert_eq!(
            extract_dtlto_dwo_scope_dir(&s(&["--crate-name=.."])),
            None
        );
        assert_eq!(
            extract_dtlto_dwo_scope_dir(&s(&["--crate-name=has space"])),
            None
        );
        let long_name = "a".repeat(256);
        assert_eq!(
            extract_dtlto_dwo_scope_dir(&[format!("--crate-name={long_name}")]),
            None
        );
    }
}
