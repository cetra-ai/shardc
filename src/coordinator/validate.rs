use crate::proto::{
    CANONICAL_PREFIX, EnvVar, ExecuteRequest, ExecuteShardsRequest, LinkMode, RemapOverride,
};

const CANONICAL_EMIT_DIR: &str = "/__shardc__/emit";
const CANONICAL_ROOT_SLASH: &str = "/__shardc__/";
const MAX_ENV_KEY_LEN: usize = 128;
const MAX_MANIFEST_DIR_MOUNT_LEN: usize = 4096;

/// System, kernel, and canonical sandbox prefixes that a client-requested
/// real `CARGO_MANIFEST_DIR` bind mount must never equal, reside under, or
/// be an ancestor of.
/// Note: `/tmp` itself is forbidden, while descendants like `/tmp/ws/crate`
/// are permitted (the worker's `bwrap` mounts a fresh `--tmpfs /tmp` first
/// and additionally rejects overlaps with any RO-mounted toolchain dir).
const RESERVED_MANIFEST_MOUNT_PREFIXES: &[&str] = &[
    "/__shardc__",
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/bin",
    "/sbin",
    "/etc",
    "/proc",
    "/dev",
    "/sys",
    "/run",
];

/// Validates a client-requested real `CARGO_MANIFEST_DIR` bind-mount path
/// for safety and normalization. Reused by client, coordinator, and worker.
pub fn validate_real_manifest_dir_mount_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > MAX_MANIFEST_DIR_MOUNT_LEN {
        return Err(format!(
            "invalid CARGO_MANIFEST_DIR mount length: {}",
            path.len()
        ));
    }
    if has_forbidden_control_chars(path) || path.contains('\\') {
        return Err("CARGO_MANIFEST_DIR mount path contains forbidden characters".to_string());
    }
    if !path.starts_with('/') || path.ends_with('/') {
        return Err(format!(
            "CARGO_MANIFEST_DIR mount path must be absolute without trailing slash: {path:?}"
        ));
    }
    for comp in path[1..].split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(format!(
                "CARGO_MANIFEST_DIR mount path must be lexically normalized: {path:?}"
            ));
        }
    }
    if path == "/tmp" {
        return Err("CARGO_MANIFEST_DIR mount path must not be /tmp".to_string());
    }
    for reserved in RESERVED_MANIFEST_MOUNT_PREFIXES {
        let under_reserved = path == *reserved
            || path
                .strip_prefix(reserved)
                .is_some_and(|rest| rest.starts_with('/'));
        let ancestor_of_reserved = reserved
            .strip_prefix(path)
            .is_some_and(|rest| rest.starts_with('/'));
        if under_reserved || ancestor_of_reserved {
            return Err(format!(
                "CARGO_MANIFEST_DIR mount path overlaps reserved prefix {reserved}: {path:?}"
            ));
        }
    }
    Ok(())
}

/// Validates a canonical workspace manifest dir (`/__shardc__/ws` or `/__shardc__/ws/<rel>`).
/// Rules: UTF-8, len <= 4096, no NUL/CR/LF/control chars, no `..`/`.`/empty segments after
/// `/__shardc__/ws/`, no trailing `/`, and no segment equal to `"__shardc__"`.
pub fn validate_canonical_ws_manifest_dir(value: &str) -> Result<(), String> {
    if value.len() > MAX_MANIFEST_DIR_MOUNT_LEN {
        return Err(format!(
            "invalid canonical workspace CARGO_MANIFEST_DIR length: {}",
            value.len()
        ));
    }
    if value.chars().any(|c| c.is_ascii_control()) {
        return Err(
            "canonical workspace CARGO_MANIFEST_DIR contains forbidden control characters"
                .to_string(),
        );
    }
    if value == crate::action_key::CANONICAL_WS_DIR {
        return Ok(());
    }
    let Some(rel) = value.strip_prefix("/__shardc__/ws/") else {
        return Err(format!(
            "canonical workspace CARGO_MANIFEST_DIR must be /__shardc__/ws or /__shardc__/ws/<rel>: {value:?}"
        ));
    };
    if rel.is_empty() || rel.ends_with('/') {
        return Err(format!(
            "canonical workspace CARGO_MANIFEST_DIR must not be empty or end with '/': {value:?}"
        ));
    }
    for seg in rel.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg == "__shardc__"
            || seg.contains('\\')
        {
            return Err(format!(
                "canonical workspace CARGO_MANIFEST_DIR contains invalid segment {seg:?}: {value:?}"
            ));
        }
    }
    Ok(())
}

const FORBIDDEN_ENV_KEYS_UPPER: &[&str] = &[
    "PATH",
    "TMPDIR",
    "TEMP",
    "TMP",
    "HOME",
    "RUSTC",
    "CARGO",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "CARGO_MAKEFLAGS",
    "MAKEFLAGS",
    "MFLAGS",
    "GCC_EXEC_PREFIX",
    "COMPILER_PATH",
    "LIBRARY_PATH",
    "CPATH",
    "C_INCLUDE_PATH",
    "CPLUS_INCLUDE_PATH",
    "OBJC_INCLUDE_PATH",
    "DEPENDENCIES_OUTPUT",
    "SUNPRO_DEPENDENCIES",
    "COLLECT_GCC",
    "COLLECT_GCC_OPTIONS",
    "CCC_OVERRIDE_OPTIONS",
    "COLLECT_LTO_WRAPPER",
    "GNUTARGET",
    "LDEMULATION",
    "LLVM_PROFILE_FILE",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "MALLOC_CHECK_",
    "HOSTALIASES",
    "LOCPATH",
    "NLSPATH",
    "ENV",
    "BASH_ENV",
];

const FORBIDDEN_ENV_PREFIXES_UPPER: &[&str] = &["LD_", "DYLD_", "SHARDC_"];

const FORBIDDEN_CODEGEN_KEYS: &[&str] = &[
    "linker",
    "ar",
    "linker-flavor",
    "dlltool",
    "profile-use",
    "profile-sample-use",
    "profile-generate",
    "incremental",
    "save-temps",
    "llvm-args",
    "passes",
    "remark-dir",
    "help",
];

/// Validates untrusted `ExecuteRequest` fields before Coordinator queuing/dispatch
/// or Worker execution (`target_triple`, `link_mode`, `normalized_args`, `normalized_env`).
pub fn validate_execute_request_args_and_env(req: &ExecuteRequest) -> Result<(), String> {
    let link_mode = LinkMode::try_from(req.link_mode)
        .map_err(|_| format!("invalid link_mode: {}", req.link_mode))?;

    if !crate::worker::toolchain::validate_toolchain_spec(&req.target_triple)
        || req.target_triple.to_ascii_lowercase().ends_with(".json")
    {
        return Err(format!("invalid target_triple: {:?}", req.target_triple));
    }

    validate_normalized_args(&req.normalized_args, link_mode, &req.target_triple)?;
    validate_normalized_env(&req.normalized_env)?;
    Ok(())
}

/// Validates untrusted `ExecuteShardsRequest` fields (`base_request` and `remap_overrides`).
pub fn validate_execute_shards_request(req: &ExecuteShardsRequest) -> Result<(), String> {
    let base = req
        .base_request
        .as_ref()
        .ok_or_else(|| "ExecuteShardsRequest missing base_request".to_string())?;
    validate_execute_request_args_and_env(base)?;
    validate_remap_overrides(&req.remap_overrides)?;
    Ok(())
}

/// Validates `RemapOverride` entries against control chars, `=` injection, and canonical root bounds.
pub fn validate_remap_overrides(overrides: &[RemapOverride]) -> Result<(), String> {
    for ov in overrides {
        if has_forbidden_control_chars(&ov.from_canonical) || has_forbidden_control_chars(&ov.to) {
            return Err("remap override contains NUL/CR/LF".to_string());
        }
        if ov.from_canonical.contains('=') {
            return Err(format!(
                "remap override from_canonical must not contain '=': {:?}",
                ov.from_canonical
            ));
        }
        if !is_under_canonical_root(&ov.from_canonical) {
            return Err(format!(
                "remap override from_canonical outside canonical root: {:?}",
                ov.from_canonical
            ));
        }
    }
    Ok(())
}

fn has_forbidden_control_chars(s: &str) -> bool {
    s.contains(['\0', '\n', '\r'])
}

fn has_dotdot_component(path: &str) -> bool {
    path.split(['/', '\\']).any(|comp| comp == "..")
}

fn is_under_canonical_root(path: &str) -> bool {
    (path == CANONICAL_PREFIX || path.starts_with(CANONICAL_ROOT_SLASH))
        && !has_dotdot_component(path)
}

fn is_bool_flag_value(val: &str) -> bool {
    matches!(
        val.to_ascii_lowercase().as_str(),
        "yes" | "no" | "true" | "false" | "y" | "n" | "on" | "off"
    )
}

fn is_valid_linker_symbol_ident(sym: &str) -> bool {
    !sym.is_empty()
        && !sym.starts_with('-')
        && sym
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'))
}

fn is_allowed_wl_z_keyword(sub: &str) -> bool {
    if matches!(
        sub,
        "relro"
            | "now"
            | "norelro"
            | "lazy"
            | "noexecstack"
            | "execstack"
            | "defs"
            | "nodefs"
            | "origin"
            | "nodelete"
            | "nodlopen"
            | "initfirst"
            | "interpose"
            | "combreloc"
            | "nocombreloc"
            | "nocopyreloc"
            | "text"
            | "notext"
            | "separate-code"
            | "noseparate-code"
            | "pack-relative-relocs"
            | "nopack-relative-relocs"
            | "cet-report=none"
            | "cet-report=warning"
            | "cet-report=error"
            | "ibt"
            | "shstk"
            | "gnu-property"
    ) {
        return true;
    }
    if let Some(digits) = sub
        .strip_prefix("max-page-size=")
        .or_else(|| sub.strip_prefix("common-page-size="))
        .or_else(|| sub.strip_prefix("stack-size="))
    {
        return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_allowed_wl_subtoken(sub: &str) -> bool {
    if matches!(
        sub,
        "--as-needed"
            | "--no-as-needed"
            | "--gc-sections"
            | "--no-gc-sections"
            | "--eh-frame-hdr"
            | "--export-dynamic"
            | "--no-export-dynamic"
            | "--no-undefined"
            | "--allow-shlib-undefined"
            | "--allow-multiple-definition"
            | "--whole-archive"
            | "--no-whole-archive"
            | "--start-group"
            | "--end-group"
            | "-Bsymbolic"
            | "-Bsymbolic-functions"
            | "-Bdynamic"
            | "-s"
            | "-S"
            | "--strip-debug"
            | "--strip-all"
            | "--rosegment"
            | "--no-rosegment"
            | "--fatal-warnings"
            | "--no-fatal-warnings"
            | "--build-id"
            | "--threads"
            | "--no-threads"
            | "--icf=none"
            | "--icf=safe"
            | "--icf=all"
            | "--hash-style=sysv"
            | "--hash-style=gnu"
            | "--hash-style=both"
            | "--sort-section=name"
            | "--sort-section=alignment"
            | "--compress-debug-sections=none"
            | "--compress-debug-sections=zlib"
            | "--compress-debug-sections=zstd"
            | "--pack-dyn-relocs=none"
            | "--pack-dyn-relocs=relr"
            | "--pack-dyn-relocs=android"
            | "--pack-dyn-relocs=android+relr"
            | "--pack-dyn-relocs=relr+android"
    ) {
        return true;
    }
    if sub.len() == 3 && sub.starts_with("-O") && sub.as_bytes()[2].is_ascii_digit() {
        return true;
    }
    if let Some(val) = sub.strip_prefix("--build-id=") {
        if matches!(val, "none" | "fast" | "md5" | "sha1" | "uuid" | "tree") {
            return true;
        }
        if let Some(hex) = val.strip_prefix("0x") {
            return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
        }
        return false;
    }
    if let Some(digits) = sub.strip_prefix("--threads=") {
        return !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && digits.bytes().any(|b| b != b'0');
    }
    if let Some(sym) = sub.strip_prefix("--undefined=") {
        return is_valid_linker_symbol_ident(sym);
    }
    if let Some(sym) = sub.strip_prefix("-u")
        && !sym.is_empty()
    {
        return is_valid_linker_symbol_ident(sym);
    }
    false
}

/// Returns `true` iff `tok` is in the strict allowlist of safe `-C link-arg` / `-C link-args` tokens.
pub fn is_allowed_link_arg_token(tok: &str) -> bool {
    if tok.is_empty()
        || tok.chars().any(|c| c.is_whitespace() || c.is_control())
        || tok.contains('/')
        || tok.contains('\\')
        || tok.contains('@')
        || tok.contains("..")
    {
        return false;
    }

    if let Some(rest) = tok.strip_prefix("-Wl,") {
        if rest.is_empty() {
            return false;
        }
        let mut expect_z_val = false;
        let mut expect_u_val = false;
        for sub in rest.split(',') {
            if sub.is_empty() {
                return false;
            }
            if expect_z_val {
                if !is_allowed_wl_z_keyword(sub) {
                    return false;
                }
                expect_z_val = false;
                continue;
            }
            if expect_u_val {
                if !is_valid_linker_symbol_ident(sub) {
                    return false;
                }
                expect_u_val = false;
                continue;
            }
            if sub == "-z" {
                expect_z_val = true;
            } else if sub == "-u" || sub == "--undefined" {
                expect_u_val = true;
            } else if !is_allowed_wl_subtoken(sub) {
                return false;
            }
        }
        return !expect_z_val && !expect_u_val;
    }

    matches!(
        tok,
        "-rdynamic"
            | "-pthread"
            | "-pie"
            | "-no-pie"
            | "-shared"
            | "-s"
            | "-S"
            | "-static-libgcc"
    )
}

fn validate_link_arg_token(tok: &str) -> Result<(), String> {
    if !is_allowed_link_arg_token(tok) {
        return Err(format!("disallowed link-arg token: {tok:?}"));
    }
    Ok(())
}

/// Pending state for two-token Darwin linker flags (e.g. `-framework <name>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PendingDarwinLinkArg {
    #[default]
    None,
    FrameworkName,
    RpathValue,
    UndefinedMode,
}

/// Stateful validator for Darwin `-C link-arg` / `-C link-args` tokens.
#[derive(Debug, Clone, Default)]
pub struct DarwinLinkArgValidator {
    pending: PendingDarwinLinkArg,
}

fn is_valid_darwin_ident(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphanumeric() || matches!(first, b'_' | b'+')) {
        return false;
    }
    if ident.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'))
}

fn is_valid_darwin_rpath_value(val: &str) -> bool {
    if val.is_empty()
        || val.len() > 512
        || val.chars().any(|c| c.is_whitespace() || c.is_control())
        || val.contains('\\')
    {
        return false;
    }
    if matches!(val, "@rpath" | "@loader_path" | "@executable_path") {
        return true;
    }
    let Some(rest) = val
        .strip_prefix("@rpath/")
        .or_else(|| val.strip_prefix("@loader_path/"))
        .or_else(|| val.strip_prefix("@executable_path/"))
    else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    rest.split('/').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'))
    })
}

impl DarwinLinkArgValidator {
    /// Returns `true` when no paired flag value is currently expected.
    pub fn is_idle(&self) -> bool {
        self.pending == PendingDarwinLinkArg::None
    }

    /// Validates and advances state for one Darwin `-C link-arg` / `-C link-args` token.
    pub fn push_token(&mut self, tok: &str) -> Result<(), String> {
        if tok.is_empty()
            || tok.chars().any(|c| c.is_whitespace() || c.is_control())
            || tok.contains('\\')
        {
            return Err(format!("disallowed Darwin link-arg token: {tok:?}"));
        }

        if self.pending == PendingDarwinLinkArg::None
            && let Some(rest) = tok.strip_prefix("-Wl,")
        {
            if rest.is_empty() {
                return Err("empty -Wl, Darwin link-arg token".to_string());
            }
            for sub in rest.split(',') {
                if sub.is_empty() {
                    return Err(format!("empty -Wl, subtoken in {tok:?}"));
                }
                self.push_single_darwin_subtoken(sub)?;
            }
            if self.pending != PendingDarwinLinkArg::None {
                self.pending = PendingDarwinLinkArg::None;
                return Err(format!(
                    "dangling Darwin link-arg flag inside -Wl, token: {tok:?}"
                ));
            }
            return Ok(());
        }

        self.push_single_darwin_subtoken(tok)
    }

    fn push_single_darwin_subtoken(&mut self, sub: &str) -> Result<(), String> {
        match std::mem::take(&mut self.pending) {
            PendingDarwinLinkArg::FrameworkName => {
                if !is_valid_darwin_ident(sub) {
                    return Err(format!("invalid Darwin framework name: {sub:?}"));
                }
                Ok(())
            }
            PendingDarwinLinkArg::RpathValue => {
                if !is_valid_darwin_rpath_value(sub) {
                    return Err(format!("invalid Darwin -rpath value: {sub:?}"));
                }
                Ok(())
            }
            PendingDarwinLinkArg::UndefinedMode => {
                if sub != "dynamic_lookup" {
                    return Err(format!("disallowed Darwin -undefined mode: {sub:?}"));
                }
                Ok(())
            }
            PendingDarwinLinkArg::None => {
                if sub.starts_with('@')
                    || sub.contains('@')
                    || sub.contains('/')
                    || sub.contains('\\')
                    || sub.contains("..")
                {
                    return Err(format!("disallowed Darwin link-arg token: {sub:?}"));
                }
                if matches!(
                    sub,
                    "-syslibroot"
                        | "-F"
                        | "-exported_symbols_list"
                        | "-reexported_symbols_list"
                        | "-order_file"
                        | "-sectcreate"
                        | "-filelist"
                        | "-dylib"
                        | "-install_name"
                ) || sub.starts_with("-F")
                {
                    return Err(format!("forbidden Darwin link-arg flag: {sub:?}"));
                }
                match sub {
                    "-framework" | "-weak_framework" => {
                        self.pending = PendingDarwinLinkArg::FrameworkName;
                        Ok(())
                    }
                    "-rpath" => {
                        self.pending = PendingDarwinLinkArg::RpathValue;
                        Ok(())
                    }
                    "-undefined" => {
                        self.pending = PendingDarwinLinkArg::UndefinedMode;
                        Ok(())
                    }
                    "-dead_strip" | "-ObjC" | "-all_load" | "-no_deduplicate" | "-pie" | "-s"
                    | "-S" => Ok(()),
                    _ if sub.starts_with("-l") && sub.len() > 2 => {
                        if !is_valid_darwin_ident(&sub[2..]) {
                            return Err(format!("invalid Darwin -l library identifier: {sub:?}"));
                        }
                        Ok(())
                    }
                    _ => Err(format!("disallowed Darwin link-arg token: {sub:?}")),
                }
            }
        }
    }

    /// Verifies that no paired Darwin linker flag was left without its value.
    pub fn finish(&self) -> Result<(), String> {
        if self.pending != PendingDarwinLinkArg::None {
            return Err(format!(
                "dangling Darwin link-arg flag: {:?}",
                self.pending
            ));
        }
        Ok(())
    }
}

fn validate_codegen_value(
    val: &str,
    link_mode: LinkMode,
    is_darwin: bool,
    darwin_link_arg_state: &mut DarwinLinkArgValidator,
) -> Result<(), String> {
    if val.is_empty() || val.starts_with('=') {
        return Err(format!("invalid -C/--codegen value: {val:?}"));
    }
    let (raw_key, opt_rhs) = match val.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (val, None),
    };
    let key = raw_key.replace('_', "-");
    if key.is_empty()
        || key.starts_with('-')
        || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(format!("invalid -C/--codegen key: {raw_key:?}"));
    }
    if FORBIDDEN_CODEGEN_KEYS.contains(&key.as_str()) {
        return Err(format!("forbidden -C/--codegen flag: {key}"));
    }
    match key.as_str() {
        "linker-plugin-lto" => {
            if let Some(rhs) = opt_rhs
                && !is_bool_flag_value(rhs)
            {
                return Err(format!(
                    "non-boolean -C linker-plugin-lto value not allowed: {rhs:?}"
                ));
            }
        }
        "extra-filename" => {
            if let Some(rhs) = opt_rhs
                && (rhs.contains('/') || rhs.contains('\\') || rhs.contains(".."))
            {
                return Err(format!(
                    "invalid -C extra-filename containing path separator or '..': {rhs:?}"
                ));
            }
        }
        "target-cpu" => {
            if opt_rhs.is_some_and(|v| v.eq_ignore_ascii_case("native")) {
                return Err("-C target-cpu=native is not allowed".to_string());
            }
        }
        "split-debuginfo" => {
            if !matches!(opt_rhs, Some("off" | "packed" | "unpacked")) {
                return Err(format!("invalid -C split-debuginfo value: {opt_rhs:?}"));
            }
        }
        "link-arg" | "link-args" => {
            let Some(rhs) = opt_rhs.filter(|v| !v.is_empty()) else {
                return Err(format!("missing/empty value for -C {key}"));
            };
            if link_mode == LinkMode::None {
                return Err(format!(
                    "-C {key} is not allowed when link_mode is LINK_MODE_NONE"
                ));
            }
            let use_darwin_validator = is_darwin && link_mode == LinkMode::ClientVirtualSysroot;
            if key == "link-arg" {
                if use_darwin_validator {
                    darwin_link_arg_state.push_token(rhs)?;
                } else {
                    validate_link_arg_token(rhs)?;
                }
            } else {
                let mut count = 0usize;
                for tok in rhs.split_ascii_whitespace() {
                    count += 1;
                    if use_darwin_validator {
                        darwin_link_arg_state.push_token(tok)?;
                    } else {
                        validate_link_arg_token(tok)?;
                    }
                }
                if count == 0 {
                    return Err("empty -C link-args value".to_string());
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_z_flag(val: &str) -> Result<(), String> {
    if val.is_empty() {
        return Err("empty -Z flag value".to_string());
    }
    let (raw_key, opt_val) = match val.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (val, None),
    };
    let key_norm = raw_key.replace('_', "-");
    let allowed = (key_norm == "embed-metadata" && opt_val.is_none_or(is_bool_flag_value))
        || (key_norm == "codegen-backend" && matches!(opt_val, Some("cranelift" | "llvm")));
    if !allowed {
        return Err(format!("forbidden -Z flag: {val:?}"));
    }
    Ok(())
}

fn validate_l_search_path(val: &str, link_mode: LinkMode, is_darwin: bool) -> Result<(), String> {
    if val.is_empty() {
        return Err("empty -L value".to_string());
    }
    let path = if let Some((kind, p)) = val.split_once('=') {
        let kind_allowed = matches!(kind, "dependency" | "crate" | "native" | "all")
            || (kind == "framework" && is_darwin && link_mode == LinkMode::ClientVirtualSysroot);
        if !kind_allowed {
            return Err(format!("forbidden -L kind prefix: {kind:?}"));
        }
        p
    } else {
        val
    };
    if !is_under_canonical_root(path) {
        return Err(format!("-L search path outside canonical root: {path:?}"));
    }
    Ok(())
}

fn validate_link_lib_name_part(name_rename: &str) -> Result<(), String> {
    if name_rename.contains('=') {
        return Err(format!("unexpected '=' in -l library name: {name_rename:?}"));
    }
    let (name, rename) = match name_rename.split_once(':') {
        Some((n, r)) => (n, Some(r)),
        None => (name_rename, None),
    };
    if name.is_empty() || name.starts_with('-') || name == "." {
        return Err(format!("invalid -l library name: {name:?}"));
    }
    if let Some(r) = rename
        && (r.is_empty() || r.starts_with('-') || r == "." || r.contains(':'))
    {
        return Err(format!("invalid -l library rename: {r:?}"));
    }
    Ok(())
}

fn validate_link_lib(val: &str, link_mode: LinkMode, is_darwin: bool) -> Result<(), String> {
    if val.is_empty() {
        return Err("empty -l value".to_string());
    }
    if val.contains('/')
        || val.contains('\\')
        || val.contains("..")
        || val.contains('@')
        || val.contains('"')
        || val.chars().any(char::is_control)
    {
        return Err(format!("unsafe characters in -l value: {val:?}"));
    }
    if let Some((kind_mods, name_rename)) = val.split_once('=') {
        let (kind, mods_opt) = match kind_mods.split_once(':') {
            Some((k, m)) => (k, Some(m)),
            None => (kind_mods, None),
        };
        let kind_allowed = matches!(kind, "static" | "dylib")
            || (kind == "framework"
                && (link_mode == LinkMode::None
                    || (is_darwin && link_mode == LinkMode::ClientVirtualSysroot)));
        if !kind_allowed {
            return Err(format!("unsupported -l library kind: {kind:?}"));
        }
        if let Some(mods) = mods_opt {
            if mods.is_empty() {
                return Err(format!("empty -l modifiers in {val:?}"));
            }
            for m in mods.split(',') {
                if !matches!(
                    m,
                    "+bundle"
                        | "-bundle"
                        | "+verbatim"
                        | "-verbatim"
                        | "+whole-archive"
                        | "-whole-archive"
                        | "+as-needed"
                        | "-as-needed"
                ) {
                    return Err(format!("unsupported -l modifier {m:?} in {val:?}"));
                }
            }
        }
        validate_link_lib_name_part(name_rename)?;
    } else {
        validate_link_lib_name_part(val)?;
    }
    Ok(())
}

fn take_short_flag_val<'a>(
    args: &'a [String],
    i: usize,
    prefix: &str,
) -> Option<Result<(&'a str, usize), String>> {
    let arg = &args[i];
    if arg == prefix {
        match args.get(i + 1) {
            Some(v) => Some(Ok((v.as_str(), 2))),
            None => Some(Err(format!("missing value after {prefix}"))),
        }
    } else {
        arg.strip_prefix(prefix).map(|rest| Ok((rest, 1)))
    }
}

fn take_long_flag_val<'a>(
    args: &'a [String],
    i: usize,
    flag: &str,
) -> Option<Result<(&'a str, usize), String>> {
    let arg = &args[i];
    if arg == flag {
        match args.get(i + 1) {
            Some(v) => Some(Ok((v.as_str(), 2))),
            None => Some(Err(format!("missing value after {flag}"))),
        }
    } else {
        arg.strip_prefix(flag)
            .and_then(|r| r.strip_prefix('='))
            .map(|rest| Ok((rest, 1)))
    }
}

fn validate_positional_arg(arg: &str) -> Result<(), String> {
    if arg.is_empty() {
        return Err("empty positional argument".to_string());
    }
    if arg == "-" {
        return Err("stdin input '-' is not allowed".to_string());
    }
    if has_dotdot_component(arg) {
        return Err(format!("positional argument contains '..': {arg:?}"));
    }
    if arg.starts_with('/') && !arg.starts_with(CANONICAL_ROOT_SLASH) {
        return Err(format!(
            "absolute positional argument outside canonical root: {arg:?}"
        ));
    }
    Ok(())
}

fn validate_normalized_args(
    args: &[String],
    link_mode: LinkMode,
    target_triple: &str,
) -> Result<(), String> {
    for arg in args {
        if has_forbidden_control_chars(arg) {
            return Err("argument contains forbidden NUL/CR/LF".to_string());
        }
        if arg.starts_with('@') {
            return Err(format!("response file argument '@' not allowed: {arg:?}"));
        }
    }

    let is_darwin = crate::worker::toolchain::is_darwin_target(target_triple);
    let mut darwin_link_arg_state = DarwinLinkArgValidator::default();
    let mut after_double_dash = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];

        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }

        if after_double_dash || !arg.starts_with('-') {
            validate_positional_arg(arg)?;
            i += 1;
            continue;
        }

        // Exact 0-arg flags (no POSIX bundling such as `-gC` or `-go...`).
        if matches!(
            arg.as_str(),
            "-O" | "-g" | "-v" | "--test" | "--verbose"
        ) {
            i += 1;
            continue;
        }

        // -C / --codegen
        if let Some(res) = take_short_flag_val(args, i, "-C")
            .or_else(|| take_long_flag_val(args, i, "--codegen"))
        {
            let (val, step) = res?;
            validate_codegen_value(val, link_mode, is_darwin, &mut darwin_link_arg_state)?;
            i += step;
            continue;
        }

        // -Z
        if let Some(res) = take_short_flag_val(args, i, "-Z") {
            let (val, step) = res?;
            validate_z_flag(val)?;
            i += step;
            continue;
        }

        // -L
        if let Some(res) = take_short_flag_val(args, i, "-L") {
            let (val, step) = res?;
            validate_l_search_path(val, link_mode, is_darwin)?;
            i += step;
            continue;
        }

        // -l
        if let Some(res) = take_short_flag_val(args, i, "-l") {
            let (val, step) = res?;
            validate_link_lib(val, link_mode, is_darwin)?;
            i += step;
            continue;
        }

        // -W / -A / -D / -F
        if let Some(res) = take_short_flag_val(args, i, "-W") {
            let (val, step) = res?;
            if val.is_empty() || val == "help" || val == "=help" {
                return Err(format!("invalid -W lint flag value: {val:?}"));
            }
            i += step;
            continue;
        }
        if let Some(res) = take_short_flag_val(args, i, "-A")
            .or_else(|| take_short_flag_val(args, i, "-D"))
            .or_else(|| take_short_flag_val(args, i, "-F"))
        {
            let (val, step) = res?;
            if val.is_empty() {
                return Err(format!("empty lint flag value in {arg:?}"));
            }
            i += step;
            continue;
        }

        // --out-dir
        if let Some(res) = take_long_flag_val(args, i, "--out-dir") {
            let (val, step) = res?;
            if val != CANONICAL_EMIT_DIR {
                return Err(format!(
                    "--out-dir must equal {CANONICAL_EMIT_DIR:?}, got {val:?}"
                ));
            }
            i += step;
            continue;
        }

        // --emit
        if let Some(res) = take_long_flag_val(args, i, "--emit") {
            let (val, step) = res?;
            if val.is_empty() {
                return Err("empty --emit value".to_string());
            }
            for item in val.split(',') {
                if item.is_empty() || item.contains('=') {
                    return Err(format!("invalid --emit item {item:?} in {val:?}"));
                }
            }
            i += step;
            continue;
        }

        // --extern
        if let Some(res) = take_long_flag_val(args, i, "--extern") {
            let (val, step) = res?;
            if val.is_empty() {
                return Err("empty --extern value".to_string());
            }
            if let Some((lhs, path)) = val.split_once('=') {
                if lhs.is_empty()
                    || lhs.contains('/')
                    || lhs.contains('\\')
                    || lhs.contains("..")
                    || !is_under_canonical_root(path)
                {
                    return Err(format!("invalid --extern mapping: {val:?}"));
                }
            } else if val.starts_with('-')
                || val.contains('/')
                || val.contains('\\')
                || val.contains("..")
            {
                return Err(format!("invalid bare --extern value: {val:?}"));
            }
            i += step;
            continue;
        }

        // --remap-path-prefix
        if let Some(res) = take_long_flag_val(args, i, "--remap-path-prefix") {
            let (val, step) = res?;
            let Some((from, _to)) = val.rsplit_once('=') else {
                return Err(format!("malformed --remap-path-prefix: {val:?}"));
            };
            if !is_under_canonical_root(from) {
                return Err(format!(
                    "--remap-path-prefix source outside canonical root: {from:?}"
                ));
            }
            i += step;
            continue;
        }

        // Remaining value-taking long flags
        if let Some(res) = take_long_flag_val(args, i, "--warn") {
            let (val, step) = res?;
            if val.is_empty() || val == "help" {
                return Err(format!("invalid --warn value: {val:?}"));
            }
            i += step;
            continue;
        }

        let mut matched_other_long = false;
        for flag in [
            "--crate-name",
            "--crate-type",
            "--remap-path-scope",
            "--allow",
            "--deny",
            "--forbid",
            "--force-warn",
            "--edition",
            "--cfg",
            "--check-cfg",
            "--error-format",
            "--json",
            "--color",
            "--diagnostic-width",
            "--cap-lints",
        ] {
            if let Some(res) = take_long_flag_val(args, i, flag) {
                let (val, step) = res?;
                if val.is_empty() {
                    return Err(format!("empty value for {flag}"));
                }
                if flag == "--crate-type" && val.split(',').any(str::is_empty) {
                    return Err(format!("empty item in --crate-type: {val:?}"));
                }
                i += step;
                matched_other_long = true;
                break;
            }
        }
        if matched_other_long {
            continue;
        }

        return Err(format!("disallowed compiler argument: {arg:?}"));
    }

    if is_darwin && link_mode == LinkMode::ClientVirtualSysroot {
        darwin_link_arg_state.finish()?;
    }

    Ok(())
}

fn validate_normalized_env(env: &[EnvVar]) -> Result<(), String> {
    let mut seen_manifest_dir = false;
    for EnvVar { key, value } in env {
        if key.is_empty() || key.len() > MAX_ENV_KEY_LEN {
            return Err(format!("invalid env key length: {:?}", key));
        }
        if key.contains('=')
            || key.contains('\0')
            || key.chars().any(|c| c.is_whitespace() || c.is_ascii_control())
        {
            return Err(format!("invalid characters in env key: {:?}", key));
        }
        if value.contains('\0') {
            return Err(format!("env value for {key:?} contains NUL"));
        }
        let upper = key.to_ascii_uppercase();
        if FORBIDDEN_ENV_KEYS_UPPER.contains(&upper.as_str())
            || FORBIDDEN_ENV_PREFIXES_UPPER
                .iter()
                .any(|p| upper.starts_with(p))
        {
            return Err(format!("forbidden environment variable: {key:?}"));
        }
        if key == "CARGO_MANIFEST_DIR" {
            if seen_manifest_dir {
                return Err("duplicate CARGO_MANIFEST_DIR env var".to_string());
            }
            seen_manifest_dir = true;
            if !value.is_empty() && value != crate::action_key::CANONICAL_SRC_DIR {
                if value == crate::action_key::CANONICAL_WS_DIR
                    || value.starts_with("/__shardc__/ws/")
                {
                    validate_canonical_ws_manifest_dir(value)?;
                } else {
                    validate_real_manifest_dir_mount_path(value)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_valid_request() -> ExecuteRequest {
        ExecuteRequest {
            protocol_version: 1,
            rustc_release: "1.88.0".to_string(),
            rustc_commit_hash: "0123456789abcdef".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "20.1.0".to_string(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "my_crate".to_string(),
                "--crate-type".to_string(),
                "lib".to_string(),
                "--out-dir".to_string(),
                "/__shardc__/emit".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
            normalized_env: vec![EnvVar {
                key: "CARGO_PKG_NAME".to_string(),
                value: "my_crate".to_string(),
            }],
            link_mode: LinkMode::None as i32,
            ..Default::default()
        }
    }

    fn req_with_args(args: &[&str], link_mode: LinkMode) -> ExecuteRequest {
        let mut req = base_valid_request();
        req.link_mode = link_mode as i32;
        req.normalized_args = args.iter().map(|s| (*s).to_string()).collect();
        req
    }

    #[test]
    fn rejects_malicious_args_envs_and_accepts_legitimate_rustc_invocations() {
        // --- Target triple & link_mode rejections ---
        let mut bad_target_json = base_valid_request();
        bad_target_json.target_triple = "evil.json".to_string();
        assert!(validate_execute_request_args_and_env(&bad_target_json).is_err());

        let mut bad_target_flag = base_valid_request();
        bad_target_flag.target_triple = "-target_triple".to_string();
        assert!(validate_execute_request_args_and_env(&bad_target_flag).is_err());

        let mut bad_link_mode = base_valid_request();
        bad_link_mode.link_mode = 99;
        assert!(validate_execute_request_args_and_env(&bad_link_mode).is_err());

        // --- Argument rejections ---
        let bad_arg_cases: &[(&[&str], LinkMode)] = &[
            (&["@/etc/passwd", "src/lib.rs"], LinkMode::None),
            (&["--", "@/etc/passwd"], LinkMode::None),
            (&["--target=evil.json", "src/lib.rs"], LinkMode::None),
            (&["--target", "x86_64-unknown-linux-gnu", "src/lib.rs"], LinkMode::None),
            (&["-gC", "linker=/bin/sh", "src/lib.rs"], LinkMode::None),
            (&["-OC", "linker=/bin/sh", "src/lib.rs"], LinkMode::None),
            (&["-gZ", "codegen-backend=evil.so", "src/lib.rs"], LinkMode::None),
            (&["-go/tmp/pwn", "src/lib.rs"], LinkMode::None),
            (&["-l", "dylib:+verbatim=@evil.rsp", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-l", "dylib:+verbatim=-specs=evil.spec", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-ldylib:+verbatim=-specs=evil.spec", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-l", "framework=Security", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-l", "framework=CoreFoundation", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-l", "framework=CoreFoundation", "src/lib.rs"], LinkMode::ClientVirtualSysroot),
            (&["-l", "framework=-evil", "src/lib.rs"], LinkMode::None),
            (&["-l", "framework=../evil", "src/lib.rs"], LinkMode::None),
            (&["-C", "link-arg=evil.c", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=--prefix=x", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=--for-linker=-plugin", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-Wl,-dT=evil.lds", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-Wl,-dT=evil", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-Wl,-z,stack-size=evil", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-Wl,--threads=0", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-Wl,-u", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-Wl,--undefined=-bad", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-Wl,evil_script", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-Wl,--as-needed,evil_script", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-Wl,--plugin,evil.so", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-script=evil.ld", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-Wl,-Bstatic", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-Wl,-z", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-Wl,-z,relro", "src/lib.rs"], LinkMode::None),
            (&["-C", "linker=/bin/sh", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "ar=sh", "src/lib.rs"], LinkMode::None),
            (&["-C", "profile-generate=/tmp", "src/lib.rs"], LinkMode::None),
            (&["-C", "llvm-args=-x", "src/lib.rs"], LinkMode::None),
            (&["-C", "passes=foo", "src/lib.rs"], LinkMode::None),
            (&["-C", "extra-filename=../ctl/x", "src/lib.rs"], LinkMode::None),
            (&["-C", "linker-plugin-lto=/tmp/evil.so", "src/lib.rs"], LinkMode::None),
            (&["-C", "target-cpu=native", "src/lib.rs"], LinkMode::None),
            (&["-Z", "codegen-backend=evil.so", "src/lib.rs"], LinkMode::None),
            (&["-Z"], LinkMode::None),
            (&["-o", "/tmp/pwn", "src/lib.rs"], LinkMode::None),
            (&["--emit=link=/tmp/x", "src/lib.rs"], LinkMode::None),
            (&["--emit=link,", "src/lib.rs"], LinkMode::None),
            (&["--env-set", "FOO=bar", "src/lib.rs"], LinkMode::None),
            (&["--sysroot=/tmp/sysroot", "src/lib.rs"], LinkMode::None),
            (&["--out-dir", "/tmp/out", "src/lib.rs"], LinkMode::None),
            (&["-L", "framework=/tmp", "src/lib.rs"], LinkMode::WorkerNativeLibc),
            (&["-L", "dependency=/tmp/deps", "src/lib.rs"], LinkMode::None),
            (&["--extern", "foo=/etc/passwd", "src/lib.rs"], LinkMode::None),
            (&["--remap-path-prefix", "/etc=/client", "src/lib.rs"], LinkMode::None),
            (&["-W", "help", "src/lib.rs"], LinkMode::None),
            (&["-Whelp", "src/lib.rs"], LinkMode::None),
            (&["-W=help", "src/lib.rs"], LinkMode::None),
            (&["--warn=help", "src/lib.rs"], LinkMode::None),
            (&["-"], LinkMode::None),
            (&["--", "-"], LinkMode::None),
            (&["/etc/passwd"], LinkMode::None),
            (&["/__shardc__/src/../../etc/passwd"], LinkMode::None),
            (&["src/lib.rs\n--evil"], LinkMode::None),
            (&["src/lib.rs\0"], LinkMode::None),
        ];

        for (args, mode) in bad_arg_cases {
            let req = req_with_args(args, *mode);
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for args={args:?} mode={mode:?}"
            );
        }

        // --- Forbidden env rejections ---
        for bad_key in [
            "LD_PRELOAD",
            "ld_library_path",
            "DYLD_INSERT_LIBRARIES",
            "GCC_EXEC_PREFIX",
            "CPATH",
            "TMPDIR",
            "PATH",
            "CCC_OVERRIDE_OPTIONS",
            "COLLECT_LTO_WRAPPER",
            "GNUTARGET",
            "LDEMULATION",
            "shardc_auth_token",
            "BAD=KEY",
            "",
        ] {
            let mut req = base_valid_request();
            req.normalized_env.push(EnvVar {
                key: bad_key.to_string(),
                value: "1".to_string(),
            });
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for env key {bad_key:?}"
            );
        }

        let mut nul_env = base_valid_request();
        nul_env.normalized_env.push(EnvVar {
            key: "OK_KEY".to_string(),
            value: "bad\0val".to_string(),
        });
        assert!(validate_execute_request_args_and_env(&nul_env).is_err());

        // --- RemapOverride rejections ---
        assert!(
            validate_remap_overrides(&[RemapOverride {
                from_canonical: "/__shardc__/src".to_string(),
                to: "/client/src\n--evil".to_string(),
            }])
            .is_err()
        );
        assert!(
            validate_remap_overrides(&[RemapOverride {
                from_canonical: "/__shardc__/src=bad".to_string(),
                to: "/client/src".to_string(),
            }])
            .is_err()
        );
        assert!(
            validate_remap_overrides(&[RemapOverride {
                from_canonical: "/etc".to_string(),
                to: "/client/src".to_string(),
            }])
            .is_err()
        );

        // --- Legitimate invocations accepted ---
        let good_cases: &[(&[&str], LinkMode)] = &[
            // lib with omitted --out-dir, -Z embed-metadata=yes, remap, -O, -g
            (
                &[
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "-O",
                    "-g",
                    "-Z",
                    "embed-metadata=yes",
                    "--remap-path-prefix",
                    "/__shardc__/src=/client/src",
                    "-L",
                    "dependency=/__shardc__/deps/0",
                    "--extern",
                    "bar=/__shardc__/deps/0/libbar.rlib",
                    "-C",
                    "metadata=1234abcd",
                    "-C",
                    "extra-filename=-1234abcd",
                    "-C",
                    "linker-plugin-lto",
                    "-l",
                    "framework=CoreFoundation",
                    "/__shardc__/src/lib.rs",
                ],
                LinkMode::None,
            ),
            // proc-macro with --out-dir /__shardc__/emit and safe link args
            (
                &[
                    "--crate-name",
                    "my_macro",
                    "--crate-type",
                    "proc-macro",
                    "--out-dir",
                    "/__shardc__/emit",
                    "--emit=dep-info,link",
                    "--extern",
                    "proc_macro",
                    "-l",
                    "static:-bundle=foo",
                    "-C",
                    "link-arg=-Wl,--as-needed",
                    "-C",
                    "link-arg=-Wl,-z,relro",
                    "-C",
                    "link-arg=-Wl,-Bsymbolic",
                    "src/lib.rs",
                ],
                LinkMode::WorkerNativeLibc,
            ),
            // bin with ClientVirtualSysroot and link-args
            (
                &[
                    "--crate-name",
                    "app",
                    "--crate-type",
                    "bin",
                    "--edition=2024",
                    "--out-dir",
                    "/__shardc__/emit",
                    "-C",
                    "link-args=-Wl,-z,now -Wl,-Bsymbolic-functions -Wl,-Bdynamic -Wl,-O2 -Wl,--threads=4 -Wl,--build-id=sha1 -Wl,-z,max-page-size=65536 -Wl,-u,main_sym -Wl,--undefined=other$sym -rdynamic",
                    "-l",
                    "dylib:+verbatim=libcustom.so.1",
                    "--",
                    "/__shardc__/src/main.rs",
                ],
                LinkMode::ClientVirtualSysroot,
            ),
        ];

        for (args, mode) in good_cases {
            let req = req_with_args(args, *mode);
            assert_eq!(
                validate_execute_request_args_and_env(&req),
                Ok(()),
                "expected acceptance for args={args:?} mode={mode:?}"
            );
        }

        // Valid ExecuteShardsRequest
        let shards_req = ExecuteShardsRequest {
            base_request: Some(base_valid_request()),
            remap_overrides: vec![RemapOverride {
                from_canonical: "/__shardc__/src".to_string(),
                to: "/client/src".to_string(),
            }],
            ..Default::default()
        };
        assert_eq!(validate_execute_shards_request(&shards_req), Ok(()));
    }

    #[test]
    fn validate_allows_cranelift_and_llvm_and_rejects_paths_and_unknown_backends() {
        for ok_args in [
            &["--crate-type", "rlib", "-Z", "codegen-backend=cranelift", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Zcodegen-backend=cranelift", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Z", "codegen_backend=cranelift", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Z", "codegen-backend=llvm", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Zcodegen-backend=llvm", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Z", "codegen_backend=llvm", "src/lib.rs"][..],
        ] {
            let req = req_with_args(ok_args, LinkMode::None);
            assert_eq!(
                validate_execute_request_args_and_env(&req),
                Ok(()),
                "expected acceptance for args={ok_args:?}"
            );
        }

        for bad_args in [
            &["--crate-type", "rlib", "-Z", "codegen-backend=evil.so", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Z", "codegen-backend=/usr/lib/foo.so", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Z", "codegen-backend=gcc", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Z", "codegen-backend=CRANELIFT", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Z", "codegen-backend=", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Z", "codegen-backend", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Zcodegen-backend=/tmp/evil.so", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Zcodegen_backend=gcc", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Zcodegen-backend=CRANELIFT", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Z=codegen-backend=cranelift", "src/lib.rs"][..],
            &["--crate-type", "rlib", "-Z", "codegen-backend=cranelift=extra", "src/lib.rs"][..],
        ] {
            let req = req_with_args(bad_args, LinkMode::None);
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for args={bad_args:?}"
            );
        }
    }

    #[test]
    fn validate_real_manifest_dir_mount_path_accepts_valid_home_and_tmp_subpaths() {
        for path in [
            "/home/user/repo/crates/foo",
            "/Users/alice/ws",
            "/tmp/shardc-test/crate",
        ] {
            assert_eq!(
                validate_real_manifest_dir_mount_path(path),
                Ok(()),
                "expected acceptance for {path:?}"
            );
        }
    }

    #[test]
    fn validate_real_manifest_dir_mount_path_rejects_reserved_malformed_and_root_tmp() {
        for path in [
            "",
            "/",
            "/tmp",
            "relative/path",
            "/home/a/",
            "/home/a//b",
            "/home/a/./b",
            "/home/a/../b",
            "/usr/local/src",
            "/__shardc__/src",
            "/etc/foo",
            "/proc/self",
            "/dev/shm",
            "/home/a\\b",
            "/home/a\nb",
        ] {
            assert!(
                validate_real_manifest_dir_mount_path(path).is_err(),
                "expected rejection for {path:?}"
            );
        }
    }

    #[test]
    fn validate_normalized_env_allows_canonical_and_valid_real_manifest_dir_and_rejects_duplicates_and_reserved()
     {
        let mut canonical = base_valid_request();
        canonical.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/src".to_string(),
        }];
        assert_eq!(validate_execute_request_args_and_env(&canonical), Ok(()));

        let mut empty = base_valid_request();
        empty.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: String::new(),
        }];
        assert_eq!(validate_execute_request_args_and_env(&empty), Ok(()));

        let mut valid_real = base_valid_request();
        valid_real.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/home/alice/repo/crates/foo".to_string(),
        }];
        assert_eq!(validate_execute_request_args_and_env(&valid_real), Ok(()));

        let mut duplicate = base_valid_request();
        duplicate.normalized_env = vec![
            EnvVar {
                key: "CARGO_MANIFEST_DIR".to_string(),
                value: "/home/alice/repo/crates/foo".to_string(),
            },
            EnvVar {
                key: "CARGO_MANIFEST_DIR".to_string(),
                value: "/__shardc__/src".to_string(),
            },
        ];
        assert!(
            validate_execute_request_args_and_env(&duplicate)
                .unwrap_err()
                .contains("duplicate CARGO_MANIFEST_DIR")
        );

        let mut reserved = base_valid_request();
        reserved.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/etc/foo".to_string(),
        }];
        assert!(validate_execute_request_args_and_env(&reserved).is_err());
    }

    #[test]
    fn validate_canonical_ws_manifest_dir_accepts_valid_and_rejects_traversal_and_malformed() {
        for valid in [
            "/__shardc__/ws",
            "/__shardc__/ws/testing",
            "/__shardc__/ws/crates/foo",
        ] {
            assert_eq!(
                validate_canonical_ws_manifest_dir(valid),
                Ok(()),
                "expected acceptance for {valid:?}"
            );
            let mut req = base_valid_request();
            req.normalized_env = vec![EnvVar {
                key: "CARGO_MANIFEST_DIR".to_string(),
                value: valid.to_string(),
            }];
            assert_eq!(
                validate_execute_request_args_and_env(&req),
                Ok(()),
                "expected env validation acceptance for {valid:?}"
            );
        }

        let too_long = format!("/__shardc__/ws/{}", "a".repeat(4096));
        let invalid_cases = [
            "",
            "/__shardc__/src",
            "/__shardc__/ws/",
            "/__shardc__/ws/testing/",
            "/__shardc__/ws/..",
            "/__shardc__/ws/a/../b",
            "/__shardc__/ws/./a",
            "/__shardc__/ws/a//b",
            "/__shardc__/ws/__shardc__/a",
            "/__shardc__/ws/a\\b",
            "/__shardc__/ws/a\nb",
            "/__shardc__/ws/a\0b",
            "/__shardc__/ws/a\rb",
            too_long.as_str(),
        ];
        for invalid in invalid_cases {
            assert!(
                validate_canonical_ws_manifest_dir(invalid).is_err(),
                "expected rejection for {invalid:?}"
            );
        }

        // Also ensure validate_normalized_env rejects malformed /__shardc__/ws/ paths.
        for bad_env_val in [
            "/__shardc__/ws/",
            "/__shardc__/ws/a/../b",
            "/__shardc__/ws/__shardc__/a",
        ] {
            let mut req = base_valid_request();
            req.normalized_env = vec![EnvVar {
                key: "CARGO_MANIFEST_DIR".to_string(),
                value: bad_env_val.to_string(),
            }];
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected env validation rejection for {bad_env_val:?}"
            );
        }
    }

    fn darwin_req_with_args(args: &[&str], link_mode: LinkMode) -> ExecuteRequest {
        let mut req = req_with_args(args, link_mode);
        req.target_triple = "aarch64-apple-darwin".to_string();
        req
    }

    #[test]
    fn validate_darwin_client_virtual_sysroot_allows_frameworks_rpath_and_stateful_link_args() {
        let valid_cases: &[&[&str]] = &[
            &[
                "--crate-name",
                "mac_app",
                "--crate-type",
                "bin",
                "--out-dir",
                "/__shardc__/emit",
                "-L",
                "framework=/__shardc__/sysroot/ext/frameworks/0",
                "-Lframework=/__shardc__/native/0",
                "-l",
                "framework=Security",
                "-l",
                "framework=CoreFoundation",
                "-C",
                "link-arg=-framework",
                "-C",
                "link-arg=Security",
                "-C",
                "link-arg=-weak_framework",
                "-C",
                "link-arg=Metal",
                "-C",
                "link-arg=-rpath",
                "-C",
                "link-arg=@rpath",
                "-C",
                "link-arg=-rpath",
                "-C",
                "link-arg=@loader_path/../lib",
                "-C",
                "link-arg=-rpath",
                "-C",
                "link-arg=@executable_path/../Frameworks",
                "-C",
                "link-arg=-undefined",
                "-C",
                "link-arg=dynamic_lookup",
                "-C",
                "link-arg=-dead_strip",
                "-C",
                "link-arg=-ObjC",
                "-C",
                "link-arg=-all_load",
                "-C",
                "link-arg=-no_deduplicate",
                "-C",
                "link-arg=-pie",
                "-C",
                "link-arg=-s",
                "-C",
                "link-arg=-S",
                "-C",
                "link-arg=-lc++",
                "-C",
                "link-arg=-lSystem.B",
                "/__shardc__/src/main.rs",
            ],
            &[
                "--crate-name",
                "mac_app2",
                "--crate-type",
                "bin",
                "--out-dir",
                "/__shardc__/emit",
                "-C",
                "link-args=-framework AppKit -weak_framework CoreAudio -rpath @loader_path/../Frameworks -undefined dynamic_lookup -dead_strip -ObjC -lobjc",
                "-C",
                "link-arg=-Wl,-dead_strip",
                "-C",
                "link-arg=-Wl,-framework,Foundation,-lc++,-s",
                "-C",
                "link-arg=-Wl,-weak_framework,QuartzCore",
                "-C",
                "link-arg=-Wl,-rpath,@loader_path/../lib",
                "-C",
                "link-arg=-Wl,-undefined,dynamic_lookup",
                "--codegen=link-arg=-pie",
                "-Clink-args=-S -all_load",
                "/__shardc__/src/main.rs",
            ],
        ];

        for args in valid_cases {
            let req = darwin_req_with_args(args, LinkMode::ClientVirtualSysroot);
            assert_eq!(
                validate_execute_request_args_and_env(&req),
                Ok(()),
                "expected Darwin ClientVirtualSysroot acceptance for {args:?}"
            );
        }
    }

    #[test]
    fn validate_darwin_client_virtual_sysroot_rejects_forbidden_flags_raw_at_and_dangling_pairs() {
        let too_long_rpath = format!("@rpath/{}", "a".repeat(512));
        let too_long_ident = "A".repeat(129);
        let bad_cases: &[(&[&str], LinkMode)] = &[
            // Forbidden Darwin flags from §3.2 #4
            (&["-C", "link-arg=-syslibroot", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-F", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-F/System/Library/Frameworks", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-exported_symbols_list", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-reexported_symbols_list", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-order_file", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-sectcreate", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-filelist", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-dylib", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-install_name", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            // Raw @ tokens (response file injection) and host paths / .. / \
            (&["-C", "link-arg=@rpath/libfoo.dylib", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=@loader_path/../lib", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=@executable_path/foo", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=@evil.rsp", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=/usr/lib/libSystem.tbd", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=../evil", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=foo\\bar", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-Wl,-rpath,/usr/lib", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            // Invalid -rpath values
            (&["-C", "link-arg=-rpath", "-C", "link-arg=@rpath/", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-rpath", "-C", "link-arg=@rpath//lib", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-rpath", "-C", "link-arg=@loader_path/@rpath/x", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-rpath", "-C", "link-arg=@other/lib", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-rpath", "-C", "link-arg=/opt/homebrew/lib", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-rpath", "-C", "link-arg=relative/lib", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-rpath", "-C", &format!("link-arg={too_long_rpath}"), "src/main.rs"], LinkMode::ClientVirtualSysroot),
            // Invalid -undefined values
            (&["-C", "link-arg=-undefined", "-C", "link-arg=suppress", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-undefined", "-C", "link-arg=error", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            // Invalid -framework / -weak_framework / -l<ident>
            (&["-C", "link-arg=-framework", "-C", "link-arg=../Evil", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-framework", "-C", "link-arg=-Evil", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-framework", "-C", "link-arg=Foo/Bar", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-framework", "-C", "link-arg=Foo:Bar", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-framework", "-C", "link-arg=Foo=Bar", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-weak_framework", "-C", "link-arg=.hidden", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-framework", "-C", &format!("link-arg={too_long_ident}"), "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-l", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-l:libfoo.dylib", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-lfoo=bar", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-l../evil", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-l-bad", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-lfoo..bar", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            // Invalid -Wl, forms and GNU-only flags on Darwin
            (&["-C", "link-arg=-Wl,", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-Wl,-dead_strip,", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-Wl,-framework", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-Wl,-rpath", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-Wl,-undefined", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-Wl,-z,relro", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            // Dangling pairs across tokens
            (&["-C", "link-arg=-framework", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-weak_framework", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-rpath", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-arg=-undefined", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-args=-dead_strip -rpath", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            // Empty link-arg / link-args
            (&["-C", "link-arg=", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-C", "link-args=   ", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            // -L framework outside canonical root
            (&["-L", "framework=/System/Library/Frameworks", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            (&["-L", "framework=/__shardc__/../evil", "src/main.rs"], LinkMode::ClientVirtualSysroot),
            // Non-ClientVirtualSysroot modes on Darwin still reject Darwin-only extensions
            (&["-L", "framework=/__shardc__/sysroot/ext", "src/main.rs"], LinkMode::WorkerNativeLibc),
            (&["-l", "framework=Security", "src/main.rs"], LinkMode::WorkerNativeLibc),
            (&["-C", "link-arg=-framework", "-C", "link-arg=Security", "src/main.rs"], LinkMode::WorkerNativeLibc),
        ];

        for (args, mode) in bad_cases {
            let req = darwin_req_with_args(args, *mode);
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected Darwin rejection for args={args:?} mode={mode:?}"
            );
        }
    }

    #[test]
    fn validate_linux_client_virtual_sysroot_still_rejects_darwin_flags_and_frameworks() {
        let bad_linux_cases: &[&[&str]] = &[
            &["-L", "framework=/__shardc__/sysroot/ext", "src/main.rs"],
            &["-l", "framework=Security", "src/main.rs"],
            &["-C", "link-arg=-framework", "-C", "link-arg=Security", "src/main.rs"],
            &["-C", "link-arg=-dead_strip", "src/main.rs"],
            &["-C", "link-arg=-ObjC", "src/main.rs"],
            &["-C", "link-arg=-Wl,-rpath,@loader_path/../lib", "src/main.rs"],
        ];

        for args in bad_linux_cases {
            let req = req_with_args(args, LinkMode::ClientVirtualSysroot);
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected Linux ClientVirtualSysroot rejection for {args:?}"
            );
        }

        let ok_linux = req_with_args(
            &[
                "-C",
                "link-arg=-Wl,-z,relro",
                "-C",
                "link-arg=-rdynamic",
                "src/main.rs",
            ],
            LinkMode::ClientVirtualSysroot,
        );
        assert_eq!(validate_execute_request_args_and_env(&ok_linux), Ok(()));
    }
}
