use crate::proto::{
    CANONICAL_PREFIX, EnvVar, ExecuteRequest, ExecuteShardsRequest, LinkMode, RemapOverride,
};

const CANONICAL_EMIT_DIR: &str = "/__many_rusts__/emit";
const CANONICAL_ROOT_SLASH: &str = "/__many_rusts__/";
const MAX_ENV_KEY_LEN: usize = 128;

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

const FORBIDDEN_ENV_PREFIXES_UPPER: &[&str] = &["LD_", "DYLD_", "MANY_RUSTS_"];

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

const UNSAFE_TOP_LEVEL_LINK_PREFIXES: &[&str] = &[
    "-T",
    "-script",
    "--script",
    "-version-script",
    "--version-script",
    "-dynamic-list",
    "--dynamic-list",
    "-fuse-ld",
    "--ld-path",
    "--plugin",
    "-plugin",
    "-fplugin",
    "-dynamic-linker",
    "--dynamic-linker",
    "-dependency-file",
    "--dependency-file",
    "-L",
    "-l",
    "-I",
    "-B",
    "-specs",
    "--specs",
    "-wrapper",
    "-o",
    "--output",
    "-sysroot",
    "--sysroot",
    "-Map",
    "--Map",
    "-Xlinker",
    "-Wa,",
    "-Wp,",
    "-Xassembler",
    "-Xpreprocessor",
    "-save-temps",
    "--save-temps",
    "-MF",
    "-MD",
    "-MMD",
    "--reproduce",
    "-mllvm",
    "--mllvm",
    "-x",
    "--chroot",
];

const UNSAFE_WL_SUBTOKEN_PREFIXES: &[&str] = &[
    "-T",
    "-script",
    "--script",
    "-version-script",
    "--version-script",
    "-dynamic-list",
    "--dynamic-list",
    "-fuse-ld",
    "--ld-path",
    "--plugin",
    "-plugin",
    "-fplugin",
    "-dynamic-linker",
    "--dynamic-linker",
    "-dependency-file",
    "--dependency-file",
    "-L",
    "-l",
    "-I",
    "-specs",
    "--specs",
    "-wrapper",
    "-o",
    "--output",
    "-sysroot",
    "--sysroot",
    "-Map",
    "--Map",
    "--reproduce",
    "-mllvm",
    "--mllvm",
    "--chroot",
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

    validate_normalized_args(&req.normalized_args, link_mode)?;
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

fn has_unsafe_link_token_chars_or_ext(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    tok.is_empty()
        || tok.contains('/')
        || tok.contains('\\')
        || tok.contains('@')
        || tok.contains("..")
        || lower.contains(".so.")
        || lower.ends_with(".so")
        || lower.ends_with(".o")
        || lower.ends_with(".a")
        || lower.ends_with(".ld")
        || lower.ends_with(".lds")
}

fn validate_wl_subtokens(rest: &str) -> Result<(), String> {
    let mut expect_safe_val = false;
    let mut saw_any = false;
    for sub in rest.split(',') {
        saw_any = true;
        if has_unsafe_link_token_chars_or_ext(sub) {
            return Err(format!("unsafe -Wl, sub-token: {sub:?}"));
        }
        if expect_safe_val {
            if sub.starts_with('-') {
                return Err(format!(
                    "expected non-flag value after -Wl,-z/-u/--undefined, got {sub:?}"
                ));
            }
            expect_safe_val = false;
            continue;
        }
        if !sub.starts_with('-') {
            return Err(format!(
                "bare positional sub-token not allowed in -Wl,: {sub:?}"
            ));
        }
        if sub.starts_with("-B") {
            if !matches!(sub, "-Bsymbolic" | "-Bsymbolic-functions" | "-Bdynamic") {
                return Err(format!("unsafe -B sub-token in -Wl,: {sub:?}"));
            }
            continue;
        }
        if UNSAFE_WL_SUBTOKEN_PREFIXES
            .iter()
            .any(|prefix| sub.starts_with(prefix))
        {
            return Err(format!("forbidden -Wl, sub-token: {sub:?}"));
        }
        if matches!(sub, "-z" | "-u" | "--undefined") {
            expect_safe_val = true;
        }
    }
    if !saw_any || expect_safe_val {
        return Err(format!("incomplete -Wl, linker argument: {rest:?}"));
    }
    Ok(())
}

fn validate_link_arg_token(tok: &str) -> Result<(), String> {
    if !tok.starts_with('-') || has_unsafe_link_token_chars_or_ext(tok) {
        return Err(format!("unsafe link-arg token: {tok:?}"));
    }
    if UNSAFE_TOP_LEVEL_LINK_PREFIXES
        .iter()
        .any(|prefix| tok.starts_with(prefix))
    {
        return Err(format!("forbidden link-arg flag: {tok:?}"));
    }
    if let Some(wl_rest) = tok.strip_prefix("-Wl,") {
        validate_wl_subtokens(wl_rest)?;
    }
    Ok(())
}

fn validate_codegen_value(val: &str, link_mode: LinkMode) -> Result<(), String> {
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
            if key == "link-arg" {
                validate_link_arg_token(rhs)?;
            } else {
                let mut count = 0usize;
                for tok in rhs.split_ascii_whitespace() {
                    count += 1;
                    validate_link_arg_token(tok)?;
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
    let allowed = key_norm == "embed-metadata" && opt_val.is_none_or(is_bool_flag_value);
    if !allowed {
        return Err(format!("forbidden -Z flag: {val:?}"));
    }
    Ok(())
}

fn validate_l_search_path(val: &str) -> Result<(), String> {
    if val.is_empty() {
        return Err("empty -L value".to_string());
    }
    let path = if let Some((kind, p)) = val.split_once('=') {
        if !matches!(kind, "dependency" | "crate" | "native" | "all") {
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

fn validate_link_lib(val: &str) -> Result<(), String> {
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
        if !matches!(kind, "static" | "dylib") {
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

fn validate_normalized_args(args: &[String], link_mode: LinkMode) -> Result<(), String> {
    for arg in args {
        if has_forbidden_control_chars(arg) {
            return Err("argument contains forbidden NUL/CR/LF".to_string());
        }
        if arg.starts_with('@') {
            return Err(format!("response file argument '@' not allowed: {arg:?}"));
        }
    }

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
            validate_codegen_value(val, link_mode)?;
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
            validate_l_search_path(val)?;
            i += step;
            continue;
        }

        // -l
        if let Some(res) = take_short_flag_val(args, i, "-l") {
            let (val, step) = res?;
            validate_link_lib(val)?;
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

    Ok(())
}

fn validate_normalized_env(env: &[EnvVar]) -> Result<(), String> {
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
                "/__many_rusts__/emit".to_string(),
                "/__many_rusts__/src/lib.rs".to_string(),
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
            (&["-C", "link-arg=evil.c", "src/lib.rs"], LinkMode::WorkerNativeLibc),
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
            (&["/__many_rusts__/src/../../etc/passwd"], LinkMode::None),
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
            "many_rusts_auth_token",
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
                from_canonical: "/__many_rusts__/src".to_string(),
                to: "/client/src\n--evil".to_string(),
            }])
            .is_err()
        );
        assert!(
            validate_remap_overrides(&[RemapOverride {
                from_canonical: "/__many_rusts__/src=bad".to_string(),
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
                    "/__many_rusts__/src=/client/src",
                    "-L",
                    "dependency=/__many_rusts__/deps/0",
                    "--extern",
                    "bar=/__many_rusts__/deps/0/libbar.rlib",
                    "-C",
                    "metadata=1234abcd",
                    "-C",
                    "extra-filename=-1234abcd",
                    "-C",
                    "linker-plugin-lto",
                    "/__many_rusts__/src/lib.rs",
                ],
                LinkMode::None,
            ),
            // proc-macro with --out-dir /__many_rusts__/emit and safe link args
            (
                &[
                    "--crate-name",
                    "my_macro",
                    "--crate-type",
                    "proc-macro",
                    "--out-dir",
                    "/__many_rusts__/emit",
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
                    "/__many_rusts__/emit",
                    "-C",
                    "link-args=-Wl,-z,now -Wl,-Bsymbolic-functions -Wl,-Bdynamic",
                    "-l",
                    "dylib:+verbatim=libcustom.so.1",
                    "--",
                    "/__many_rusts__/src/main.rs",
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
                from_canonical: "/__many_rusts__/src".to_string(),
                to: "/client/src".to_string(),
            }],
            ..Default::default()
        };
        assert_eq!(validate_execute_shards_request(&shards_req), Ok(()));
    }
}
