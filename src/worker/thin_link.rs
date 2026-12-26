use std::collections::HashMap;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{ChildStderr, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use crate::coordinator::validate::{
    validate_canonical_ws_manifest_dir, validate_real_manifest_dir_mount_path,
};
use crate::dtlto_validate::{
    DTLTO_CANONICAL_DIR, SUPPORTED_DTLTO_TARGETS, validate_dtlto_common_backend_args,
};
use crate::proto::CANONICAL_PREFIX;
use crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER;
use crate::worker::rlib_unpack::{
    HostStagePathRoots, ResolvedSandboxFile, resolve_sandbox_arg_to_host_file,
};
use crate::worker::safe_fs;

pub const THIN_LINK_EMIT_SUBDIR: &str = "tl";
pub const THIN_LINK_DIST_FILE_NAME: &str = "dist-file.json";
pub const THIN_LINK_MANIFEST_SANDBOX_PATH: &str = "/__shardc__/tl-manifest.json";
pub const THIN_LINK_TIMEOUT_SECS: u64 = 120;
pub const THIN_LINK_SUMMARY_CACHE_SANDBOX_DIR: &str = "/__shardc__/tl-cache";
pub const DEFAULT_THIN_LINK_SUMMARY_CACHE_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
pub const THIN_LINK_SUMMARY_CACHE_SUBDIR: &str = "thin_link_summary_cache";
pub const ENV_SHARDC_THIN_LINK_BIN_S3_URI: &str = "SHARDC_THIN_LINK_BIN_S3_URI";
pub const ENV_SHARDC_THIN_LINK_BIN_SHA256: &str = "SHARDC_THIN_LINK_BIN_SHA256";
pub const ENV_SHARDC_BC_SPLIT_BIN_S3_URI: &str = "SHARDC_BC_SPLIT_BIN_S3_URI";
pub const ENV_SHARDC_BC_SPLIT_BIN_SHA256: &str = "SHARDC_BC_SPLIT_BIN_SHA256";

const MAX_THIN_LINK_STDERR_BYTES: usize = 256 * 1024;
const BASE_SYSTEM_ENTRIES: &[&str] = &["/lib", "/lib64", "/bin", "/sbin"];
const BASE_ETC_TRY_MOUNTS: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
];
const X86_64_DEFAULT_LIB_DIRS: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu",
    "/lib/x86_64-linux-gnu",
    "/usr/lib64",
    "/lib64",
    "/usr/lib",
    "/lib",
];
const AARCH64_DEFAULT_LIB_DIRS: &[&str] = &[
    "/usr/lib/aarch64-linux-gnu",
    "/lib/aarch64-linux-gnu",
    "/usr/lib64",
    "/lib64",
    "/usr/lib",
    "/lib",
];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ThinLinkInputKind {
    File,
    StartLib,
    EndLib,
    StartGroup,
    EndGroup,
    WholeArchive,
    NoWholeArchive,
    AsNeeded,
    NoAsNeeded,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ThinLinkInputEntry {
    pub kind: ThinLinkInputKind,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub canonical_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub blake3_digest: String,
}

impl ThinLinkInputEntry {
    fn marker(kind: ThinLinkInputKind) -> Self {
        Self {
            kind,
            path: String::new(),
            canonical_path: String::new(),
            blake3_digest: String::new(),
        }
    }

    fn file(path: String, blake3_digest: String) -> Self {
        Self {
            kind: ThinLinkInputKind::File,
            canonical_path: path.clone(),
            path,
            blake3_digest,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ThinLinkManifestJson {
    pub target_triple: String,
    pub is_shared: bool,
    pub is_pie: bool,
    pub export_dynamic: bool,
    pub gc_sections: bool,
    pub entry_symbol: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version_script_path: String,
    pub undefined_symbols: Vec<String>,
    pub common_args: Vec<String>,
    pub emit_dir: String,
    pub emit_canonical_dir: String,
    pub dist_file_path: String,
    pub inputs: Vec<ThinLinkInputEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThinLinkOutcome {
    Success {
        /// Canonical in-sandbox path (`/__shardc__/emit/<subdir>/dist-file.json`)
        dist_file_canonical: String,
        /// Duration of the `shardc-thin-link` invocation in milliseconds.
        duration_ms: u64,
        /// Optional `--stats` line from stderr for telemetry logging.
        stats_line: Option<String>,
    },
    /// Exit code 2 or pre-flight flag/input ineligibility — caller must fail open to `rust-lld`.
    Ineligible(String),
    /// Unexpected I/O, bwrap, timeout, or non-0/non-2 exit — caller must fail open to `rust-lld`.
    Failed(String),
}

#[derive(Clone, Copy)]
pub struct ThinLinkBwrapSpec<'a> {
    pub bwrap_bin: &'a Path,
    pub thin_link_bin: &'a Path,
    pub roots: &'a HostStagePathRoots,
    pub dtlto_host_dir: &'a Path,
    pub emit_host_dir: &'a Path,
    pub emit_subdir_name: &'a str,
    pub manifest: &'a ThinLinkManifestJson,
    pub threads: u32,
    pub timeout: Duration,
    /// Optional host-owned summary cache directory mounted RW at `/__shardc__/tl-cache`
    /// ONLY inside `shardc-thin-link`'s dedicated bwrap (never into `bwrap_rustc`).
    pub summary_cache_host_dir: Option<&'a Path>,
    /// Optional host directory containing `libLLVM.so.<major>*` mounted RO inside `bwrap`
    /// when outside forbidden mount roots.
    pub libllvm_dir: Option<&'a Path>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThinLinkCachePruneStats {
    pub total_bytes_before: u64,
    pub total_bytes_after: u64,
    pub removed_entries: usize,
    pub removed_stale_tmps: usize,
}

fn validate_emit_subdir_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("thin-link emit_subdir_name must not be empty".to_string());
    }
    if name == "." || name == ".." {
        return Err(format!("thin-link emit_subdir_name {name:?} is not allowed"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "thin-link emit_subdir_name {name:?} contains disallowed characters"
        ));
    }
    Ok(())
}

fn normalize_sandbox_path(raw_arg: &str, sandbox_cwd: &str) -> Result<String, String> {
    if raw_arg.is_empty() || raw_arg.contains('\0') || sandbox_cwd.contains('\0') {
        return Err("empty or NUL-containing sandbox path in thin-link args".to_string());
    }
    if !sandbox_cwd.starts_with('/') {
        return Err(format!(
            "sandbox_cwd must be absolute, got {sandbox_cwd:?}"
        ));
    }
    let joined = if raw_arg.starts_with('/') {
        PathBuf::from(raw_arg)
    } else {
        Path::new(sandbox_cwd).join(raw_arg)
    };
    let mut stack: Vec<String> = Vec::new();
    for comp in joined.components() {
        match comp {
            Component::RootDir => stack.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(format!(
                        "sandbox path {raw_arg:?} traverses above root"
                    ));
                }
            }
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    format!("non-UTF-8 path segment in sandbox path {raw_arg:?}")
                })?;
                stack.push(s.to_string());
            }
            Component::Prefix(_) => {
                return Err(format!("unsupported path prefix in {raw_arg:?}"));
            }
        }
    }
    if stack.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", stack.join("/")))
    }
}

fn take_next_value<'a>(
    lld_args: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, String> {
    let val = lld_args
        .get(*idx + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("missing argument for {flag}"))?;
    if val.is_empty() {
        return Err(format!("empty argument for {flag}"));
    }
    *idx += 2;
    Ok(val)
}

fn consume_flag_value<'a>(
    lld_args: &'a [String],
    idx: &mut usize,
    arg: &'a str,
    eq_prefixes: &[&str],
    two_token_flags: &[&str],
) -> Result<Option<&'a str>, String> {
    if two_token_flags.contains(&arg) {
        let val = take_next_value(lld_args, idx, arg)?;
        return Ok(Some(val));
    }
    for prefix in eq_prefixes {
        if let Some(val) = arg.strip_prefix(prefix) {
            if val.is_empty() {
                return Err(format!("empty argument for {arg:?}"));
            }
            *idx += 1;
            return Ok(Some(val));
        }
    }
    Ok(None)
}

fn target_default_lib_dirs(target_triple: &str) -> Result<&'static [&'static str], String> {
    match target_triple {
        "x86_64-unknown-linux-gnu" => Ok(X86_64_DEFAULT_LIB_DIRS),
        "aarch64-unknown-linux-gnu" => Ok(AARCH64_DEFAULT_LIB_DIRS),
        _ => Err(format!("unsupported thin-link target triple {target_triple:?}")),
    }
}

fn is_host_system_lib_dir(dir: &str) -> bool {
    dir == "/usr"
        || dir.starts_with("/usr/")
        || dir == "/lib"
        || dir.starts_with("/lib/")
        || dir == "/lib64"
        || dir.starts_with("/lib64/")
}

/// Expands small ASCII GNU `ld` library scripts (such as Ubuntu's `libgcc_s.so`
/// `GROUP ( libgcc_s.so.1 -lgcc )` or `libc.so` `GROUP ( libc.so.6 libc_nonshared.a AS_NEEDED ( ... ) )`)
/// into concrete `ThinLinkInputEntry` items using the linker's active search paths.
/// Returns `Ok(Some(entries))` if `host_path` is a supported GNU ld script, `Ok(None)` if it is
/// a normal ELF/archive/bitcode file, or `Err(reason)` if it is an unsupported script directive.
fn try_expand_gnu_ld_lib_script(
    sandbox_path: &str,
    host_path: &Path,
    static_mode: bool,
    parent_as_needed: bool,
    search_dirs: &[String],
    sysroot: Option<&str>,
    target_triple: &str,
    sandbox_cwd: &str,
    roots: &HostStagePathRoots,
    depth: usize,
) -> Result<Option<Vec<ThinLinkInputEntry>>, String> {
    if depth > 4 {
        return Err(format!("linker script recursion too deep for {sandbox_path}"));
    }
    let meta = match std::fs::metadata(host_path) {
        Ok(m) if m.is_file() && m.len() <= 8192 => m,
        _ => return Ok(None),
    };
    if meta.len() == 0 {
        return Ok(None);
    }
    let bytes = match std::fs::read(host_path) {
        Ok(b) => b,
        Err(_) => return Ok(None),
    };
    // Fast skip for ELF, GNU ar, LLVM bitcode, and binary files.
    if bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"!<arch>\n")
        || bytes.starts_with(b"!<thin>\n")
        || bytes.starts_with(b"BC\xc0\xde")
        || bytes.starts_with(b"\xde\xc0\x17\x0b")
        || bytes.contains(&0)
    {
        return Ok(None);
    }
    let Ok(raw) = std::str::from_utf8(&bytes) else {
        return Ok(None);
    };

    // Strip /* ... */ block comments and # line comments.
    let mut stripped = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            if i + 1 >= chars.len() {
                return Err(format!("unclosed comment in linker script {sandbox_path}"));
            }
            i += 2;
            stripped.push(' ');
        } else if chars[i] == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else {
            stripped.push(chars[i]);
            i += 1;
        }
    }

    // Tokenize into words, '(', ')'.
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in stripped.chars() {
        if in_quotes {
            if ch == '"' {
                in_quotes = false;
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '"' => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
                in_quotes = true;
            }
            '(' | ')' => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
                tokens.push(ch.to_string());
            }
            c if c.is_whitespace() || c == ',' || c == ';' => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    if !matches!(
        tokens.first().map(String::as_str),
        Some("GROUP" | "INPUT" | "OUTPUT_FORMAT" | "OUTPUT_ARCH")
    ) {
        return Ok(None);
    }

    let script_dir = Path::new(sandbox_path)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("/");
    let mut out = Vec::new();
    let mut t = 0usize;
    let mut saw_group = false;

    while t < tokens.len() {
        match tokens[t].as_str() {
            "OUTPUT_FORMAT" | "OUTPUT_ARCH" => {
                t += 1;
                if t >= tokens.len() || tokens[t] != "(" {
                    return Err(format!("malformed OUTPUT_FORMAT/OUTPUT_ARCH in {sandbox_path}"));
                }
                let mut parens = 0usize;
                while t < tokens.len() {
                    if tokens[t] == "(" {
                        parens += 1;
                    } else if tokens[t] == ")" {
                        parens -= 1;
                        if parens == 0 {
                            t += 1;
                            break;
                        }
                    }
                    t += 1;
                }
            }
            "GROUP" | "INPUT" => {
                saw_group = true;
                t += 1;
                if t >= tokens.len() || tokens[t] != "(" {
                    return Err(format!("malformed GROUP/INPUT in {sandbox_path}"));
                }
                t += 1;
                let mut as_needed_stack: Vec<bool> = Vec::new();
                let mut cur_as_needed = parent_as_needed;
                while t < tokens.len() {
                    let tok = tokens[t].as_str();
                    if tok == ")" {
                        t += 1;
                        if let Some(prev) = as_needed_stack.pop() {
                            if prev != cur_as_needed {
                                cur_as_needed = prev;
                                let kind = if cur_as_needed {
                                    ThinLinkInputKind::AsNeeded
                                } else {
                                    ThinLinkInputKind::NoAsNeeded
                                };
                                out.push(ThinLinkInputEntry::marker(kind));
                            }
                        } else {
                            break;
                        }
                        continue;
                    }
                    if tok == "AS_NEEDED" {
                        t += 1;
                        if t >= tokens.len() || tokens[t] != "(" {
                            return Err(format!("malformed AS_NEEDED in {sandbox_path}"));
                        }
                        t += 1;
                        as_needed_stack.push(cur_as_needed);
                        if !cur_as_needed {
                            cur_as_needed = true;
                            out.push(ThinLinkInputEntry::marker(ThinLinkInputKind::AsNeeded));
                        }
                        continue;
                    }
                    t += 1;
                    if let Some(lib_name) = tok.strip_prefix("-l") {
                        let resolved = resolve_library_flag_entries(
                            lib_name,
                            static_mode,
                            cur_as_needed,
                            search_dirs,
                            sysroot,
                            target_triple,
                            sandbox_cwd,
                            roots,
                            depth + 1,
                        )?;
                        out.extend(resolved);
                    } else if let Some(sysroot_rel) = tok
                        .strip_prefix('=')
                        .or_else(|| tok.strip_prefix("$SYSROOT"))
                    {
                        let joined = match sysroot {
                            Some(sr) if !sr.is_empty() && sr != "/" => {
                                format!("{}/{}", sr.trim_end_matches('/'), sysroot_rel.trim_start_matches('/'))
                            }
                            _ => {
                                if sysroot_rel.starts_with('/') {
                                    sysroot_rel.to_string()
                                } else {
                                    format!("/{sysroot_rel}")
                                }
                            }
                        };
                        let norm = normalize_sandbox_path(&joined, "/")?;
                        let sub = expand_script_if_present(
                            &norm,
                            static_mode,
                            cur_as_needed,
                            search_dirs,
                            sysroot,
                            target_triple,
                            sandbox_cwd,
                            roots,
                            depth + 1,
                        )?;
                        if let Some(expanded) = sub {
                            out.extend(expanded);
                        } else {
                            out.push(ThinLinkInputEntry::file(norm, String::new()));
                        }
                    } else if tok.starts_with('/') {
                        let joined = match sysroot {
                            Some(sr)
                                if !sr.is_empty()
                                    && sr != "/"
                                    && (sandbox_path == sr
                                        || sandbox_path.starts_with(&format!("{sr}/"))) =>
                            {
                                format!("{}/{}", sr.trim_end_matches('/'), tok.trim_start_matches('/'))
                            }
                            _ => tok.to_string(),
                        };
                        let norm = normalize_sandbox_path(&joined, "/")?;
                        let sub = expand_script_if_present(
                            &norm,
                            static_mode,
                            cur_as_needed,
                            search_dirs,
                            sysroot,
                            target_triple,
                            sandbox_cwd,
                            roots,
                            depth + 1,
                        )?;
                        if let Some(expanded) = sub {
                            out.extend(expanded);
                        } else {
                            out.push(ThinLinkInputEntry::file(norm, String::new()));
                        }
                    } else if !tok.contains('/') && !tok.contains('\\') && tok != "." && tok != ".." {
                        // Relative filename (e.g. `libgcc_s.so.1` in Ubuntu's `libgcc_s.so`):
                        // search script_dir first, then search_dirs + target default dirs.
                        let mut dirs_with_script = Vec::with_capacity(search_dirs.len() + 1);
                        dirs_with_script.push(script_dir.to_string());
                        dirs_with_script.extend(search_dirs.iter().cloned());
                        let lit = format!(":{tok}");
                        let resolved = resolve_library_flag_entries(
                            &lit,
                            static_mode,
                            cur_as_needed,
                            &dirs_with_script,
                            sysroot,
                            target_triple,
                            sandbox_cwd,
                            roots,
                            depth + 1,
                        )?;
                        out.extend(resolved);
                    } else {
                        return Err(format!(
                            "unsupported token {tok:?} inside linker script {sandbox_path}"
                        ));
                    }
                }
            }
            other => {
                return Err(format!(
                    "unsupported directive {other:?} in linker script {sandbox_path}"
                ));
            }
        }
    }

    if saw_group {
        Ok(Some(out))
    } else {
        Ok(None)
    }
}

fn expand_script_if_present(
    sandbox_path: &str,
    static_mode: bool,
    parent_as_needed: bool,
    search_dirs: &[String],
    sysroot: Option<&str>,
    target_triple: &str,
    sandbox_cwd: &str,
    roots: &HostStagePathRoots,
    depth: usize,
) -> Result<Option<Vec<ThinLinkInputEntry>>, String> {
    if is_host_system_lib_dir(sandbox_path) {
        let host_p = Path::new(sandbox_path);
        if host_p.is_file() {
            return try_expand_gnu_ld_lib_script(
                sandbox_path,
                host_p,
                static_mode,
                parent_as_needed,
                search_dirs,
                sysroot,
                target_triple,
                sandbox_cwd,
                roots,
                depth,
            );
        }
        return Ok(None);
    }
    if let Ok(resolved) = resolve_sandbox_arg_to_host_file(sandbox_path, sandbox_cwd, roots) {
        let host_opt = match resolved {
            ResolvedSandboxFile::ReadOnly { host_path, .. } => {
                host_path.is_file().then_some(host_path)
            }
            ResolvedSandboxFile::Writable { root_dir, rel_path } => {
                if safe_fs::open_confined_regular_file(&root_dir, &rel_path).is_ok() {
                    Some(root_dir.join(rel_path))
                } else {
                    None
                }
            }
        };
        if let Some(host_p) = host_opt {
            return try_expand_gnu_ld_lib_script(
                sandbox_path,
                &host_p,
                static_mode,
                parent_as_needed,
                search_dirs,
                sysroot,
                target_triple,
                sandbox_cwd,
                roots,
                depth,
            );
        }
    }
    Ok(None)
}

fn resolve_library_flag_entries(
    lib_spec: &str,
    static_mode: bool,
    parent_as_needed: bool,
    search_dirs: &[String],
    sysroot: Option<&str>,
    target_triple: &str,
    sandbox_cwd: &str,
    roots: &HostStagePathRoots,
    depth: usize,
) -> Result<Vec<ThinLinkInputEntry>, String> {
    if lib_spec.is_empty() || lib_spec.contains('\0') {
        return Err("empty or NUL-containing -l library name".to_string());
    }
    if lib_spec.contains('/') || lib_spec.contains('\\') || lib_spec == "." || lib_spec == ".." {
        return Err(format!("invalid -l{lib_spec} library specification"));
    }
    let candidate_names: Vec<String> = if let Some(literal) = lib_spec.strip_prefix(':') {
        if literal.is_empty() || literal == "." || literal == ".." {
            return Err(format!("invalid literal -l:{literal} specification"));
        }
        vec![literal.to_string()]
    } else if static_mode {
        vec![format!("lib{lib_spec}.a")]
    } else {
        vec![format!("lib{lib_spec}.so"), format!("lib{lib_spec}.a")]
    };

    let default_dirs = target_default_lib_dirs(target_triple)?;
    let all_dirs = search_dirs
        .iter()
        .map(String::as_str)
        .chain(default_dirs.iter().copied());

    for dir in all_dirs {
        for filename in &candidate_names {
            let cand = if dir == "/" {
                format!("/{filename}")
            } else {
                format!("{dir}/{filename}")
            };
            if is_host_system_lib_dir(dir) {
                let host_p = Path::new(&cand);
                if host_p.is_file() {
                    if let Some(expanded) = try_expand_gnu_ld_lib_script(
                        &cand,
                        host_p,
                        static_mode,
                        parent_as_needed,
                        search_dirs,
                        sysroot,
                        target_triple,
                        sandbox_cwd,
                        roots,
                        depth,
                    )? {
                        return Ok(expanded);
                    }
                    return Ok(vec![ThinLinkInputEntry::file(cand, String::new())]);
                }
            } else if let Ok(resolved) = resolve_sandbox_arg_to_host_file(&cand, sandbox_cwd, roots) {
                let host_opt = match resolved {
                    ResolvedSandboxFile::ReadOnly { host_path, .. } => {
                        host_path.is_file().then_some(host_path)
                    }
                    ResolvedSandboxFile::Writable { root_dir, rel_path } => {
                        if safe_fs::open_confined_regular_file(&root_dir, &rel_path).is_ok() {
                            Some(root_dir.join(rel_path))
                        } else {
                            None
                        }
                    }
                };
                if let Some(host_p) = host_opt {
                    if let Some(expanded) = try_expand_gnu_ld_lib_script(
                        &cand,
                        &host_p,
                        static_mode,
                        parent_as_needed,
                        search_dirs,
                        sysroot,
                        target_triple,
                        sandbox_cwd,
                        roots,
                        depth,
                    )? {
                        return Ok(expanded);
                    }
                    return Ok(vec![ThinLinkInputEntry::file(cand, String::new())]);
                }
            }
        }
    }

    Err(format!(
        "could not resolve -l{lib_spec} in thin-link search paths (static_mode={static_mode}, search_dirs={search_dirs:?})"
    ))
}

fn handle_plugin_opt(
    val: &str,
    opt_level: &mut String,
    mcpu: &mut Option<String>,
    mattr: &mut Option<String>,
) -> Result<(), String> {
    match val {
        "O0" | "O1" | "O2" | "O3" => {
            *opt_level = format!("-{val}");
            Ok(())
        }
        _ => {
            if let Some(cpu) = val.strip_prefix("mcpu=") {
                if cpu.is_empty() {
                    return Err("empty plugin-opt mcpu value".to_string());
                }
                *mcpu = Some(cpu.to_string());
                Ok(())
            } else if let Some(attr) = val.strip_prefix("-mattr=") {
                if attr.is_empty() {
                    return Err("empty plugin-opt -mattr value".to_string());
                }
                *mattr = Some(attr.to_string());
                Ok(())
            } else if val.starts_with("thinlto")
                || val.starts_with("jobs=")
                || val.starts_with("lto-partitions=")
                || val.starts_with("cache-dir=")
                || val.starts_with("cache-policy=")
                || val.starts_with("dwo_dir=")
                || val == "lto-wrapper"
                || val.ends_with("/lto-wrapper")
                || val.starts_with("-fresolution=")
                || val.starts_with("-pass-through=")
            {
                Ok(())
            } else {
                // Reject sample-profile, cs-profile, and any unknown plugin-opt cleanly.
                Err(format!("unsupported plugin-opt value {val:?}"))
            }
        }
    }
}

fn is_valid_emulation_for_target(emul: &str, target_triple: &str) -> bool {
    matches!(
        (target_triple, emul),
        ("x86_64-unknown-linux-gnu", "elf_x86_64")
            | ("aarch64-unknown-linux-gnu", "elf_aarch64")
    )
}

/// Parses Linux ELF `lld` arguments into a validated `ThinLinkManifestJson` matching
/// `tools/shardc-thin-link/manifest.cpp` and `validate_dtlto_common_backend_args`.
pub fn build_thin_link_manifest(
    lld_args: &[String],
    sandbox_cwd: &str,
    target_triple: &str,
    emit_subdir_name: &str,
    roots: &HostStagePathRoots,
    staged_bc_digests: &HashMap<String, (String, u64)>,
) -> Result<ThinLinkManifestJson, String> {
    validate_emit_subdir_name(emit_subdir_name)?;
    if !SUPPORTED_DTLTO_TARGETS.contains(&target_triple) {
        return Err(format!("unsupported thin-link target triple {target_triple:?}"));
    }
    if sandbox_cwd.contains('\0') || !sandbox_cwd.starts_with('/') {
        return Err(format!(
            "sandbox_cwd must be absolute and NUL-free, got {sandbox_cwd:?}"
        ));
    }

    let mut is_shared = false;
    let mut is_pie = false;
    let mut explicit_no_pie = false;
    let mut export_dynamic = false;
    let mut gc_sections = false;
    let mut entry_symbol = "_start".to_string();
    let mut version_script_path = String::new();
    let mut undefined_symbols: Vec<String> = Vec::new();
    let mut search_dirs: Vec<String> = Vec::new();
    let mut sysroot: Option<String> = None;
    let mut static_mode = false;
    let mut as_needed = false;
    let mut whole_archive = false;
    let mut state_stack: Vec<(bool, bool, bool)> = Vec::new();
    let mut opt_level = "-O2".to_string();
    let mut mcpu: Option<String> = None;
    let mut mattr: Option<String> = None;
    let mut has_bitcode_input = false;
    let mut inputs: Vec<ThinLinkInputEntry> = Vec::new();

    let dtlto_dir_prefix = format!("{DTLTO_CANONICAL_DIR}/");

    // Pre-collect --sysroot first, then all -L / --library-path flags (expanding -L=<dir>
    // against sysroot), matching GNU ld and lld/ELF global search-path semantics.
    {
        let mut p = 0usize;
        while p < lld_args.len() {
            let a = lld_args[p].as_str();
            if let Some(raw_sr) = consume_flag_value(
                lld_args,
                &mut p,
                a,
                &["--sysroot="],
                &["--sysroot"],
            )? {
                sysroot = Some(normalize_sandbox_path(raw_sr, sandbox_cwd)?);
                continue;
            }
            p += 1;
        }
        let mut p = 0usize;
        while p < lld_args.len() {
            let a = lld_args[p].as_str();
            if let Some(raw_dir) = consume_flag_value(
                lld_args,
                &mut p,
                a,
                &["--library-path=", "-library-path=", "-L"],
                &["-L", "--library-path", "-library-path"],
            )? {
                let expanded_dir = if let Some(sr_rel) = raw_dir.strip_prefix('=') {
                    match sysroot.as_deref() {
                        Some(sr) if !sr.is_empty() && sr != "/" => {
                            format!("{}/{}", sr.trim_end_matches('/'), sr_rel.trim_start_matches('/'))
                        }
                        _ => sr_rel.to_string(),
                    }
                } else {
                    raw_dir.to_string()
                };
                let norm_dir = normalize_sandbox_path(&expanded_dir, sandbox_cwd)?;
                if !search_dirs.contains(&norm_dir) {
                    search_dirs.push(norm_dir);
                }
                continue;
            }
            p += 1;
        }
    }

    let mut idx = 0usize;
    while idx < lld_args.len() {
        let arg = lld_args[idx].as_str();
        if arg.starts_with('@') {
            return Err(format!("unexpanded response file in lld_args: {arg:?}"));
        }

        // Grouping / archive / DSO state flags.
        match arg {
            "--start-lib" | "-start-lib" => {
                inputs.push(ThinLinkInputEntry::marker(ThinLinkInputKind::StartLib));
                idx += 1;
                continue;
            }
            "--end-lib" | "-end-lib" => {
                inputs.push(ThinLinkInputEntry::marker(ThinLinkInputKind::EndLib));
                idx += 1;
                continue;
            }
            "--start-group" | "-start-group" | "-(" => {
                inputs.push(ThinLinkInputEntry::marker(ThinLinkInputKind::StartGroup));
                idx += 1;
                continue;
            }
            "--end-group" | "-end-group" | "-)" => {
                inputs.push(ThinLinkInputEntry::marker(ThinLinkInputKind::EndGroup));
                idx += 1;
                continue;
            }
            "--whole-archive" | "-whole-archive" => {
                whole_archive = true;
                inputs.push(ThinLinkInputEntry::marker(ThinLinkInputKind::WholeArchive));
                idx += 1;
                continue;
            }
            "--no-whole-archive" | "-no-whole-archive" => {
                whole_archive = false;
                inputs.push(ThinLinkInputEntry::marker(ThinLinkInputKind::NoWholeArchive));
                idx += 1;
                continue;
            }
            "--as-needed" | "-as-needed" => {
                as_needed = true;
                inputs.push(ThinLinkInputEntry::marker(ThinLinkInputKind::AsNeeded));
                idx += 1;
                continue;
            }
            "--no-as-needed" | "-no-as-needed" => {
                as_needed = false;
                inputs.push(ThinLinkInputEntry::marker(ThinLinkInputKind::NoAsNeeded));
                idx += 1;
                continue;
            }
            "-Bstatic" | "-static" | "-dn" | "-non_shared" => {
                static_mode = true;
                idx += 1;
                continue;
            }
            "-Bdynamic" | "-dy" | "-call_shared" => {
                static_mode = false;
                idx += 1;
                continue;
            }
            "--push-state" | "-push-state" => {
                state_stack.push((as_needed, static_mode, whole_archive));
                idx += 1;
                continue;
            }
            "--pop-state" | "-pop-state" => {
                let Some((prev_as_needed, prev_static_mode, prev_whole_archive)) =
                    state_stack.pop()
                else {
                    return Err("unbalanced --pop-state in lld_args".to_string());
                };
                if prev_as_needed != as_needed {
                    as_needed = prev_as_needed;
                    let kind = if as_needed {
                        ThinLinkInputKind::AsNeeded
                    } else {
                        ThinLinkInputKind::NoAsNeeded
                    };
                    inputs.push(ThinLinkInputEntry::marker(kind));
                }
                if prev_whole_archive != whole_archive {
                    whole_archive = prev_whole_archive;
                    let kind = if whole_archive {
                        ThinLinkInputKind::WholeArchive
                    } else {
                        ThinLinkInputKind::NoWholeArchive
                    };
                    inputs.push(ThinLinkInputEntry::marker(kind));
                }
                static_mode = prev_static_mode;
                idx += 1;
                continue;
            }
            _ => {}
        }

        // Mode & symbol flags.
        match arg {
            "-pie" | "--pie" => {
                is_pie = true;
                explicit_no_pie = false;
                idx += 1;
                continue;
            }
            "-no-pie" | "--no-pie" => {
                is_pie = false;
                explicit_no_pie = true;
                idx += 1;
                continue;
            }
            "-shared" | "--shared" | "-Bshareable" => {
                is_shared = true;
                idx += 1;
                continue;
            }
            "--export-dynamic" | "-export-dynamic" | "-E" => {
                export_dynamic = true;
                idx += 1;
                continue;
            }
            "--no-export-dynamic" | "-no-export-dynamic" => {
                export_dynamic = false;
                idx += 1;
                continue;
            }
            "--gc-sections" | "-gc-sections" => {
                gc_sections = true;
                idx += 1;
                continue;
            }
            "--no-gc-sections" | "-no-gc-sections" => {
                gc_sections = false;
                idx += 1;
                continue;
            }
            _ => {}
        }

        if let Some(sym) = consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &["--entry=", "-entry=", "-e"],
            &["-e", "--entry", "-entry"],
        )? {
            entry_symbol = sym.to_string();
            continue;
        }
        if let Some(sym) = consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &["--undefined=", "-undefined=", "-u"],
            &["-u", "--undefined", "-undefined"],
        )? {
            undefined_symbols.push(sym.to_string());
            continue;
        }
        if let Some(raw_path) = consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &["--version-script=", "-version-script="],
            &["--version-script", "-version-script"],
        )? {
            if !version_script_path.is_empty() {
                return Err("multiple --version-script flags are not supported".to_string());
            }
            let norm = normalize_sandbox_path(raw_path, sandbox_cwd)?;
            if norm == "/" {
                return Err("invalid root path for --version-script".to_string());
            }
            version_script_path = norm;
            continue;
        }

        // LTO / codegen flags (checked before -l so -lto-* never collides with -l<name>).
        match arg {
            "-lto-O0" | "--lto-O0" => {
                opt_level = "-O0".to_string();
                idx += 1;
                continue;
            }
            "-lto-O1" | "--lto-O1" => {
                opt_level = "-O1".to_string();
                idx += 1;
                continue;
            }
            "-lto-O2" | "--lto-O2" => {
                opt_level = "-O2".to_string();
                idx += 1;
                continue;
            }
            "-lto-O3" | "--lto-O3" => {
                opt_level = "-O3".to_string();
                idx += 1;
                continue;
            }
            "-lto-emit-asm" | "--lto-emit-asm" | "-whole-program-visibility"
            | "--whole-program-visibility" => {
                return Err(format!("unsupported LTO flag {arg:?}"));
            }
            _ => {}
        }
        if let Some(next) = consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &["--mllvm=", "-mllvm="],
            &["-mllvm", "--mllvm"],
        )? {
            if next == "-no-pgo-warn-mismatch" {
                // Accepted; synthesized into common_args unconditionally.
            } else if let Some(cpu) = next.strip_prefix("-mcpu=") {
                if cpu.is_empty() {
                    return Err("empty -mllvm -mcpu= value".to_string());
                }
                mcpu = Some(cpu.to_string());
            } else if let Some(attr) = next.strip_prefix("-mattr=") {
                if attr.is_empty() {
                    return Err("empty -mllvm -mattr= value".to_string());
                }
                mattr = Some(attr.to_string());
            } else {
                return Err(format!("unsupported -mllvm argument {next:?}"));
            }
            continue;
        }

        if let Some(plugin_path) = consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &["--plugin=", "-plugin="],
            &["--plugin", "-plugin"],
        )? {
            let file_name = Path::new(plugin_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if file_name == "liblto_plugin.so"
                || file_name.starts_with("liblto_plugin.so.")
                || file_name == "LLVMgold.so"
            {
                continue;
            }
            return Err(format!("unsupported linker plugin {plugin_path:?}"));
        }

        if let Some(plugin_val) = consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &["--plugin-opt=", "-plugin-opt="],
            &["--plugin-opt", "-plugin-opt"],
        )? {
            handle_plugin_opt(plugin_val, &mut opt_level, &mut mcpu, &mut mattr)?;
            continue;
        }

        if matches!(
            arg,
            "--thinlto-jobs"
                | "-thinlto-jobs"
                | "--thinlto-cache-dir"
                | "-thinlto-cache-dir"
                | "--thinlto-cache-policy"
                | "-thinlto-cache-policy"
        ) {
            let _ = take_next_value(lld_args, &mut idx, arg)?;
            continue;
        }
        if ((arg.starts_with("--thinlto-") || arg.starts_with("-thinlto-"))
            && (arg.contains('=')
                || matches!(
                    arg,
                    "--thinlto-index-only"
                        | "-thinlto-index-only"
                        | "--thinlto-emit-imports-files"
                        | "-thinlto-emit-imports-files"
                        | "--thinlto-emit-index-files"
                        | "-thinlto-emit-index-files"
                )))
            || arg.starts_with("--lto-partitions=")
            || arg.starts_with("-lto-partitions=")
        {
            idx += 1;
            continue;
        }
        if arg.starts_with("--thinlto-")
            || arg.starts_with("-thinlto-")
            || arg.starts_with("--lto-")
            || arg.starts_with("-lto-")
        {
            return Err(format!("unsupported LTO flag {arg:?}"));
        }

        // Library search flags (already pre-collected into search_dirs above).
        if consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &["--library-path=", "-library-path=", "-L"],
            &["-L", "--library-path", "-library-path"],
        )?
        .is_some()
        {
            continue;
        }
        if let Some(lib_spec) = consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &["--library=", "-library=", "-l"],
            &["-l", "--library", "-library"],
        )? {
            let resolved_entries = resolve_library_flag_entries(
                lib_spec,
                static_mode,
                as_needed,
                &search_dirs,
                sysroot.as_deref(),
                target_triple,
                sandbox_cwd,
                roots,
                0,
            )?;
            inputs.extend(resolved_entries);
            continue;
        }

        // Benign ELF link-only flags (ignored).
        if matches!(
            arg,
            "-O0"
                | "-O1"
                | "-O2"
                | "-O3"
                | "-m64"
                | "--eh-frame-hdr"
                | "-eh-frame-hdr"
                | "--no-eh-frame-hdr"
                | "-no-eh-frame-hdr"
                | "--build-id"
                | "-build-id"
                | "--no-undefined"
                | "--allow-shlib-undefined"
                | "--no-allow-shlib-undefined"
                | "--undefined-version"
                | "-undefined-version"
                | "--no-undefined-version"
                | "-no-undefined-version"
                | "--no-add-needed"
                | "--no-copy-dt-needed-entries"
                | "--sort-common"
                | "--demangle"
                | "--no-demangle"
                | "--fatal-warnings"
                | "--no-fatal-warnings"
                | "--color-diagnostics"
                | "-s"
                | "--strip-all"
                | "-S"
                | "--strip-debug"
                | "--gdb-index"
                | "--rosegment"
                | "--no-rosegment"
                | "--fix-cortex-a53-843419"
                | "--disable-new-dtags"
                | "--enable-new-dtags"
                | "--discard-all"
                | "--discard-locals"
                | "-x"
                | "-X"
                | "--no-ld-generated-unwind-info"
                | "--no-threads"
                | "-no-threads"
                | "--relax"
                | "--no-relax"
                | "-v"
                | "--version"
        ) {
            idx += 1;
            continue;
        }

        if arg.starts_with("--build-id=")
            || arg.starts_with("-build-id=")
            || arg.starts_with("--hash-style=")
            || arg.starts_with("-hash-style=")
            || arg.starts_with("--color-diagnostics=")
            || arg.starts_with("--pack-dyn-relocs=")
            || arg.starts_with("--icf=")
            || arg.starts_with("--threads=")
            || arg.starts_with("-threads=")
            || arg.starts_with("--thread-count=")
            || arg.starts_with("-thread-count=")
            || arg.starts_with("--dependency-file=")
            || arg.starts_with("--sysroot=")
            || arg.starts_with("--compress-debug-sections=")
        {
            idx += 1;
            continue;
        }

        if let Some(emul) = consume_flag_value(lld_args, &mut idx, arg, &["-m"], &["-m"])? {
            if !is_valid_emulation_for_target(emul, target_triple) {
                return Err(format!(
                    "unsupported ELF emulation {emul:?} for target {target_triple}"
                ));
            }
            continue;
        }

        if consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &["--output=", "-output=", "-o"],
            &["-o", "--output"],
        )?
        .is_some()
        {
            continue;
        }
        if let Some(z_val) = consume_flag_value(lld_args, &mut idx, arg, &["-z"], &["-z"])? {
            if matches!(z_val, "muldefs" | "nostart-stop-gc") {
                return Err(format!("unsupported -z {z_val} flag"));
            }
            continue;
        }
        if consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &["--rpath=", "-rpath=", "--rpath-link=", "-rpath-link=", "-R"],
            &["-rpath", "--rpath", "-rpath-link", "--rpath-link", "-R"],
        )?
        .is_some()
        {
            continue;
        }
        if consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &["--soname=", "-soname="],
            &["-soname", "--soname", "-h"],
        )?
        .is_some()
        {
            continue;
        }
        if consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &["--dynamic-linker=", "-dynamic-linker="],
            &["--dynamic-linker", "-dynamic-linker", "-I"],
        )?
        .is_some()
        {
            continue;
        }
        if consume_flag_value(
            lld_args,
            &mut idx,
            arg,
            &[],
            &[
                "--threads",
                "-threads",
                "--thread-count",
                "-thread-count",
                "--dependency-file",
                "-dependency-file",
                "--sysroot",
                "--hash-style",
                "-hash-style",
                "--compress-debug-sections",
            ],
        )?
        .is_some()
        {
            continue;
        }

        if arg.starts_with('-') {
            return Err(format!("unsupported linker flag in lld_args: {arg:?}"));
        }

        // Positional file path.
        let norm = normalize_sandbox_path(arg, sandbox_cwd)?;
        if norm == "/" {
            return Err("invalid root path as linker input".to_string());
        }
        let blake3_digest = if let Some(rel) = norm.strip_prefix(&dtlto_dir_prefix) {
            if rel.is_empty() {
                return Err(format!("invalid staged DTLTO input path {norm:?}"));
            }
            if !rel.contains('/') {
                if rel.ends_with(".bc") {
                    has_bitcode_input = true;
                    staged_bc_digests
                        .get(rel)
                        .map(|(digest, _)| digest.clone())
                        .unwrap_or_default()
                } else {
                    String::new()
                }
            } else if rel
                .strip_prefix("native/")
                .is_some_and(|n| !n.is_empty() && !n.contains('/'))
            {
                String::new()
            } else {
                return Err(format!("invalid staged DTLTO input path {norm:?}"));
            }
        } else {
            String::new()
        };
        if let Some(expanded) = expand_script_if_present(
            &norm,
            static_mode,
            as_needed,
            &search_dirs,
            sysroot.as_deref(),
            target_triple,
            sandbox_cwd,
            roots,
            0,
        )? {
            inputs.extend(expanded);
        } else {
            inputs.push(ThinLinkInputEntry::file(norm, blake3_digest));
        }
        idx += 1;
    }

    if !has_bitcode_input {
        return Err("no staged bitcode inputs in lld_args".to_string());
    }
    if is_shared {
        is_pie = false;
    }

    let mut common_args = vec![
        DTLTO_REMOTE_COMPILER_MARKER.to_string(),
        "-c".to_string(),
        format!("--target={target_triple}"),
        opt_level,
    ];
    if is_shared {
        common_args.push("-fPIC".to_string());
    } else if is_pie {
        common_args.push("-fPIE".to_string());
    }
    let _ = explicit_no_pie;
    if let Some(cpu) = mcpu {
        if target_triple.starts_with("x86_64-") {
            common_args.push(format!("-march={cpu}"));
        } else {
            common_args.push(format!("-mcpu={cpu}"));
        }
    }
    if let Some(attr) = mattr {
        return Err(format!(
            "unsupported -mattr={attr} for clang DTLTO backend; failing open to rust-lld"
        ));
    }
    common_args.push("-mllvm".to_string());
    common_args.push("-no-pgo-warn-mismatch".to_string());

    validate_dtlto_common_backend_args(&common_args[2..], target_triple)?;

    let emit_dir = format!("{CANONICAL_PREFIX}/emit/{emit_subdir_name}");
    let emit_canonical_dir = emit_dir.clone();
    let dist_file_path = format!("{emit_dir}/{THIN_LINK_DIST_FILE_NAME}");

    Ok(ThinLinkManifestJson {
        target_triple: target_triple.to_string(),
        is_shared,
        is_pie,
        export_dynamic,
        gc_sections,
        entry_symbol,
        version_script_path,
        undefined_symbols,
        common_args,
        emit_dir,
        emit_canonical_dir,
        dist_file_path,
        inputs,
    })
}

fn path_to_utf8_string(path: &Path, label: &str) -> Result<String, String> {
    path.to_str()
        .map(str::to_string)
        .ok_or_else(|| format!("{label} contains non-UTF-8 path: {}", path.display()))
}

fn is_forbidden_mount_root(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/" | "/tmp" | "/var" | "/home" | "/opt" | "/usr" | "/etc" | "/run")
    ) || path.as_os_str().is_empty()
}

fn path_overlaps_any<'a>(candidate: &Path, existing: &'a [PathBuf]) -> Option<&'a Path> {
    existing
        .iter()
        .find(|root| candidate.starts_with(root) || root.starts_with(candidate))
        .map(PathBuf::as_path)
}

fn maybe_mount_ro_dir(
    args: &mut Vec<String>,
    mounted_ro: &mut Vec<PathBuf>,
    dir: &Path,
) -> Result<(), String> {
    if dir == Path::new("/") || dir.as_os_str().is_empty() {
        return Ok(());
    }
    if mounted_ro.iter().any(|root| dir.starts_with(root)) {
        return Ok(());
    }
    if !dir.is_dir() {
        return Err(format!(
            "expected directory for RO bwrap mount: {}",
            dir.display()
        ));
    }
    let dir_str = path_to_utf8_string(dir, "RO mount dir")?;
    args.push("--ro-bind".to_string());
    args.push(dir_str.clone());
    args.push(dir_str);
    mounted_ro.push(dir.to_path_buf());
    Ok(())
}

fn append_base_system_ro_mounts(args: &mut Vec<String>) -> Result<Vec<PathBuf>, String> {
    args.push("--ro-bind".to_string());
    args.push("/usr".to_string());
    args.push("/usr".to_string());

    let mut mounted = vec![PathBuf::from("/usr")];
    for path_str in BASE_SYSTEM_ENTRIES {
        let p = Path::new(path_str);
        match std::fs::symlink_metadata(p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let target = std::fs::read_link(p)
                        .map_err(|e| format!("failed reading symlink target for {path_str}: {e}"))?;
                    let target_str = path_to_utf8_string(&target, path_str)?;
                    args.push("--symlink".to_string());
                    args.push(target_str);
                    args.push((*path_str).to_string());
                    mounted.push(p.to_path_buf());
                } else if meta.is_dir() {
                    args.push("--ro-bind".to_string());
                    args.push((*path_str).to_string());
                    args.push((*path_str).to_string());
                    mounted.push(p.to_path_buf());
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(format!("failed inspecting {path_str}: {e}")),
        }
    }

    for path_str in BASE_ETC_TRY_MOUNTS {
        args.push("--ro-bind-try".to_string());
        args.push((*path_str).to_string());
        args.push((*path_str).to_string());
    }

    Ok(mounted)
}

/// Builds the dedicated isolated `bwrap` argv for `shardc-thin-link`, mounting all
/// link-input roots read-only and mounting ONLY `/__shardc__/emit/<subdir>` read-write.
pub fn build_thin_link_bwrap_args(
    spec: &ThinLinkBwrapSpec<'_>,
    manifest_host_path: &Path,
) -> Result<Vec<String>, String> {
    validate_emit_subdir_name(spec.emit_subdir_name)?;

    let canon_thin_link = std::fs::canonicalize(spec.thin_link_bin).map_err(|e| {
        format!(
            "failed to canonicalize thin_link_bin {}: {e}",
            spec.thin_link_bin.display()
        )
    })?;
    if !canon_thin_link.is_file() {
        return Err(format!(
            "thin_link_bin {} is not a regular file",
            canon_thin_link.display()
        ));
    }
    let canon_thin_link_str = path_to_utf8_string(&canon_thin_link, "thin_link_bin")?;

    let mut args = vec![
        "--unshare-all".to_string(),
        "--die-with-parent".to_string(),
        "--new-session".to_string(),
        "--clearenv".to_string(),
        "--cap-drop".to_string(),
        "ALL".to_string(),
        "--hostname".to_string(),
        "shardc".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
        "--size".to_string(),
        "67108864".to_string(),
        "--tmpfs".to_string(),
        "/tmp".to_string(),
    ];

    let mut mounted_ro = append_base_system_ro_mounts(&mut args)?;

    args.push("--dir".to_string());
    args.push(CANONICAL_PREFIX.to_string());

    maybe_mount_ro_dir(&mut args, &mut mounted_ro, &spec.roots.rustc_sysroot)?;

    // Mount parent dir and sibling ../lib / ../lib64 RO when outside forbidden roots
    // so $ORIGIN/../lib RPATH resolves libLLVM cleanly, then RO-bind canonicalized binary itself.
    if let Some(parent) = canon_thin_link.parent()
        && !is_forbidden_mount_root(parent)
    {
        maybe_mount_ro_dir(&mut args, &mut mounted_ro, parent)?;
        if let Some(prefix) = parent.parent()
            && !is_forbidden_mount_root(prefix)
        {
            for lib_sub in ["lib", "lib64"] {
                let lib_dir = prefix.join(lib_sub);
                if lib_dir.is_dir() {
                    maybe_mount_ro_dir(&mut args, &mut mounted_ro, &lib_dir)?;
                }
            }
        }
    }
    if let Some(lib_dir) = spec.libllvm_dir
        && !is_forbidden_mount_root(lib_dir)
    {
        let canon = std::fs::canonicalize(lib_dir).unwrap_or_else(|_| lib_dir.to_path_buf());
        if !is_forbidden_mount_root(&canon) && canon.is_dir() {
            maybe_mount_ro_dir(&mut args, &mut mounted_ro, &canon)?;
        }
    }
    args.push("--ro-bind".to_string());
    args.push(canon_thin_link_str.clone());
    args.push(canon_thin_link_str.clone());

    for sub in ["sysroot", "deps", "native", "src", "out", "tmp"] {
        let host_sub = spec.roots.job_dir.join(sub);
        if host_sub.is_dir() {
            args.push("--ro-bind".to_string());
            args.push(path_to_utf8_string(&host_sub, sub)?);
            args.push(format!("{CANONICAL_PREFIX}/{sub}"));
        }
    }

    if spec.roots.real_manifest_dir_mount.is_some() && spec.roots.canonical_ws_rel_dir.is_some() {
        return Err(
            "real_manifest_dir_mount and canonical_ws_rel_dir cannot both be set".to_string(),
        );
    }

    if let Some(ws_rel) = spec.roots.canonical_ws_rel_dir.as_deref() {
        let ws_dest = if ws_rel.is_empty() {
            format!("{CANONICAL_PREFIX}/ws")
        } else {
            format!("{CANONICAL_PREFIX}/ws/{ws_rel}")
        };
        validate_canonical_ws_manifest_dir(&ws_dest)
            .map_err(|e| format!("invalid canonical_ws_rel_dir: {e}"))?;
        let host_src = spec.roots.job_dir.join("src");
        if host_src.is_dir() {
            if !ws_rel.is_empty() {
                args.push("--dir".to_string());
                args.push(format!("{CANONICAL_PREFIX}/ws"));
            }
            args.push("--ro-bind".to_string());
            args.push(path_to_utf8_string(&host_src, "ws src")?);
            args.push(ws_dest);
        }
    }

    if let Some(mount_path_str) = spec.roots.real_manifest_dir_mount.as_deref() {
        validate_real_manifest_dir_mount_path(mount_path_str)
            .map_err(|e| format!("invalid real_manifest_dir_mount: {e}"))?;
        let mount_path = Path::new(mount_path_str);
        if let Some(conflict) = path_overlaps_any(mount_path, &mounted_ro) {
            return Err(format!(
                "real manifest dir mount {} overlaps RO mount {}",
                mount_path.display(),
                conflict.display()
            ));
        }
        let host_src = spec.roots.job_dir.join("src");
        if host_src.is_dir() {
            args.push("--ro-bind".to_string());
            args.push(path_to_utf8_string(&host_src, "real_manifest_dir_mount")?);
            args.push(mount_path_str.to_string());
            mounted_ro.push(mount_path.to_path_buf());
        }
    }

    if let Some(out_mount_str) = spec.roots.real_out_dir_mount.as_deref() {
        validate_real_manifest_dir_mount_path(out_mount_str)
            .map_err(|e| format!("invalid real_out_dir_mount: {e}"))?;
        let out_mount_path = Path::new(out_mount_str);
        if let Some(conflict) = path_overlaps_any(out_mount_path, &mounted_ro) {
            return Err(format!(
                "real out dir mount {} overlaps RO mount {}",
                out_mount_path.display(),
                conflict.display()
            ));
        }
        let host_out = spec.roots.job_dir.join("out");
        if host_out.is_dir() {
            args.push("--ro-bind".to_string());
            args.push(path_to_utf8_string(&host_out, "real_out_dir_mount")?);
            args.push(out_mount_str.to_string());
            mounted_ro.push(out_mount_path.to_path_buf());
        }
    }

    args.push("--ro-bind".to_string());
    args.push(path_to_utf8_string(spec.dtlto_host_dir, "dtlto_host_dir")?);
    args.push(DTLTO_CANONICAL_DIR.to_string());

    args.push("--ro-bind".to_string());
    args.push(path_to_utf8_string(manifest_host_path, "manifest_host_path")?);
    args.push(THIN_LINK_MANIFEST_SANDBOX_PATH.to_string());

    // Mount /__shardc__/emit RO so native inputs/version scripts inside emit remain readable,
    // and overmount ONLY /__shardc__/emit/<subdir> RW for thin-link output emission.
    let emit_subdir_host = spec.emit_host_dir.join(spec.emit_subdir_name);
    args.push("--ro-bind".to_string());
    args.push(path_to_utf8_string(spec.emit_host_dir, "emit_host_dir")?);
    args.push(format!("{CANONICAL_PREFIX}/emit"));

    args.push("--bind".to_string());
    args.push(path_to_utf8_string(&emit_subdir_host, "emit_subdir_host")?);
    args.push(format!("{CANONICAL_PREFIX}/emit/{}", spec.emit_subdir_name));

    if let Some(cache_dir) = spec.summary_cache_host_dir {
        args.push("--bind".to_string());
        args.push(path_to_utf8_string(cache_dir, "summary_cache_host_dir")?);
        args.push(THIN_LINK_SUMMARY_CACHE_SANDBOX_DIR.to_string());
    }

    args.push("--".to_string());
    args.push(canon_thin_link_str);
    args.push("-j".to_string());
    args.push(spec.threads.clamp(1, 64).to_string());
    args.push("--stats".to_string());
    args.push("--manifest".to_string());
    args.push(THIN_LINK_MANIFEST_SANDBOX_PATH.to_string());
    if spec.summary_cache_host_dir.is_some() {
        args.push("--summary-cache-dir".to_string());
        args.push(THIN_LINK_SUMMARY_CACHE_SANDBOX_DIR.to_string());
    }

    Ok(args)
}

fn spawn_bounded_stderr_reader(
    stderr: Option<ChildStderr>,
) -> Option<std::thread::JoinHandle<Vec<u8>>> {
    let mut stderr = stderr?;
    Some(std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stderr.read(&mut chunk) {
                Ok(0) => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
                Ok(n) => {
                    if buf.len() < MAX_THIN_LINK_STDERR_BYTES {
                        let remain = MAX_THIN_LINK_STDERR_BYTES - buf.len();
                        buf.extend_from_slice(&chunk[..n.min(remain)]);
                    }
                }
            }
        }
        buf
    }))
}

fn cleanup_emit_subdir(emit_host_dir: &Path, emit_subdir_name: &str) {
    let _ = safe_fs::remove_dir_all_confined(emit_host_dir, Path::new(emit_subdir_name));
}

fn extract_stats_line(stderr_text: &str) -> Option<String> {
    stderr_text
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("shardc-thin-link: stats "))
        .map(str::to_string)
}

/// Parses a `shardc-thin-link: stats ...` line into a compact, path-scrubber-safe
/// tag: `[c<scan_ms>,]r<resolve_ms>,s<summary_ms>,a<analyze_ms>[(<dead_ms>+<import_ms>+<post_ms>)],e<emit_ms>,h<cache_hits>,m<cache_misses>`.
/// Returns `None` if any required numeric field is missing or unparseable, or if an
/// optional timing field (`scan_ms`, `dead_ms`, `import_ms`, `post_ms`) is unparseable.
pub fn format_compact_thin_link_stats(stats_line: &str) -> Option<String> {
    let rest = stats_line.trim().strip_prefix("shardc-thin-link: stats ")?;

    let parse_ms = |val: &str| -> Option<u64> {
        let parsed: f64 = val.parse().ok()?;
        if !parsed.is_finite() || parsed < 0.0 {
            return None;
        }
        Some(parsed.round() as u64)
    };

    let mut scan_ms: Option<u64> = None;
    let mut resolve_ms = None;
    let mut summary_ms = None;
    let mut analyze_ms = None;
    let mut dead_ms: Option<u64> = None;
    let mut import_ms: Option<u64> = None;
    let mut post_ms: Option<u64> = None;
    let mut emit_ms = None;
    let mut cache_hits = None;
    let mut cache_misses = None;

    for token in rest.split_whitespace() {
        let Some((key, val)) = token.split_once('=') else {
            continue;
        };
        match key {
            "scan_ms" => scan_ms = Some(parse_ms(val)?),
            "resolve_ms" => resolve_ms = Some(parse_ms(val)?),
            "summary_ms" => summary_ms = Some(parse_ms(val)?),
            "analyze_ms" => analyze_ms = Some(parse_ms(val)?),
            "dead_ms" => dead_ms = Some(parse_ms(val)?),
            "import_ms" => import_ms = Some(parse_ms(val)?),
            "post_ms" => post_ms = Some(parse_ms(val)?),
            "emit_ms" => emit_ms = Some(parse_ms(val)?),
            "cache_hits" => cache_hits = Some(val.parse::<u64>().ok()?),
            "cache_misses" => cache_misses = Some(val.parse::<u64>().ok()?),
            _ => {}
        }
    }

    let scan_prefix = match scan_ms {
        Some(c) if c > 0 => format!("c{c},"),
        _ => String::new(),
    };

    let analyze_detail = match (dead_ms, import_ms, post_ms) {
        (Some(d), Some(i), Some(p)) => format!("({d}+{i}+{p})"),
        _ => String::new(),
    };

    Some(format!(
        "{scan_prefix}r{},s{},a{}{analyze_detail},e{},h{},m{}",
        resolve_ms?, summary_ms?, analyze_ms?, emit_ms?, cache_hits?, cache_misses?
    ))
}

/// Executes `shardc-thin-link` inside an isolated `bwrap` sandbox and deletes
/// `<emit_host_dir>/<emit_subdir_name>` on any failure or exit code `2` so partial
/// files never leak.
pub fn run_thin_link_in_bwrap(spec: &ThinLinkBwrapSpec<'_>) -> ThinLinkOutcome {
    if let Err(err) = validate_emit_subdir_name(spec.emit_subdir_name) {
        return ThinLinkOutcome::Failed(err);
    }

    if let Err(err) = std::fs::create_dir_all(spec.emit_host_dir) {
        return ThinLinkOutcome::Failed(format!(
            "failed to create emit_host_dir {}: {err}",
            spec.emit_host_dir.display()
        ));
    }
    let rel_subdir = Path::new(spec.emit_subdir_name);
    if let Err(err) = safe_fs::remove_dir_all_confined(spec.emit_host_dir, rel_subdir) {
        return ThinLinkOutcome::Failed(format!(
            "failed cleaning stale emit subdir {}: {err}",
            spec.emit_subdir_name
        ));
    }
    if let Err(err) = safe_fs::ensure_confined_dir_all(spec.emit_host_dir, rel_subdir) {
        return ThinLinkOutcome::Failed(format!(
            "failed creating emit subdir {}: {err}",
            spec.emit_subdir_name
        ));
    }

    let manifest_bytes = match serde_json::to_vec(spec.manifest) {
        Ok(bytes) => bytes,
        Err(err) => {
            cleanup_emit_subdir(spec.emit_host_dir, spec.emit_subdir_name);
            return ThinLinkOutcome::Failed(format!(
                "failed serializing thin-link manifest: {err}"
            ));
        }
    };
    let mut manifest_tmp = match tempfile::NamedTempFile::new() {
        Ok(f) => f,
        Err(err) => {
            cleanup_emit_subdir(spec.emit_host_dir, spec.emit_subdir_name);
            return ThinLinkOutcome::Failed(format!(
                "failed creating temp file for thin-link manifest: {err}"
            ));
        }
    };
    if let Err(err) = manifest_tmp
        .write_all(&manifest_bytes)
        .and_then(|()| manifest_tmp.flush())
    {
        cleanup_emit_subdir(spec.emit_host_dir, spec.emit_subdir_name);
        return ThinLinkOutcome::Failed(format!(
            "failed writing temp thin-link manifest: {err}"
        ));
    }

    let mut effective_spec = *spec;
    if let Some(cache_dir) = effective_spec.summary_cache_host_dir {
        let ok = std::fs::create_dir_all(cache_dir).is_ok()
            && std::fs::symlink_metadata(cache_dir).is_ok_and(|m| m.file_type().is_dir());
        if !ok {
            effective_spec.summary_cache_host_dir = None;
        }
    }

    let bwrap_args = match build_thin_link_bwrap_args(&effective_spec, manifest_tmp.path()) {
        Ok(args) => args,
        Err(err) => {
            cleanup_emit_subdir(spec.emit_host_dir, spec.emit_subdir_name);
            return ThinLinkOutcome::Failed(err);
        }
    };

    let started = Instant::now();
    let mut child = match Command::new(spec.bwrap_bin)
        .args(&bwrap_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            cleanup_emit_subdir(spec.emit_host_dir, spec.emit_subdir_name);
            return ThinLinkOutcome::Failed(format!(
                "failed spawning bwrap thin-link via {}: {err}",
                spec.bwrap_bin.display()
            ));
        }
    };

    let stderr_handle = spawn_bounded_stderr_reader(child.stderr.take());

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let elapsed = started.elapsed();
                if elapsed >= spec.timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(handle) = stderr_handle {
                        let _ = handle.join();
                    }
                    cleanup_emit_subdir(spec.emit_host_dir, spec.emit_subdir_name);
                    return ThinLinkOutcome::Failed(format!(
                        "shardc-thin-link timed out after {:?}",
                        spec.timeout
                    ));
                }
                let remaining = spec.timeout.saturating_sub(elapsed);
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(handle) = stderr_handle {
                    let _ = handle.join();
                }
                cleanup_emit_subdir(spec.emit_host_dir, spec.emit_subdir_name);
                return ThinLinkOutcome::Failed(format!(
                    "failed waiting for bwrap thin-link: {err}"
                ));
            }
        }
    };

    let duration_ms = started.elapsed().as_millis() as u64;
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_text = String::from_utf8_lossy(&stderr_bytes).trim().to_string();

    match status.code() {
        Some(0) => {
            if let Err(err) = safe_fs::open_confined_regular_file(
                spec.emit_host_dir,
                &Path::new(spec.emit_subdir_name).join(THIN_LINK_DIST_FILE_NAME),
            ) {
                cleanup_emit_subdir(spec.emit_host_dir, spec.emit_subdir_name);
                return ThinLinkOutcome::Failed(format!(
                    "shardc-thin-link exited 0 but {THIN_LINK_DIST_FILE_NAME} is missing or invalid: {err}"
                ));
            }
            let stats_line = extract_stats_line(&stderr_text);
            ThinLinkOutcome::Success {
                dist_file_canonical: format!(
                    "{CANONICAL_PREFIX}/emit/{}/{THIN_LINK_DIST_FILE_NAME}",
                    spec.emit_subdir_name
                ),
                duration_ms,
                stats_line,
            }
        }
        Some(2) => {
            cleanup_emit_subdir(spec.emit_host_dir, spec.emit_subdir_name);
            ThinLinkOutcome::Ineligible(stderr_text)
        }
        other => {
            cleanup_emit_subdir(spec.emit_host_dir, spec.emit_subdir_name);
            let detail = match other {
                Some(code) => format!("exit code {code}"),
                None => format!("status {status}"),
            };
            let msg = if stderr_text.is_empty() {
                format!("shardc-thin-link failed ({detail})")
            } else {
                format!("shardc-thin-link failed ({detail}): {stderr_text}")
            };
            ThinLinkOutcome::Failed(msg)
        }
    }
}

/// Best-effort bounded LRU pruner for `<cache_dir>`:
/// 1. Removes stale temp files (`.*.tlcache.tmp.*`) whose mtime is older than `stale_tmp_age`.
/// 2. Sums sizes of regular `*.tlcache` files (via `symlink_metadata`, never following symlinks).
/// 3. If `total_bytes > max_bytes`, sorts entries by `(mtime, name)` ascending (oldest first)
///    and unlinks until `total_bytes <= (max_bytes / 5) * 4` (80% low-water mark).
pub fn prune_thin_link_summary_cache(
    cache_dir: &Path,
    max_bytes: u64,
    stale_tmp_age: Duration,
) -> ThinLinkCachePruneStats {
    let mut stats = ThinLinkCachePruneStats::default();
    if !std::fs::symlink_metadata(cache_dir).is_ok_and(|m| m.file_type().is_dir()) {
        return stats;
    }
    let Ok(read_dir) = std::fs::read_dir(cache_dir) else {
        return stats;
    };

    let now = SystemTime::now();
    let mut entries: Vec<(SystemTime, String, PathBuf, u64)> = Vec::new();

    for entry in read_dir {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let mtime = meta.modified().unwrap_or(now);

        if name.starts_with('.') && name.contains(".tlcache.tmp.") {
            if let Ok(age) = now.duration_since(mtime)
                && age >= stale_tmp_age
                && std::fs::remove_file(&path).is_ok()
            {
                stats.removed_stale_tmps += 1;
            }
        } else if !name.starts_with('.') && name.ends_with(".tlcache") {
            let len = meta.len();
            stats.total_bytes_before = stats.total_bytes_before.saturating_add(len);
            entries.push((mtime, name.to_string(), path, len));
        }
    }

    let mut current_bytes = stats.total_bytes_before;
    if current_bytes > max_bytes {
        let target_bytes = (max_bytes / 5) * 4;
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_mtime, _name, path, len) in entries {
            if current_bytes <= target_bytes {
                break;
            }
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    current_bytes = current_bytes.saturating_sub(len);
                    stats.removed_entries += 1;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    current_bytes = current_bytes.saturating_sub(len);
                }
                Err(_) => {}
            }
        }
    }
    stats.total_bytes_after = current_bytes;
    stats
}

pub fn validate_thin_link_s3_uri(uri: &str) -> Result<(), String> {
    let rest = uri
        .strip_prefix("s3://")
        .ok_or_else(|| "S3 URI must start with s3://".to_string())?;
    let (bucket, key) = rest
        .split_once('/')
        .ok_or_else(|| "S3 URI must contain bucket and object key".to_string())?;

    if !(3..=63).contains(&bucket.len()) {
        return Err("S3 bucket length must be 3..=63".to_string());
    }
    let b_bytes = bucket.as_bytes();
    let is_lower_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_lower_alnum(b_bytes[0]) || !is_lower_alnum(b_bytes[b_bytes.len() - 1]) {
        return Err("S3 bucket must start and end with [a-z0-9]".to_string());
    }
    if !b_bytes
        .iter()
        .all(|&b| is_lower_alnum(b) || b == b'.' || b == b'-')
    {
        return Err("S3 bucket contains disallowed characters".to_string());
    }
    if bucket.contains("..") {
        return Err("S3 bucket must not contain '..'".to_string());
    }

    let suffix = key
        .strip_prefix("worker-releases/")
        .ok_or_else(|| "S3 key must start with worker-releases/".to_string())?;
    if suffix.is_empty() {
        return Err("S3 key must have a non-empty suffix after worker-releases/".to_string());
    }
    if key.ends_with('/') {
        return Err("S3 key must not end with '/'".to_string());
    }
    if key.contains("..") || key.contains("//") {
        return Err("S3 key must not contain '..' or '//'".to_string());
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return Err("S3 key contains disallowed characters".to_string());
    }

    Ok(())
}

pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn sha256_hex_reader<R: Read>(reader: &mut R) -> std::io::Result<String> {
    use sha2::Digest as _;
    use std::fmt::Write as _;

    let mut hasher = sha2::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn set_exec_mode_file(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut perms = file.metadata()?.permissions();
    perms.set_mode(0o755);
    file.set_permissions(perms)
}

fn set_exec_mode_path(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms)
}

fn curl_imds_get(url: &str, token: &str) -> Result<String, String> {
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--connect-timeout",
            "2",
            "--max-time",
            "5",
            "-H",
            &format!("X-aws-ec2-metadata-token: {token}"),
            url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed executing curl for IMDSv2: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "IMDSv2 GET {url} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn download_s3_via_imdsv2_curl(uri: &str, dest: &Path) -> Result<(), String> {
    let rest = uri
        .strip_prefix("s3://")
        .ok_or_else(|| "invalid s3:// URI".to_string())?;
    let (bucket, key) = rest
        .split_once('/')
        .ok_or_else(|| "invalid s3:// URI (missing key)".to_string())?;

    let token_out = Command::new("curl")
        .args([
            "-fsSL",
            "--connect-timeout",
            "2",
            "--max-time",
            "5",
            "-X",
            "PUT",
            "-H",
            "X-aws-ec2-metadata-token-ttl-seconds: 60",
            "http://169.254.169.254/latest/api/token",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed executing curl for IMDSv2 token: {e}"))?;
    if !token_out.status.success() {
        return Err(format!(
            "IMDSv2 token request failed ({}): {}",
            token_out.status,
            String::from_utf8_lossy(&token_out.stderr).trim()
        ));
    }
    let token = String::from_utf8_lossy(&token_out.stdout)
        .trim()
        .to_string();
    if token.is_empty() {
        return Err("IMDSv2 token was empty".to_string());
    }

    let region = curl_imds_get(
        "http://169.254.169.254/latest/meta-data/placement/region",
        &token,
    )?;
    let role = curl_imds_get(
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        &token,
    )?
    .lines()
    .next()
    .unwrap_or("")
    .trim()
    .to_string();
    if region.is_empty() || role.is_empty() {
        return Err("IMDSv2 region or IAM role was empty".to_string());
    }
    let creds_raw = curl_imds_get(
        &format!("http://169.254.169.254/latest/meta-data/iam/security-credentials/{role}"),
        &token,
    )?;
    let creds: serde_json::Value = serde_json::from_str(&creds_raw)
        .map_err(|e| format!("failed parsing IMDSv2 IAM credentials JSON: {e}"))?;
    let ak = creds
        .get("AccessKeyId")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let sk = creds
        .get("SecretAccessKey")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let sec_token = creds
        .get("Token")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if ak.is_empty() || sk.is_empty() || sec_token.is_empty() {
        return Err("IMDSv2 IAM credentials missing required fields".to_string());
    }

    let s3_url = format!("https://{bucket}.s3.{region}.amazonaws.com/{key}");
    let mut child = Command::new("curl")
        .args([
            "-fsS",
            "--connect-timeout",
            "5",
            "--max-time",
            "60",
            "--retry",
            "3",
            "--retry-delay",
            "1",
            "--aws-sigv4",
            &format!("aws:amz:{region}:s3"),
            "-K",
            "-",
            &s3_url,
            "-o",
        ])
        .arg(dest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning curl --aws-sigv4: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let cfg = format!("user = \"{ak}:{sk}\"\nheader = \"x-amz-security-token: {sec_token}\"\n");
        let _ = stdin.write_all(cfg.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting on curl --aws-sigv4: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl --aws-sigv4 failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

pub(crate) fn download_s3_object_to_path(uri: &str, dest: &Path, aws_bin: &Path) -> Result<(), String> {
    match Command::new(aws_bin)
        .args([
            "s3",
            "cp",
            "--only-show-errors",
            "--cli-connect-timeout",
            "10",
            "--cli-read-timeout",
            "30",
            uri,
        ])
        .arg(dest)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => Err(format!(
            "aws s3 cp failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            download_s3_via_imdsv2_curl(uri, dest)
        }
        Err(err) => Err(format!("failed executing aws s3 cp: {err}")),
    }
}

fn bootstrap_thin_link_bin_from_s3_inner(
    work_dir: &Path,
    uri: &str,
    expected_sha256: &str,
    aws_bin: &Path,
    register: bool,
) -> Option<PathBuf> {
    bootstrap_s3_helper_bin_inner(
        work_dir,
        "shardc-thin-link",
        uri,
        expected_sha256,
        aws_bin,
        register,
        crate::worker::clang::set_bootstrapped_thin_link_bin,
        Some(crate::worker::clang::set_bootstrapped_thin_link_error),
    )
}

#[allow(clippy::too_many_arguments)]
fn bootstrap_s3_helper_bin_inner(
    work_dir: &Path,
    bin_name: &str,
    uri: &str,
    expected_sha256: &str,
    aws_bin: &Path,
    register: bool,
    on_success: fn(PathBuf),
    on_error: Option<fn(String)>,
) -> Option<PathBuf> {
    let record_err = |msg: String| {
        if register && let Some(cb) = on_error {
            cb(msg);
        }
    };
    let bin_dir = work_dir.join("bin");
    let dest = bin_dir.join(bin_name);

    if std::fs::symlink_metadata(&dest).is_ok_and(|m| m.file_type().is_file()) {
        match std::fs::File::open(&dest).and_then(|mut f| sha256_hex_reader(&mut f)) {
            Ok(actual) if actual == expected_sha256 => {
                if let Err(err) = set_exec_mode_path(&dest) {
                    tracing::warn!(
                        bin_name,
                        path = %dest.display(),
                        error = %err,
                        "failed setting 0755 permissions on cached bootstrapped helper; re-downloading"
                    );
                } else {
                    if register {
                        on_success(dest.clone());
                    }
                    tracing::info!(
                        bin_name,
                        path = %dest.display(),
                        sha256 = %expected_sha256,
                        "reused cached bootstrapped helper binary"
                    );
                    return Some(dest);
                }
            }
            Ok(actual) => {
                tracing::info!(
                    path = %dest.display(),
                    actual_sha256 = %actual,
                    expected_sha256 = %expected_sha256,
                    "cached bootstrapped shardc-thin-link SHA-256 mismatch; re-downloading"
                );
            }
            Err(err) => {
                tracing::warn!(
                    path = %dest.display(),
                    error = %err,
                    "failed hashing cached bootstrapped shardc-thin-link; re-downloading"
                );
            }
        }
    }

    if let Err(err) = std::fs::create_dir_all(&bin_dir) {
        tracing::warn!(
            bin_dir = %bin_dir.display(),
            error = %err,
            "failed creating thin-link bootstrap bin dir; falling back to rust-lld"
        );
        record_err(format!("create_dir_all failed: {err}"));
        return None;
    }

    let tmp_zst = match tempfile::NamedTempFile::new_in(&bin_dir) {
        Ok(f) => f,
        Err(err) => {
            tracing::warn!(
                bin_dir = %bin_dir.display(),
                error = %err,
                "failed creating temp file for thin-link S3 download; falling back to rust-lld"
            );
            record_err(format!("temp download file failed: {err}"));
            return None;
        }
    };

    if let Err(err) = download_s3_object_to_path(uri, tmp_zst.path(), aws_bin) {
        tracing::warn!(
            uri = %uri,
            error = %err,
            "S3 download failed for thin-link bootstrap; falling back to rust-lld"
        );
        record_err(err);
        return None;
    }

    let zst_file = match std::fs::File::open(tmp_zst.path()) {
        Ok(f) => f,
        Err(err) => {
            tracing::warn!(
                path = %tmp_zst.path().display(),
                error = %err,
                "failed opening downloaded zstd thin-link archive; falling back to rust-lld"
            );
            return None;
        }
    };

    let mut tmp_bin = match tempfile::NamedTempFile::new_in(&bin_dir) {
        Ok(f) => f,
        Err(err) => {
            tracing::warn!(
                bin_dir = %bin_dir.display(),
                error = %err,
                "failed creating temp file for decompressed thin-link binary; falling back to rust-lld"
            );
            return None;
        }
    };

    if let Err(err) = zstd::stream::copy_decode(zst_file, tmp_bin.as_file_mut())
        .and_then(|()| tmp_bin.as_file_mut().flush())
    {
        tracing::warn!(
            uri = %uri,
            error = %err,
            "failed decompressing thin-link zstd archive; falling back to rust-lld"
        );
        return None;
    }

    if let Err(err) = tmp_bin.as_file_mut().seek(SeekFrom::Start(0)) {
        tracing::warn!(
            error = %err,
            "failed rewinding decompressed thin-link binary before SHA-256 check; falling back to rust-lld"
        );
        return None;
    }

    let actual_sha256 = match sha256_hex_reader(tmp_bin.as_file_mut()) {
        Ok(h) => h,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed computing SHA-256 of decompressed thin-link binary; falling back to rust-lld"
            );
            return None;
        }
    };
    if actual_sha256 != expected_sha256 {
        tracing::warn!(
            uri = %uri,
            expected_sha256 = %expected_sha256,
            actual_sha256 = %actual_sha256,
            "thin-link binary SHA-256 mismatch (fail-closed); falling back to rust-lld"
        );
        return None;
    }

    if let Err(err) = set_exec_mode_file(tmp_bin.as_file()) {
        tracing::warn!(
            error = %err,
            "failed chmod 0755 on bootstrapped thin-link binary; falling back to rust-lld"
        );
        return None;
    }

    if let Err(err) = tmp_bin.persist(&dest) {
        tracing::warn!(
            dest = %dest.display(),
            error = %err.error,
            "failed persisting bootstrapped thin-link binary; falling back to rust-lld"
        );
        return None;
    }

    if register {
        on_success(dest.clone());
    }
    tracing::info!(
        bin_name,
        uri = %uri,
        path = %dest.display(),
        sha256 = %expected_sha256,
        "bootstrapped helper binary from S3"
    );
    Some(dest)
}

/// Best-effort worker-startup bootstrap: if `SHARDC_THIN_LINK_BIN` is unset and
/// both `SHARDC_THIN_LINK_BIN_S3_URI` and `SHARDC_THIN_LINK_BIN_SHA256` are set,
/// downloads the zstd-compressed ELF64 binary via `aws s3 cp`, decompresses in-process via
/// `zstd::stream::copy_decode` into a `NamedTempFile` in `<work_dir>/bin`, verifies
/// SHA-256 == expected (fail-closed), chmods `0755`, atomically persists to
/// `<work_dir>/bin/shardc-thin-link`, and registers it via `clang::set_bootstrapped_thin_link_bin`.
/// Returns `Some(path)` on success, `None` on not-configured or error (fail-open).
pub fn bootstrap_thin_link_bin_from_s3_if_configured(work_dir: &Path) -> Option<PathBuf> {
    if std::env::var_os(crate::worker::clang::ENV_SHARDC_THIN_LINK_BIN)
        .is_some_and(|v| !v.is_empty())
    {
        return None;
    }

    let uri_raw = std::env::var_os(ENV_SHARDC_THIN_LINK_BIN_S3_URI).filter(|v| !v.is_empty());
    let sha_raw = std::env::var_os(ENV_SHARDC_THIN_LINK_BIN_SHA256).filter(|v| !v.is_empty());
    let (uri, expected_sha256) = match (uri_raw, sha_raw) {
        (None, None) => return None,
        (Some(_), None) | (None, Some(_)) => {
            tracing::warn!(
                "thin-link S3 bootstrap requires both {} and {}; skipping",
                ENV_SHARDC_THIN_LINK_BIN_S3_URI,
                ENV_SHARDC_THIN_LINK_BIN_SHA256
            );
            return None;
        }
        (Some(u), Some(s)) => {
            let Some(u_str) = u.to_str() else {
                tracing::warn!(
                    "{} is not valid UTF-8; skipping thin-link S3 bootstrap",
                    ENV_SHARDC_THIN_LINK_BIN_S3_URI
                );
                return None;
            };
            let Some(s_str) = s.to_str() else {
                tracing::warn!(
                    "{} is not valid UTF-8; skipping thin-link S3 bootstrap",
                    ENV_SHARDC_THIN_LINK_BIN_SHA256
                );
                return None;
            };
            (u_str.to_string(), s_str.to_string())
        }
    };

    if let Err(err) = validate_thin_link_s3_uri(&uri) {
        tracing::warn!(
            uri = %uri,
            error = %err,
            "invalid thin-link S3 URI; skipping bootstrap"
        );
        return None;
    }
    if !is_valid_sha256_hex(&expected_sha256) {
        tracing::warn!(
            sha256 = %expected_sha256,
            "invalid thin-link SHA-256 hex (expected 64 lowercase hex chars); skipping bootstrap"
        );
        return None;
    }

    bootstrap_thin_link_bin_from_s3_inner(work_dir, &uri, &expected_sha256, Path::new("aws"), true)
}

/// Best-effort worker-startup bootstrap for `shardc-bc-split`: if `SHARDC_BC_SPLIT_BIN` is
/// unset and both `SHARDC_BC_SPLIT_BIN_S3_URI` and `SHARDC_BC_SPLIT_BIN_SHA256` are set,
/// downloads, decompresses, verifies SHA-256, persists `<work_dir>/bin/shardc-bc-split`, and
/// registers it via `clang::set_bootstrapped_bc_split_bin`.
pub fn bootstrap_bc_split_bin_from_s3_if_configured(work_dir: &Path) -> Option<PathBuf> {
    if std::env::var_os(crate::worker::clang::ENV_SHARDC_BC_SPLIT_BIN)
        .is_some_and(|v| !v.is_empty())
    {
        return None;
    }
    let uri_raw = std::env::var_os(ENV_SHARDC_BC_SPLIT_BIN_S3_URI).filter(|v| !v.is_empty());
    let sha_raw = std::env::var_os(ENV_SHARDC_BC_SPLIT_BIN_SHA256).filter(|v| !v.is_empty());
    let (uri, expected_sha256) = match (uri_raw, sha_raw) {
        (None, None) => return None,
        (Some(_), None) | (None, Some(_)) => {
            tracing::warn!(
                "bc-split S3 bootstrap requires both {} and {}; skipping",
                ENV_SHARDC_BC_SPLIT_BIN_S3_URI,
                ENV_SHARDC_BC_SPLIT_BIN_SHA256
            );
            return None;
        }
        (Some(u), Some(s)) => (u.to_str()?.to_string(), s.to_str()?.to_string()),
    };
    if let Err(err) = validate_thin_link_s3_uri(&uri) {
        tracing::warn!(uri = %uri, error = %err, "invalid bc-split S3 URI; skipping bootstrap");
        return None;
    }
    if !is_valid_sha256_hex(&expected_sha256) {
        tracing::warn!(sha256 = %expected_sha256, "invalid bc-split SHA-256 hex; skipping bootstrap");
        return None;
    }
    bootstrap_s3_helper_bin_inner(
        work_dir,
        "shardc-bc-split",
        &uri,
        &expected_sha256,
        Path::new("aws"),
        true,
        crate::worker::clang::set_bootstrapped_bc_split_bin,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn test_roots(job_dir: &Path, rustc_sysroot: &Path) -> HostStagePathRoots {
        HostStagePathRoots {
            job_dir: job_dir.to_path_buf(),
            rustc_sysroot: rustc_sysroot.to_path_buf(),
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        }
    }

    fn setup_job_dirs(root: &Path) -> (PathBuf, PathBuf) {
        let job_dir = root.join("job");
        for sub in ["sysroot", "deps", "native", "src", "out", "tmp", "dtlto", "emit"] {
            fs::create_dir_all(job_dir.join(sub)).unwrap();
        }
        let rustc_sysroot = root.join("rustc_sysroot");
        fs::create_dir_all(&rustc_sysroot).unwrap();
        (job_dir, rustc_sysroot)
    }

    #[test]
    fn build_manifest_accepts_databend_like_args_and_validates_common_args() {
        let tmp = tempfile::tempdir().unwrap();
        let (job_dir, rustc_sysroot) = setup_job_dirs(tmp.path());
        fs::write(job_dir.join("native/libfoo.so"), b"elf").unwrap();
        let roots = test_roots(&job_dir, &rustc_sysroot);

        let mut digests = HashMap::new();
        let digest_a = "a".repeat(64);
        digests.insert("a.bc".to_string(), (digest_a.clone(), 4096));

        let lld_args: Vec<String> = [
            "-m64",
            "-m",
            "elf_x86_64",
            "-pie",
            "--gc-sections",
            "--eh-frame-hdr",
            "-z",
            "relro",
            "-z",
            "now",
            "-O1",
            "-lto-O3",
            "-plugin-opt=mcpu=x86-64-v3",
            "-plugin-opt=thinlto-emit-imports-files",
            "-plugin-opt=jobs=32",
            "-mllvm",
            "-no-pgo-warn-mismatch",
            "--as-needed",
            "-L",
            "/__shardc__/native",
            "-l",
            "foo",
            "--start-lib",
            "/__shardc__/dtlto/a.bc",
            "--end-lib",
            "--version-script=/__shardc__/emit/ver.txt",
            "-u",
            "rust_eh_personality",
            "-e",
            "custom_start",
            "-o",
            "/__shardc__/emit/databend",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let manifest = build_thin_link_manifest(
            &lld_args,
            "/__shardc__/ws",
            "x86_64-unknown-linux-gnu",
            THIN_LINK_EMIT_SUBDIR,
            &roots,
            &digests,
        )
        .expect("databend-like args must succeed");

        assert!(manifest.is_pie);
        assert!(!manifest.is_shared);
        assert!(manifest.gc_sections);
        assert_eq!(manifest.entry_symbol, "custom_start");
        assert_eq!(manifest.version_script_path, "/__shardc__/emit/ver.txt");
        assert_eq!(manifest.undefined_symbols, vec!["rust_eh_personality"]);
        assert_eq!(manifest.emit_dir, "/__shardc__/emit/tl");
        assert_eq!(manifest.emit_canonical_dir, "/__shardc__/emit/tl");
        assert_eq!(manifest.dist_file_path, "/__shardc__/emit/tl/dist-file.json");
        assert_eq!(
            manifest.common_args,
            vec![
                "/__shardc__/dtlto-clang",
                "-c",
                "--target=x86_64-unknown-linux-gnu",
                "-O3",
                "-fPIE",
                "-march=x86-64-v3",
                "-mllvm",
                "-no-pgo-warn-mismatch",
            ]
        );
        validate_dtlto_common_backend_args(&manifest.common_args[2..], "x86_64-unknown-linux-gnu")
            .expect("common_args[2..] must pass validate_dtlto_common_backend_args");

        let json_val = serde_json::to_value(&manifest).unwrap();
        let inputs = json_val["inputs"].as_array().unwrap();
        assert_eq!(inputs.len(), 5);
        assert_eq!(inputs[0]["kind"], "as_needed");
        assert_eq!(inputs[1]["kind"], "file");
        assert_eq!(inputs[1]["path"], "/__shardc__/native/libfoo.so");
        assert_eq!(inputs[2]["kind"], "start_lib");
        assert_eq!(inputs[3]["kind"], "file");
        assert_eq!(inputs[3]["path"], "/__shardc__/dtlto/a.bc");
        assert_eq!(inputs[3]["blake3_digest"], digest_a);
        assert_eq!(inputs[4]["kind"], "end_lib");
    }

    #[test]
    fn build_manifest_resolves_static_and_dynamic_libs_and_push_pop_state() {
        let tmp = tempfile::tempdir().unwrap();
        let (job_dir, rustc_sysroot) = setup_job_dirs(tmp.path());
        fs::write(job_dir.join("native/libfoo.so"), b"so").unwrap();
        fs::write(job_dir.join("native/libfoo.a"), b"ar").unwrap();
        fs::write(job_dir.join("native/libbar.so"), b"so").unwrap();
        fs::write(job_dir.join("native/libbar.a"), b"ar").unwrap();
        fs::write(job_dir.join("native/libbaz.a"), b"ar").unwrap();
        let roots = test_roots(&job_dir, &rustc_sysroot);

        let mut digests = HashMap::new();
        digests.insert("a.bc".to_string(), ("b".repeat(64), 512));

        let lld_args: Vec<String> = [
            "-L/__shardc__/native",
            "-Bstatic",
            "-lfoo",
            "-Bdynamic",
            "-lbar",
            "--push-state",
            "--as-needed",
            "--whole-archive",
            "-Bstatic",
            "-l:libbaz.a",
            "--pop-state",
            "-lbar",
            "--whole-archive",
            "--push-state",
            "--no-whole-archive",
            "--pop-state",
            "--start-lib",
            "/__shardc__/dtlto/a.bc",
            "--end-lib",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let manifest = build_thin_link_manifest(
            &lld_args,
            "/__shardc__/ws",
            "x86_64-unknown-linux-gnu",
            THIN_LINK_EMIT_SUBDIR,
            &roots,
            &digests,
        )
        .unwrap();

        let expected = vec![
            ThinLinkInputEntry::file("/__shardc__/native/libfoo.a".to_string(), String::new()),
            ThinLinkInputEntry::file("/__shardc__/native/libbar.so".to_string(), String::new()),
            ThinLinkInputEntry::marker(ThinLinkInputKind::AsNeeded),
            ThinLinkInputEntry::marker(ThinLinkInputKind::WholeArchive),
            ThinLinkInputEntry::file("/__shardc__/native/libbaz.a".to_string(), String::new()),
            ThinLinkInputEntry::marker(ThinLinkInputKind::NoAsNeeded),
            ThinLinkInputEntry::marker(ThinLinkInputKind::NoWholeArchive),
            ThinLinkInputEntry::file("/__shardc__/native/libbar.so".to_string(), String::new()),
            ThinLinkInputEntry::marker(ThinLinkInputKind::WholeArchive),
            ThinLinkInputEntry::marker(ThinLinkInputKind::NoWholeArchive),
            ThinLinkInputEntry::marker(ThinLinkInputKind::WholeArchive),
            ThinLinkInputEntry::marker(ThinLinkInputKind::StartLib),
            ThinLinkInputEntry::file("/__shardc__/dtlto/a.bc".to_string(), "b".repeat(64)),
            ThinLinkInputEntry::marker(ThinLinkInputKind::EndLib),
        ];
        assert_eq!(manifest.inputs, expected);

        let unbalanced: Vec<String> = ["--pop-state", "/__shardc__/dtlto/a.bc"]
            .into_iter()
            .map(str::to_string)
            .collect();
        assert!(
            build_thin_link_manifest(
                &unbalanced,
                "/__shardc__/ws",
                "x86_64-unknown-linux-gnu",
                THIN_LINK_EMIT_SUBDIR,
                &roots,
                &digests,
            )
            .is_err()
        );
    }

    #[test]
    fn build_manifest_rejects_unsupported_flags_and_missing_libs() {
        let tmp = tempfile::tempdir().unwrap();
        let (job_dir, rustc_sysroot) = setup_job_dirs(tmp.path());
        let roots = test_roots(&job_dir, &rustc_sysroot);

        let mut digests = HashMap::new();
        digests.insert("a.bc".to_string(), ("c".repeat(64), 100));

        let bad_cases: &[&[&str]] = &[
            &["-T", "foo.ld", "/__shardc__/dtlto/a.bc"],
            &["--wrap=malloc", "/__shardc__/dtlto/a.bc"],
            &["--defsym=a=1", "/__shardc__/dtlto/a.bc"],
            &["--unknown-flag", "/__shardc__/dtlto/a.bc"],
            &["@rsp", "/__shardc__/dtlto/a.bc"],
            &["-lmissing", "/__shardc__/dtlto/a.bc"],
            &["-lfoo/../bar", "/__shardc__/dtlto/a.bc"],
            &["-l../foo", "/__shardc__/dtlto/a.bc"],
            &["-l.", "/__shardc__/dtlto/a.bc"],
            &["-l..", "/__shardc__/dtlto/a.bc"],
            &["-l:foo/bar", "/__shardc__/dtlto/a.bc"],
            &["--thinlto-unknown", "/__shardc__/dtlto/a.bc"],
            &["-thinlto-unknown", "/__shardc__/dtlto/a.bc"],
            &["-plugin-opt=sample-profile=/tmp/p.afdo", "/__shardc__/dtlto/a.bc"],
            &["--plugin-opt=cs-profile-generate", "/__shardc__/dtlto/a.bc"],
            &["-plugin-opt", "unknown-opt", "/__shardc__/dtlto/a.bc"],
            &["--lto-emit-asm", "/__shardc__/dtlto/a.bc"],
            &["--whole-program-visibility", "/__shardc__/dtlto/a.bc"],
            &["-mllvm", "-bad-arg", "/__shardc__/dtlto/a.bc"],
            &["-m", "elf_i386", "/__shardc__/dtlto/a.bc"],
            &["/__shardc__/native/only_native.o"],
        ];

        for case in bad_cases {
            let args: Vec<String> = case.iter().map(|s| (*s).to_string()).collect();
            let res = build_thin_link_manifest(
                &args,
                "/__shardc__/ws",
                "x86_64-unknown-linux-gnu",
                THIN_LINK_EMIT_SUBDIR,
                &roots,
                &digests,
            );
            assert!(res.is_err(), "expected Err for {case:?}, got {res:?}");
        }

        let valid_args = vec!["/__shardc__/dtlto/a.bc".to_string()];
        for bad_subdir in ["", ".", "..", "a/b", "a\\b", "tl\0"] {
            assert!(
                build_thin_link_manifest(
                    &valid_args,
                    "/__shardc__/ws",
                    "x86_64-unknown-linux-gnu",
                    bad_subdir,
                    &roots,
                    &digests,
                )
                .is_err()
            );
        }
        assert!(
            build_thin_link_manifest(
                &valid_args,
                "/__shardc__/ws",
                "aarch64-apple-darwin",
                THIN_LINK_EMIT_SUBDIR,
                &roots,
                &digests,
            )
            .is_err()
        );
    }

    #[test]
    fn build_bwrap_args_mounts_inputs_ro_and_only_emit_subdir_rw() {
        let tmp = tempfile::tempdir().unwrap();
        let (job_dir, rustc_sysroot) = setup_job_dirs(tmp.path());
        let llvm_bin_dir = tmp.path().join("llvm/bin");
        let llvm_lib_dir = tmp.path().join("llvm/lib");
        fs::create_dir_all(&llvm_bin_dir).unwrap();
        fs::create_dir_all(&llvm_lib_dir).unwrap();
        let real_bin = llvm_bin_dir.join("shardc-thin-link-23");
        fs::write(&real_bin, b"#!/bin/sh\n").unwrap();
        let symlink_bin = llvm_bin_dir.join("shardc-thin-link-link");
        symlink(&real_bin, &symlink_bin).unwrap();

        let manifest_host = tmp.path().join("tl-manifest.json");
        fs::write(&manifest_host, b"{}").unwrap();

        let dtlto_dir = job_dir.join("dtlto");
        let emit_dir = job_dir.join("emit");
        let roots = test_roots(&job_dir, &rustc_sysroot);

        let mut digests = HashMap::new();
        digests.insert("a.bc".to_string(), ("d".repeat(64), 64));
        let manifest = build_thin_link_manifest(
            &["/__shardc__/dtlto/a.bc".to_string()],
            "/__shardc__/ws",
            "x86_64-unknown-linux-gnu",
            THIN_LINK_EMIT_SUBDIR,
            &roots,
            &digests,
        )
        .unwrap();

        let spec = ThinLinkBwrapSpec {
            bwrap_bin: Path::new("/usr/bin/bwrap"),
            thin_link_bin: &symlink_bin,
            roots: &roots,
            dtlto_host_dir: &dtlto_dir,
            emit_host_dir: &emit_dir,
            emit_subdir_name: THIN_LINK_EMIT_SUBDIR,
            manifest: &manifest,
            threads: 128,
            timeout: Duration::from_secs(THIN_LINK_TIMEOUT_SECS),
            summary_cache_host_dir: None,
            libllvm_dir: None,
        };

        let args = build_thin_link_bwrap_args(&spec, &manifest_host).unwrap();
        let canon_real_bin = fs::canonicalize(&real_bin).unwrap();
        let canon_real_bin_str = canon_real_bin.to_str().unwrap();
        let canon_llvm_lib_str = fs::canonicalize(&llvm_lib_dir)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let mut rw_binds: Vec<(String, String)> = Vec::new();
        let mut ro_binds: Vec<(String, String)> = Vec::new();
        let mut i = 0;
        let mut sep_idx = None;
        while i < args.len() {
            match args[i].as_str() {
                "--" => {
                    sep_idx = Some(i);
                    break;
                }
                "--bind" => {
                    rw_binds.push((args[i + 1].clone(), args[i + 2].clone()));
                    i += 3;
                }
                "--ro-bind" => {
                    ro_binds.push((args[i + 1].clone(), args[i + 2].clone()));
                    i += 3;
                }
                _ => i += 1,
            }
        }

        assert_eq!(
            rw_binds,
            vec![(
                emit_dir.join("tl").to_str().unwrap().to_string(),
                "/__shardc__/emit/tl".to_string()
            )]
        );
        assert!(ro_binds.contains(&(
            dtlto_dir.to_str().unwrap().to_string(),
            "/__shardc__/dtlto".to_string()
        )));
        assert!(ro_binds.contains(&(
            emit_dir.to_str().unwrap().to_string(),
            "/__shardc__/emit".to_string()
        )));
        assert!(ro_binds.contains(&(
            manifest_host.to_str().unwrap().to_string(),
            "/__shardc__/tl-manifest.json".to_string()
        )));
        assert!(ro_binds.contains(&(
            canon_real_bin_str.to_string(),
            canon_real_bin_str.to_string()
        )));
        assert!(ro_binds.contains(&(canon_llvm_lib_str.clone(), canon_llvm_lib_str)));

        let sep = sep_idx.expect("-- separator must exist");
        assert!(
            args.windows(4).any(|w| w == ["--size", "67108864", "--tmpfs", "/tmp"]),
            "expected bounded /tmp size in bwrap args: {args:?}"
        );
        assert_eq!(
            &args[sep + 1..],
            &[
                canon_real_bin_str.to_string(),
                "-j".to_string(),
                "64".to_string(),
                "--stats".to_string(),
                "--manifest".to_string(),
                "/__shardc__/tl-manifest.json".to_string(),
            ]
        );
    }

    fn write_mock_bwrap_script(path: &Path, body: &str) {
        fs::write(path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    #[test]
    fn run_thin_link_cleans_emit_subdir_on_exit_2_and_error() {
        let tmp = tempfile::tempdir().unwrap();
        let (job_dir, rustc_sysroot) = setup_job_dirs(tmp.path());
        let thin_link_bin = tmp.path().join("shardc-thin-link-23");
        fs::write(&thin_link_bin, b"stub").unwrap();

        let dtlto_dir = job_dir.join("dtlto");
        let emit_dir = job_dir.join("emit");
        let roots = test_roots(&job_dir, &rustc_sysroot);

        let mut digests = HashMap::new();
        digests.insert("a.bc".to_string(), ("e".repeat(64), 64));
        let manifest = build_thin_link_manifest(
            &["/__shardc__/dtlto/a.bc".to_string()],
            "/__shardc__/ws",
            "x86_64-unknown-linux-gnu",
            THIN_LINK_EMIT_SUBDIR,
            &roots,
            &digests,
        )
        .unwrap();

        let find_bind_body = r#"
bind_host=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--bind" ]; then
    bind_host="$2"
    shift 3
    continue
  fi
  shift
done
"#;

        // 1. Exit 2 -> Ineligible + partial file deleted.
        let mock_exit_2 = tmp.path().join("mock-bwrap-2");
        write_mock_bwrap_script(
            &mock_exit_2,
            &format!(
                "{find_bind_body}
touch \"$bind_host/partial.thinlto.bc\"
echo 'shardc-thin-link: unsupported linker script' >&2
exit 2"
            ),
        );
        let spec_2 = ThinLinkBwrapSpec {
            bwrap_bin: &mock_exit_2,
            thin_link_bin: &thin_link_bin,
            roots: &roots,
            dtlto_host_dir: &dtlto_dir,
            emit_host_dir: &emit_dir,
            emit_subdir_name: THIN_LINK_EMIT_SUBDIR,
            manifest: &manifest,
            threads: 4,
            timeout: Duration::from_secs(10),
            summary_cache_host_dir: None,
            libllvm_dir: None,
        };
        let out_2 = run_thin_link_in_bwrap(&spec_2);
        assert!(
            matches!(out_2, ThinLinkOutcome::Ineligible(ref msg) if msg.contains("unsupported linker script")),
            "expected Ineligible, got {out_2:?}"
        );
        assert!(
            !emit_dir.join(THIN_LINK_EMIT_SUBDIR).exists(),
            "emit subdir must be deleted on exit 2"
        );

        // 2. Exit 1 -> Failed + partial file deleted.
        let mock_exit_1 = tmp.path().join("mock-bwrap-1");
        write_mock_bwrap_script(
            &mock_exit_1,
            &format!(
                "{find_bind_body}
touch \"$bind_host/partial.thinlto.bc\"
echo 'fatal error' >&2
exit 1"
            ),
        );
        let spec_1 = ThinLinkBwrapSpec {
            bwrap_bin: &mock_exit_1,
            ..spec_2
        };
        let out_1 = run_thin_link_in_bwrap(&spec_1);
        assert!(
            matches!(out_1, ThinLinkOutcome::Failed(ref msg) if msg.contains("exit code 1") && msg.contains("fatal error")),
            "expected Failed, got {out_1:?}"
        );
        assert!(
            !emit_dir.join(THIN_LINK_EMIT_SUBDIR).exists(),
            "emit subdir must be deleted on exit 1"
        );

        // 3. Exit 0 with dist-file.json and stats -> Success.
        let mock_exit_0 = tmp.path().join("mock-bwrap-0");
        write_mock_bwrap_script(
            &mock_exit_0,
            &format!(
                "{find_bind_body}
echo '{{}}' > \"$bind_host/dist-file.json\"
echo 'shardc-thin-link: stats modules=1 scan_ms=0.00 resolve_ms=1.00 summary_ms=2.00 analyze_ms=3.00 emit_ms=4.00' >&2
exit 0"
            ),
        );
        let spec_0 = ThinLinkBwrapSpec {
            bwrap_bin: &mock_exit_0,
            ..spec_1
        };
        let out_0 = run_thin_link_in_bwrap(&spec_0);
        assert_eq!(
            out_0,
            ThinLinkOutcome::Success {
                dist_file_canonical: "/__shardc__/emit/tl/dist-file.json".to_string(),
                duration_ms: match out_0 {
                    ThinLinkOutcome::Success { duration_ms, .. } => duration_ms,
                    _ => 0,
                },
                stats_line: Some(
                    "shardc-thin-link: stats modules=1 scan_ms=0.00 resolve_ms=1.00 summary_ms=2.00 analyze_ms=3.00 emit_ms=4.00"
                        .to_string()
                ),
            }
        );
        assert!(emit_dir.join("tl/dist-file.json").is_file());

        // 4. Invalid emit_subdir_name fails immediately without touching filesystem.
        let bad_spec = ThinLinkBwrapSpec {
            emit_subdir_name: "../escape",
            ..spec_0
        };
        assert!(matches!(
            run_thin_link_in_bwrap(&bad_spec),
            ThinLinkOutcome::Failed(_)
        ));
    }

    #[test]
    fn build_bwrap_args_mounts_summary_cache_rw_and_passes_flag_when_set() {
        let tmp = tempfile::tempdir().unwrap();
        let (job_dir, rustc_sysroot) = setup_job_dirs(tmp.path());
        let llvm_bin_dir = tmp.path().join("llvm/bin");
        fs::create_dir_all(&llvm_bin_dir).unwrap();
        let real_bin = llvm_bin_dir.join("shardc-thin-link-23");
        fs::write(&real_bin, b"#!/bin/sh\n").unwrap();

        let manifest_host = tmp.path().join("tl-manifest.json");
        fs::write(&manifest_host, b"{}").unwrap();

        let dtlto_dir = job_dir.join("dtlto");
        let emit_dir = job_dir.join("emit");
        let cache_dir = tmp.path().join("summary-cache/llvm-23");
        fs::create_dir_all(&cache_dir).unwrap();
        let roots = test_roots(&job_dir, &rustc_sysroot);

        let mut digests = HashMap::new();
        digests.insert("a.bc".to_string(), ("f".repeat(64), 64));
        let manifest = build_thin_link_manifest(
            &["/__shardc__/dtlto/a.bc".to_string()],
            "/__shardc__/ws",
            "x86_64-unknown-linux-gnu",
            THIN_LINK_EMIT_SUBDIR,
            &roots,
            &digests,
        )
        .unwrap();

        let spec_some = ThinLinkBwrapSpec {
            bwrap_bin: Path::new("/usr/bin/bwrap"),
            thin_link_bin: &real_bin,
            roots: &roots,
            dtlto_host_dir: &dtlto_dir,
            emit_host_dir: &emit_dir,
            emit_subdir_name: THIN_LINK_EMIT_SUBDIR,
            manifest: &manifest,
            threads: 8,
            timeout: Duration::from_secs(THIN_LINK_TIMEOUT_SECS),
            summary_cache_host_dir: Some(&cache_dir),
            libllvm_dir: None,
        };
        let args_some = build_thin_link_bwrap_args(&spec_some, &manifest_host).unwrap();
        let sep_some = args_some.iter().position(|a| a == "--").unwrap();
        let cache_dir_str = cache_dir.to_str().unwrap();
        assert!(
            args_some[..sep_some]
                .windows(3)
                .any(|w| w == ["--bind", cache_dir_str, THIN_LINK_SUMMARY_CACHE_SANDBOX_DIR]),
            "expected --bind <cache_dir> {THIN_LINK_SUMMARY_CACHE_SANDBOX_DIR} in {args_some:?}"
        );
        assert!(
            args_some[sep_some + 1..]
                .windows(2)
                .any(|w| w == ["--summary-cache-dir", THIN_LINK_SUMMARY_CACHE_SANDBOX_DIR]),
            "expected --summary-cache-dir {THIN_LINK_SUMMARY_CACHE_SANDBOX_DIR} in {args_some:?}"
        );

        let spec_none = ThinLinkBwrapSpec {
            summary_cache_host_dir: None,
            ..spec_some
        };
        let args_none = build_thin_link_bwrap_args(&spec_none, &manifest_host).unwrap();
        let sep_none = args_none.iter().position(|a| a == "--").unwrap();
        assert!(
            !args_none[..sep_none]
                .iter()
                .any(|a| a == THIN_LINK_SUMMARY_CACHE_SANDBOX_DIR),
            "unexpected cache mount when summary_cache_host_dir is None: {args_none:?}"
        );
        assert!(
            !args_none[sep_none + 1..]
                .iter()
                .any(|a| a == "--summary-cache-dir" || a == THIN_LINK_SUMMARY_CACHE_SANDBOX_DIR),
            "unexpected --summary-cache-dir when summary_cache_host_dir is None: {args_none:?}"
        );
    }

    #[test]
    fn prune_thin_link_summary_cache_evicts_oldest_entries_to_low_water_and_reaps_stale_tmps() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cache");
        fs::create_dir_all(&cache_dir).unwrap();

        let now = SystemTime::now();
        let payload = vec![b'x'; 100];
        let ages_secs = [500u64, 400, 300, 200, 100];
        for (idx, age_secs) in ages_secs.iter().enumerate() {
            let p = cache_dir.join(format!("entry_{idx}.tlcache"));
            fs::write(&p, &payload).unwrap();
            let f = fs::File::options().write(true).open(&p).unwrap();
            f.set_modified(now - Duration::from_secs(*age_secs)).unwrap();
        }

        // Stale temp file (> 600s) -> removed.
        let stale_tmp = cache_dir.join(".abc.tlcache.tmp.1.1");
        fs::write(&stale_tmp, b"partial").unwrap();
        fs::File::options()
            .write(true)
            .open(&stale_tmp)
            .unwrap()
            .set_modified(now - Duration::from_secs(700))
            .unwrap();

        // Fresh temp file (< 600s) -> kept.
        let fresh_tmp = cache_dir.join(".def.tlcache.tmp.1.2");
        fs::write(&fresh_tmp, b"partial").unwrap();
        fs::File::options()
            .write(true)
            .open(&fresh_tmp)
            .unwrap()
            .set_modified(now - Duration::from_secs(10))
            .unwrap();

        // Symlink entry -> must be neither counted nor unlinked/followed.
        let outside_file = tmp.path().join("outside.tlcache");
        fs::write(&outside_file, vec![b'z'; 200]).unwrap();
        let symlink_entry = cache_dir.join("link.tlcache");
        symlink(&outside_file, &symlink_entry).unwrap();

        let stats = prune_thin_link_summary_cache(&cache_dir, 350, Duration::from_secs(600));
        assert_eq!(
            stats,
            ThinLinkCachePruneStats {
                total_bytes_before: 500,
                total_bytes_after: 200,
                removed_entries: 3,
                removed_stale_tmps: 1,
            }
        );

        for idx in 0..3 {
            assert!(
                !cache_dir.join(format!("entry_{idx}.tlcache")).exists(),
                "oldest entry_{idx}.tlcache should have been evicted"
            );
        }
        for idx in 3..5 {
            assert!(
                cache_dir.join(format!("entry_{idx}.tlcache")).is_file(),
                "newest entry_{idx}.tlcache should have been kept"
            );
        }
        assert!(!stale_tmp.exists(), "stale tmp should have been removed");
        assert!(fresh_tmp.is_file(), "fresh tmp should have been kept");
        assert!(
            fs::symlink_metadata(&symlink_entry)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false),
            "symlink entry must not be unlinked"
        );
        assert_eq!(
            fs::read(&outside_file).unwrap().len(),
            200,
            "outside symlink target must remain untouched"
        );
    }

    #[test]
    fn run_thin_link_falls_back_when_summary_cache_is_not_a_dir_and_prune_handles_edge_cases() {
        let tmp = tempfile::tempdir().unwrap();
        let (job_dir, rustc_sysroot) = setup_job_dirs(tmp.path());
        let thin_link_bin = tmp.path().join("shardc-thin-link-23");
        fs::write(&thin_link_bin, b"stub").unwrap();
        let dtlto_dir = job_dir.join("dtlto");
        let emit_dir = job_dir.join("emit");
        let roots = test_roots(&job_dir, &rustc_sysroot);

        let mut digests = HashMap::new();
        digests.insert("a.bc".to_string(), ("a".repeat(64), 64));
        let manifest = build_thin_link_manifest(
            &["/__shardc__/dtlto/a.bc".to_string()],
            "/__shardc__/ws",
            "x86_64-unknown-linux-gnu",
            THIN_LINK_EMIT_SUBDIR,
            &roots,
            &digests,
        )
        .unwrap();

        let mock_bwrap = tmp.path().join("mock-bwrap-cache-fallback");
        write_mock_bwrap_script(
            &mock_bwrap,
            r#"
bind_host=""
has_cache=0
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--bind" ]; then
    if [ "$3" = "/__shardc__/tl-cache" ]; then
      has_cache=1
    else
      bind_host="$2"
    fi
    shift 3
    continue
  fi
  if [ "$1" = "--summary-cache-dir" ]; then
    has_cache=1
  fi
  shift
done
if [ "$has_cache" -ne 0 ]; then
  echo 'unexpected cache arg on fallback' >&2
  exit 1
fi
echo '{}' > "$bind_host/dist-file.json"
exit 0
"#,
        );

        // Symlink to a real dir must be rejected and fall back to None.
        let real_target = tmp.path().join("real-target-dir");
        fs::create_dir_all(&real_target).unwrap();
        let symlink_cache = tmp.path().join("symlink-cache");
        symlink(&real_target, &symlink_cache).unwrap();

        let spec = ThinLinkBwrapSpec {
            bwrap_bin: &mock_bwrap,
            thin_link_bin: &thin_link_bin,
            roots: &roots,
            dtlto_host_dir: &dtlto_dir,
            emit_host_dir: &emit_dir,
            emit_subdir_name: THIN_LINK_EMIT_SUBDIR,
            manifest: &manifest,
            threads: 4,
            timeout: Duration::from_secs(10),
            summary_cache_host_dir: Some(&symlink_cache),
            libllvm_dir: None,
        };
        assert!(matches!(
            run_thin_link_in_bwrap(&spec),
            ThinLinkOutcome::Success { .. }
        ));

        // prune_thin_link_summary_cache on symlink dir returns default stats and doesn't touch target.
        fs::write(real_target.join("keep.tlcache"), vec![b'k'; 50]).unwrap();
        assert_eq!(
            prune_thin_link_summary_cache(&symlink_cache, 10, Duration::from_secs(0)),
            ThinLinkCachePruneStats::default()
        );
        assert!(real_target.join("keep.tlcache").is_file());

        // When under max_bytes, total_bytes_after == total_bytes_before and future tmp is kept.
        let future_tmp = real_target.join(".future.tlcache.tmp.1.1");
        fs::write(&future_tmp, b"future").unwrap();
        fs::File::options()
            .write(true)
            .open(&future_tmp)
            .unwrap()
            .set_modified(SystemTime::now() + Duration::from_secs(300))
            .unwrap();
        assert_eq!(
            prune_thin_link_summary_cache(&real_target, 100, Duration::from_secs(0)),
            ThinLinkCachePruneStats {
                total_bytes_before: 50,
                total_bytes_after: 50,
                removed_entries: 0,
                removed_stale_tmps: 0,
            }
        );
        assert!(future_tmp.is_file());
    }

    #[test]
    fn build_bwrap_args_mounts_libllvm_dir_ro_when_outside_forbidden_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let (job_dir, rustc_sysroot) = setup_job_dirs(tmp.path());
        let llvm_bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&llvm_bin_dir).unwrap();
        let real_bin = llvm_bin_dir.join("shardc-thin-link-23");
        fs::write(&real_bin, b"#!/bin/sh\n").unwrap();

        let temp_llvm_lib = tmp.path().join("custom-llvm-lib");
        fs::create_dir_all(&temp_llvm_lib).unwrap();

        let manifest_host = tmp.path().join("tl-manifest.json");
        fs::write(&manifest_host, b"{}").unwrap();

        let dtlto_dir = job_dir.join("dtlto");
        let emit_dir = job_dir.join("emit");
        let roots = test_roots(&job_dir, &rustc_sysroot);

        let mut digests = HashMap::new();
        digests.insert("a.bc".to_string(), ("a".repeat(64), 64));
        let manifest = build_thin_link_manifest(
            &["/__shardc__/dtlto/a.bc".to_string()],
            "/__shardc__/ws",
            "x86_64-unknown-linux-gnu",
            THIN_LINK_EMIT_SUBDIR,
            &roots,
            &digests,
        )
        .unwrap();

        let spec_custom = ThinLinkBwrapSpec {
            bwrap_bin: Path::new("/usr/bin/bwrap"),
            thin_link_bin: &real_bin,
            roots: &roots,
            dtlto_host_dir: &dtlto_dir,
            emit_host_dir: &emit_dir,
            emit_subdir_name: THIN_LINK_EMIT_SUBDIR,
            manifest: &manifest,
            threads: 4,
            timeout: Duration::from_secs(THIN_LINK_TIMEOUT_SECS),
            summary_cache_host_dir: None,
            libllvm_dir: Some(&temp_llvm_lib),
        };
        let args_custom = build_thin_link_bwrap_args(&spec_custom, &manifest_host).unwrap();
        let sep_custom = args_custom.iter().position(|a| a == "--").unwrap();
        let canon_llvm_lib_str = fs::canonicalize(&temp_llvm_lib)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            args_custom[..sep_custom]
                .windows(3)
                .any(|w| w == ["--ro-bind", &canon_llvm_lib_str, &canon_llvm_lib_str]),
            "expected --ro-bind for libllvm_dir {canon_llvm_lib_str} in {args_custom:?}"
        );

        let spec_forbidden = ThinLinkBwrapSpec {
            libllvm_dir: Some(Path::new("/tmp")),
            ..spec_custom
        };
        let args_forbidden = build_thin_link_bwrap_args(&spec_forbidden, &manifest_host).unwrap();
        let sep_forbidden = args_forbidden.iter().position(|a| a == "--").unwrap();
        assert!(
            !args_forbidden[..sep_forbidden]
                .windows(3)
                .any(|w| w == ["--ro-bind", "/tmp", "/tmp"]),
            "forbidden root /tmp must NOT be RO-bound: {args_forbidden:?}"
        );
    }

    #[test]
    fn validate_thin_link_s3_uri_and_sha256_enforce_strict_patterns() {
        assert!(
            validate_thin_link_s3_uri(
                "s3://shardc-cas-us-east-1-123/worker-releases/shardc-thin-link-23-abc.zst"
            )
            .is_ok()
        );
        assert!(
            validate_thin_link_s3_uri(
                "s3://shardc-cas-us-east-1-123/worker-releases/subdir/tool_1.0.zst"
            )
            .is_ok()
        );

        // Rejects wrong scheme, missing bucket/key, `..`, `//`, wrong prefix, trailing slash, spaces.
        for bad_uri in [
            "https://shardc-cas/worker-releases/bin.zst",
            "s3://ab/worker-releases/bin.zst",
            "s3://shardc-cas/other-prefix/bin.zst",
            "s3://shardc-cas/worker-releases/",
            "s3://shardc-cas/worker-releases/foo/",
            "s3://shardc-cas/worker-releases/../secret.zst",
            "s3://shardc-cas/worker-releases//bin.zst",
            "s3://shardc..cas/worker-releases/bin.zst",
            "s3://-badbucket/worker-releases/bin.zst",
            "s3://BadBucket/worker-releases/bin.zst",
            "s3://shardc-cas/worker-releases/bin name.zst",
        ] {
            assert!(
                validate_thin_link_s3_uri(bad_uri).is_err(),
                "expected URI rejection for {bad_uri:?}"
            );
        }

        // SHA-256 must be exactly 64 lowercase hex chars.
        let valid_sha = "0123456789abcdef".repeat(4);
        assert!(is_valid_sha256_hex(&valid_sha));
        assert!(!is_valid_sha256_hex(&valid_sha.to_uppercase()));
        assert!(!is_valid_sha256_hex(&valid_sha[..63]));
        assert!(!is_valid_sha256_hex(&format!("{valid_sha}a")));
        assert!(!is_valid_sha256_hex(&format!("{}g", &valid_sha[..63])));
    }

    #[test]
    fn bootstrap_thin_link_bin_verifies_sha256_across_rename_and_reuses_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path().join("work");
        let payload = b"#!/bin/sh\necho shardc-thin-link LLVM version 23.1.8\n";
        let zst_bytes = zstd::stream::encode_all(payload.as_slice(), 1).unwrap();
        let staged_zst = tmp.path().join("payload.zst");
        fs::write(&staged_zst, &zst_bytes).unwrap();

        let expected_sha = sha256_hex_reader(&mut payload.as_slice()).unwrap();

        // Mock `aws` CLI that simulates `aws s3 cp` replacing destination via rename!
        let mock_aws = tmp.path().join("mock-aws");
        write_mock_bwrap_script(
            &mock_aws,
            &format!(
                r#"
dest=""
for arg in "$@"; do
  dest="$arg"
done
tmp_dl="${{dest}}.download"
cp {:?} "$tmp_dl"
mv -f "$tmp_dl" "$dest"
"#,
                staged_zst
            ),
        );

        let uri = "s3://shardc-cas-us-east-1-123/worker-releases/shardc-thin-link-23-test.zst";

        // 1. Fail-closed on SHA-256 mismatch.
        let wrong_sha = "f".repeat(64);
        assert_eq!(
            bootstrap_thin_link_bin_from_s3_inner(&work_dir, uri, &wrong_sha, &mock_aws, false),
            None
        );
        assert!(!work_dir.join("bin/shardc-thin-link").exists());

        // 2. Succeeds on valid SHA-256, sets 0755, and writes exact payload.
        let bin_path =
            bootstrap_thin_link_bin_from_s3_inner(&work_dir, uri, &expected_sha, &mock_aws, false)
                .expect("bootstrap should succeed");
        assert_eq!(bin_path, work_dir.join("bin/shardc-thin-link"));
        assert_eq!(fs::read(&bin_path).unwrap(), payload);
        let mode = fs::metadata(&bin_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);

        // 3. Cached reuse succeeds without invoking aws (pass nonexistent aws path).
        let cached = bootstrap_thin_link_bin_from_s3_inner(
            &work_dir,
            uri,
            &expected_sha,
            Path::new("/nonexistent/aws"),
            false,
        )
        .expect("cached bootstrap should succeed");
        assert_eq!(cached, bin_path);
    }

    #[test]
    fn build_manifest_accepts_gcc_collect2_plugin_and_dwo_dir_flags() {
        let tmp = tempfile::tempdir().unwrap();
        let roots = test_roots(tmp.path(), tmp.path());
        let digests = HashMap::new();
        let lld_args: Vec<String> = [
            "-plugin",
            "/usr/libexec/gcc/x86_64-linux-gnu/15/liblto_plugin.so",
            "-plugin-opt=/usr/libexec/gcc/x86_64-linux-gnu/15/lto-wrapper",
            "-plugin-opt=-fresolution=/tmp/cczfxUYz.res",
            "-plugin-opt=-pass-through=-lgcc",
            "-plugin-opt=dwo_dir=/__shardc__/emit/dwo",
            "--build-id",
            "--eh-frame-hdr",
            "-m",
            "elf_x86_64",
            "--hash-style=gnu",
            "--as-needed",
            "-dynamic-linker",
            "/lib64/ld-linux-x86-64.so.2",
            "-pie",
            "-z",
            "now",
            "-z",
            "relro",
            "--gc-sections",
            "--no-threads",
            "/__shardc__/dtlto/mod0.bc",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let m = build_thin_link_manifest(
            &lld_args,
            "/__shardc__/ws",
            "x86_64-unknown-linux-gnu",
            THIN_LINK_EMIT_SUBDIR,
            &roots,
            &digests,
        )
        .expect("GCC collect2 -plugin/-plugin-opt flags should be accepted");
        assert!(m.is_pie);
        assert!(m.gc_sections);

        // Non-GCC/unknown plugins must still be rejected.
        let mut bad_args = lld_args;
        bad_args[1] = "/tmp/custom_plugin.so".to_string();
        assert!(
            build_thin_link_manifest(
                &bad_args,
                "/__shardc__/ws",
                "x86_64-unknown-linux-gnu",
                THIN_LINK_EMIT_SUBDIR,
                &roots,
                &digests,
            )
            .is_err()
        );
    }

    #[test]
    fn build_manifest_expands_libgcc_s_group_script_with_dash_l() {
        let tmp = tempfile::tempdir().unwrap();
        let job_dir = tmp.path().join("job");
        let native_dir = job_dir.join("native");
        fs::create_dir_all(&native_dir).unwrap();
        fs::write(
            native_dir.join("libgcc_s.so"),
            "/* GNU ld script */\nGROUP ( libgcc_s.so.1 -lgcc )\n",
        )
        .unwrap();
        fs::write(native_dir.join("libgcc_s.so.1"), b"\x7fELFdummyso").unwrap();
        fs::write(native_dir.join("libgcc.a"), b"!<arch>\ndummyar").unwrap();

        let roots = test_roots(&job_dir, tmp.path());
        let digests = HashMap::new();
        let lld_args: Vec<String> = [
            "-L",
            "/__shardc__/native",
            "/__shardc__/dtlto/mod0.bc",
            "-lgcc_s",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let m = build_thin_link_manifest(
            &lld_args,
            "/__shardc__/ws",
            "x86_64-unknown-linux-gnu",
            THIN_LINK_EMIT_SUBDIR,
            &roots,
            &digests,
        )
        .expect("libgcc_s.so GROUP script should expand cleanly");

        let paths: Vec<&str> = m.inputs.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/__shardc__/dtlto/mod0.bc",
                "/__shardc__/native/libgcc_s.so.1",
                "/__shardc__/native/libgcc.a",
            ]
        );
    }

    #[test]
    fn format_compact_thin_link_stats_parses_full_line() {
        let line = "shardc-thin-link: stats modules=1630 scan_ms=0.00 resolve_ms=143.63 summary_ms=88.26 analyze_ms=246.48 emit_ms=40.27 cache_hits=1630 cache_misses=0";
        assert_eq!(
            format_compact_thin_link_stats(line).as_deref(),
            Some("r144,s88,a246,e40,h1630,m0")
        );
    }

    #[test]
    fn format_compact_thin_link_stats_rejects_missing_or_invalid_fields() {
        assert_eq!(format_compact_thin_link_stats(""), None);
        assert_eq!(
            format_compact_thin_link_stats(
                "other-tool: stats resolve_ms=1 summary_ms=2 analyze_ms=3 emit_ms=4 cache_hits=5 cache_misses=6"
            ),
            None
        );
        assert_eq!(
            format_compact_thin_link_stats(
                "shardc-thin-link: stats resolve_ms=1 summary_ms=2 analyze_ms=3 emit_ms=4 cache_hits=5"
            ),
            None
        );
        assert_eq!(
            format_compact_thin_link_stats(
                "shardc-thin-link: stats resolve_ms=-1.0 summary_ms=2 analyze_ms=3 emit_ms=4 cache_hits=5 cache_misses=6"
            ),
            None
        );
        assert_eq!(
            format_compact_thin_link_stats(
                "shardc-thin-link: stats resolve_ms=NaN summary_ms=2 analyze_ms=3 emit_ms=4 cache_hits=5 cache_misses=6"
            ),
            None
        );
        assert_eq!(
            format_compact_thin_link_stats(
                "shardc-thin-link: stats resolve_ms=inf summary_ms=2 analyze_ms=3 emit_ms=4 cache_hits=5 cache_misses=6"
            ),
            None
        );
    }

    #[test]
    fn format_compact_thin_link_stats_handles_analyze_sub_stages() {
        let line = "shardc-thin-link: stats modules=1630 scan_ms=12.40 resolve_ms=143.63 summary_ms=88.26 analyze_ms=246.48 dead_ms=31.20 import_ms=175.60 post_ms=35.10 emit_ms=40.27 cache_hits=1630 cache_misses=0";
        assert_eq!(
            format_compact_thin_link_stats(line).as_deref(),
            Some("c12,r144,s88,a246(31+176+35),e40,h1630,m0")
        );

        // Partial optional fields fall back cleanly to plain a<analyze>.
        assert_eq!(
            format_compact_thin_link_stats(
                "shardc-thin-link: stats resolve_ms=10 summary_ms=20 analyze_ms=30 dead_ms=5 emit_ms=40 cache_hits=1 cache_misses=2"
            )
            .as_deref(),
            Some("r10,s20,a30,e40,h1,m2")
        );
        assert_eq!(
            format_compact_thin_link_stats(
                "shardc-thin-link: stats resolve_ms=10 summary_ms=20 analyze_ms=30 dead_ms=5 import_ms=15 emit_ms=40 cache_hits=1 cache_misses=2"
            )
            .as_deref(),
            Some("r10,s20,a30,e40,h1,m2")
        );

        // Invalid optional sub-stage values return None.
        assert_eq!(
            format_compact_thin_link_stats(
                "shardc-thin-link: stats resolve_ms=10 summary_ms=20 analyze_ms=30 dead_ms=-1.0 import_ms=15 post_ms=5 emit_ms=40 cache_hits=1 cache_misses=2"
            ),
            None
        );
        assert_eq!(
            format_compact_thin_link_stats(
                "shardc-thin-link: stats resolve_ms=10 summary_ms=20 analyze_ms=30 dead_ms=5 import_ms=NaN post_ms=5 emit_ms=40 cache_hits=1 cache_misses=2"
            ),
            None
        );
        assert_eq!(
            format_compact_thin_link_stats(
                "shardc-thin-link: stats resolve_ms=10 summary_ms=20 analyze_ms=30 dead_ms=5 import_ms=15 post_ms=inf emit_ms=40 cache_hits=1 cache_misses=2"
            ),
            None
        );
    }
}
