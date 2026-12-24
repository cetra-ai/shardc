use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::Context;

pub const ENV_LLD_BIN: &str = "SHARDC_LLD_BIN";
pub const ENV_SYSROOT_DIR: &str = "SHARDC_SYSROOT_DIR";
pub const ENV_RUSTC_SYSROOT: &str = "SHARDC_RUSTC_SYSROOT";
pub const ENV_LLD_FALLBACK_FILE: &str = "SHARDC_LLD_FALLBACK_FILE";
pub const ENV_LLD_BITCODE_IPC_SOCKET: &str = "SHARDC_LLD_BITCODE_IPC_SOCKET";
pub const ENV_LLD_BITCODE_ERROR_FILE: &str = "SHARDC_LLD_BITCODE_ERROR_FILE";
pub const ENV_LLD_THREADS: &str = "SHARDC_LLD_THREADS";
pub const ENV_LLD_BOOST_IPC_SOCKET: &str = "SHARDC_LLD_BOOST_IPC_SOCKET";
pub const ENV_LLD_DTLTO_IPC_SOCKET: &str = "SHARDC_LLD_DTLTO_IPC_SOCKET";
pub const ENV_LLD_DTLTO_DIR: &str = "SHARDC_LLD_DTLTO_DIR";
pub const ENV_LLD_DTLTO_HELPER: &str = "SHARDC_LLD_DTLTO_HELPER";
pub const ENV_LLD_DTLTO_FALLBACK_SENTINEL: &str = "SHARDC_LLD_DTLTO_FALLBACK_SENTINEL";
pub const ENV_LLD_DTLTO_TRANSPARENT: &str = "SHARDC_LLD_DTLTO_TRANSPARENT";
pub const ENV_LLD_DTLTO_EXTRACT_EMBEDDED: &str = "SHARDC_LLD_DTLTO_EXTRACT_EMBEDDED";
pub const ENV_LLD_DTLTO_HOST_STAGE: &str = "SHARDC_LLD_DTLTO_HOST_STAGE";
pub const ENV_LLD_MOLD_BIN: &str = "SHARDC_LLD_MOLD_BIN";
pub const DTLTO_REMOTE_COMPILER_MARKER: &str = "/__shardc__/dtlto-clang";
pub const DEFAULT_LINK_BOOST_SLOTS: u32 = 48;
pub const LLD_DRIVER_BIN_NAME: &str = "shardc-lld-driver";

const MAX_RSP_DEPTH: usize = 8;
const MAX_RSP_EXPANDED_BYTES: usize = 16 * 1024 * 1024;
const DRIVER_RSP_THRESHOLD_BYTES: usize = 64 * 1024;
const MAX_BITCODE_IPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_LLD_BOOST_IPC_RESPONSE_BYTES: usize = 4096;
pub const MAX_DTLTO_IPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const ENV_LLD_DTLTO_MOLD_HANDOFF_FILE: &str = "SHARDC_LLD_DTLTO_MOLD_HANDOFF_FILE";
const DTLTO_MOLD_HANDOFF_EXIT_CODE: i32 = 42;
const MAX_CAPTURED_LLD_STDERR_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DtltoMoldHandoffPayload {
    rewritten_args: Vec<String>,
    #[serde(default)]
    resumed_threads: u32,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LldDtltoIpcRequest {
    StageInputs {
        lld_args: Vec<String>,
        cwd: String,
        extract_embedded_llvmbc: bool,
        #[serde(default)]
        mold_handoff_capable: bool,
    },
    ThinLink {
        lld_args: Vec<String>,
        cwd: String,
    },
    Distribute { dist_file_path: String },
    ResetForLldDtltoFallback { reason: String },
    CleanupForFallback { reason: String },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LldDtltoIpcResponse {
    pub ok: bool,
    #[serde(default)]
    pub fallback_whole_link: bool,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub rewritten_args: Vec<String>,
    #[serde(default)]
    pub staged_bitcode_count: usize,
    #[serde(default)]
    pub staged_native_count: usize,
    #[serde(default)]
    pub staged_total_bytes: u64,
    #[serde(default)]
    pub prelink_cache_hit: bool,
    #[serde(default)]
    pub handoff_to_mold: bool,
    #[serde(default)]
    pub resumed_threads: u32,
    #[serde(default)]
    pub dist_file_path: String,
}

impl LldDtltoIpcResponse {
    pub fn ok_empty() -> Self {
        Self {
            ok: true,
            fallback_whole_link: false,
            error: String::new(),
            rewritten_args: Vec::new(),
            staged_bitcode_count: 0,
            staged_native_count: 0,
            staged_total_bytes: 0,
            prelink_cache_hit: false,
            handoff_to_mold: false,
            resumed_threads: 0,
            dist_file_path: String::new(),
        }
    }

    pub fn err(fallback_whole_link: bool, error: impl Into<String>) -> Self {
        Self {
            ok: false,
            fallback_whole_link,
            error: error.into(),
            rewritten_args: Vec::new(),
            staged_bitcode_count: 0,
            staged_native_count: 0,
            staged_total_bytes: 0,
            prelink_cache_hit: false,
            handoff_to_mold: false,
            resumed_threads: 0,
            dist_file_path: String::new(),
        }
    }
}

#[derive(Clone, Copy)]
struct DtltoDriverConfig<'a> {
    ipc_sock: &'a Path,
    dtlto_dir: &'a Path,
    helper: &'a Path,
    fallback_sentinel: Option<&'a Path>,
    transparent_dtlto: bool,
    extract_embedded_llvmbc: bool,
    host_stage: bool,
    mold_bin: Option<&'a Path>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct LldLinkBoostRequest {
    pub desired_threads: u32,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct LldLinkBoostResponse {
    pub threads: u32,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct LldBitcodeSwapRequest {
    pub bitcode_objects: Vec<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct LldBitcodeSwapResponse {
    pub ok: bool,
    pub replacements: HashMap<String, String>,
    pub error: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum LldDriverError {
    #[error("invalid driver environment: {0}")]
    InvalidEnv(String),
    #[error("failed expanding response file {path}: {reason}")]
    ResponseFile { path: String, reason: String },
    #[error("unsupported linker flag for client virtual sysroot: {0}")]
    UnsupportedFlag(String),
    #[error("client virtual sysroot does not include non-PIE CRT objects")]
    MissingNonPieCrt,
    #[error("unsupported client virtual sysroot flavor: {0}")]
    UnsupportedFlavor(String),
    #[error("invalid client virtual sysroot metadata: {0}")]
    InvalidMetadata(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkFlavor {
    Pie,
    NonPie,
    Shared,
}

/// Atomically creates or updates `<canonical_bin_dir>/shardc-lld-driver` pointing to
/// absolutized `self_exe` (unique temp symlink + rename, mirroring `ensure_rustdoc_wrapper_symlink`).
/// After `std::fs::create_dir_all(bin_dir)`, canonicalizes `bin_dir` via `std::fs::canonicalize`
/// so the returned path is always absolute (working even when worker `--data-dir` is relative and
/// `LocalProcessExecutor` runs `rustc` with `.current_dir(&sandbox.src_dir)`), and absolutizes
/// `self_exe` (`if self_exe.is_relative() { current_dir()?.join(self_exe) }`) before symlinking.
pub fn ensure_lld_driver_symlink(bin_dir: &Path, self_exe: &Path) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(bin_dir).with_context(|| {
        format!(
            "failed to create worker bin directory {}",
            bin_dir.display()
        )
    })?;
    let canonical_bin_dir = std::fs::canonicalize(bin_dir).with_context(|| {
        format!(
            "failed to canonicalize worker bin directory {}",
            bin_dir.display()
        )
    })?;
    let abs_self_exe = if self_exe.is_relative() {
        std::env::current_dir()
            .context("failed to read current_dir for lld driver symlink")?
            .join(self_exe)
    } else {
        self_exe.to_path_buf()
    };

    let link_path = canonical_bin_dir.join(LLD_DRIVER_BIN_NAME);
    if std::fs::read_link(&link_path).ok().as_deref() == Some(abs_self_exe.as_path()) {
        return Ok(link_path);
    }

    let tmp_path = canonical_bin_dir.join(format!(
        ".{LLD_DRIVER_BIN_NAME}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::os::unix::fs::symlink(&abs_self_exe, &tmp_path).with_context(|| {
        format!(
            "failed to create temporary lld driver symlink {} -> {}",
            tmp_path.display(),
            abs_self_exe.display()
        )
    })?;
    if let Err(err) = std::fs::rename(&tmp_path, &link_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to install lld driver symlink {} -> {}",
                link_path.display(),
                abs_self_exe.display()
            )
        });
    }
    Ok(link_path)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop {
                    out.pop();
                } else if !out.has_root() {
                    out.push(Component::ParentDir.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn is_msvc_posix_abs_path(arg: &str) -> bool {
    let Some(rest) = arg.strip_prefix('/') else {
        return false;
    };
    let before_colon = rest.split_once(':').map_or(rest, |(head, _)| head);
    before_colon.contains('/')
}

fn decode_response_file_bytes(
    buf: &[u8],
    path: &str,
    is_msvc: bool,
) -> Result<String, LldDriverError> {
    if is_msvc && buf.starts_with(&[0xFF, 0xFE]) {
        let body = &buf[2..];
        if !body.len().is_multiple_of(2) {
            return Err(LldDriverError::ResponseFile {
                path: path.to_string(),
                reason: "odd byte length in UTF-16LE response file".to_string(),
            });
        }
        let units: Vec<u16> = body
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        return String::from_utf16(&units).map_err(|e| LldDriverError::ResponseFile {
            path: path.to_string(),
            reason: format!("invalid UTF-16LE: {e}"),
        });
    }
    let utf8_bytes = buf.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(buf);
    String::from_utf8(utf8_bytes.to_vec()).map_err(|e| LldDriverError::ResponseFile {
        path: path.to_string(),
        reason: format!("invalid UTF-8: {e}"),
    })
}

fn parse_msvc_response_file(contents: &str, path: &str) -> Result<Vec<String>, LldDriverError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_quotes = false;
    let mut chars = contents.chars().peekable();

    while let Some(ch) = chars.next() {
        if !in_quotes && ch.is_ascii_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut current));
                in_token = false;
            }
            continue;
        }

        in_token = true;
        match ch {
            '\\' => {
                let mut bs_count = 1usize;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    bs_count += 1;
                }
                if chars.peek() == Some(&'"') {
                    chars.next();
                    for _ in 0..(bs_count / 2) {
                        current.push('\\');
                    }
                    if !bs_count.is_multiple_of(2) {
                        current.push('"');
                    } else {
                        in_quotes = !in_quotes;
                    }
                } else {
                    for _ in 0..bs_count {
                        current.push('\\');
                    }
                }
            }
            '"' => {
                in_quotes = !in_quotes;
            }
            c => current.push(c),
        }
    }

    if in_quotes {
        return Err(LldDriverError::ResponseFile {
            path: path.to_string(),
            reason: "unterminated double-quoted string".to_string(),
        });
    }
    if in_token {
        tokens.push(current);
    }

    Ok(tokens)
}

pub fn format_msvc_response_file(args: &[String]) -> String {
    let mut out = String::with_capacity(args.iter().map(|a| a.len() + 3).sum());
    for (idx, arg) in args.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let needs_quotes = arg.is_empty() || arg.chars().any(|c| c.is_ascii_whitespace() || c == '"');
        if !needs_quotes {
            out.push_str(arg);
            continue;
        }
        out.push('"');
        let mut bs_count = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                bs_count += 1;
            } else if ch == '"' {
                for _ in 0..(bs_count * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                bs_count = 0;
            } else {
                for _ in 0..bs_count {
                    out.push('\\');
                }
                bs_count = 0;
                out.push(ch);
            }
        }
        for _ in 0..(bs_count * 2) {
            out.push('\\');
        }
        out.push('"');
    }
    out
}

fn parse_gnu_response_file(contents: &str, path: &str) -> Result<Vec<String>, LldDriverError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut chars = contents.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch.is_ascii_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut current));
                in_token = false;
            }
            continue;
        }

        in_token = true;
        match ch {
            '\'' => loop {
                match chars.next() {
                    Some('\'') => break,
                    Some(c) => current.push(c),
                    None => {
                        return Err(LldDriverError::ResponseFile {
                            path: path.to_string(),
                            reason: "unterminated single-quoted string".to_string(),
                        });
                    }
                }
            },
            '"' => loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => match chars.next() {
                        Some(escaped) => current.push(escaped),
                        None => {
                            return Err(LldDriverError::ResponseFile {
                                path: path.to_string(),
                                reason: "dangling escape inside double-quoted string".to_string(),
                            });
                        }
                    },
                    Some(c) => current.push(c),
                    None => {
                        return Err(LldDriverError::ResponseFile {
                            path: path.to_string(),
                            reason: "unterminated double-quoted string".to_string(),
                        });
                    }
                }
            },
            '\\' => {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                } else {
                    return Err(LldDriverError::ResponseFile {
                        path: path.to_string(),
                        reason: "dangling trailing backslash".to_string(),
                    });
                }
            }
            c => current.push(c),
        }
    }

    if in_token {
        tokens.push(current);
    }

    Ok(tokens)
}

fn expand_args_recursive(
    args: &[String],
    depth: usize,
    total_bytes: &mut usize,
    active_files: &mut HashSet<PathBuf>,
    prev_skips_at: &mut bool,
    is_msvc: bool,
    base_dir: Option<&Path>,
    out: &mut Vec<String>,
) -> Result<(), LldDriverError> {
    for arg in args {
        if !*prev_skips_at
            && let Some(rsp_path_str) = arg.strip_prefix('@')
            && !rsp_path_str.is_empty()
        {
            if depth >= MAX_RSP_DEPTH {
                return Err(LldDriverError::ResponseFile {
                    path: rsp_path_str.to_string(),
                    reason: format!("nesting depth exceeded {MAX_RSP_DEPTH}"),
                });
            }
            let rsp_path = match base_dir {
                Some(dir) if Path::new(rsp_path_str).is_relative() => dir.join(rsp_path_str),
                _ => PathBuf::from(rsp_path_str),
            };
            let canon = std::fs::canonicalize(&rsp_path).map_err(|e| LldDriverError::ResponseFile {
                path: rsp_path_str.to_string(),
                reason: e.to_string(),
            })?;
            if !active_files.insert(canon.clone()) {
                return Err(LldDriverError::ResponseFile {
                    path: rsp_path_str.to_string(),
                    reason: "response file cycle detected".to_string(),
                });
            }

            let read_res = (|| -> Result<Vec<String>, LldDriverError> {
                let file = File::open(&canon).map_err(|e| LldDriverError::ResponseFile {
                    path: rsp_path_str.to_string(),
                    reason: e.to_string(),
                })?;
                let mut buf = Vec::new();
                file.take((MAX_RSP_EXPANDED_BYTES + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| LldDriverError::ResponseFile {
                        path: rsp_path_str.to_string(),
                        reason: e.to_string(),
                    })?;
                if buf.len() > MAX_RSP_EXPANDED_BYTES {
                    return Err(LldDriverError::ResponseFile {
                        path: rsp_path_str.to_string(),
                        reason: format!(
                            "response file size exceeded {MAX_RSP_EXPANDED_BYTES} bytes"
                        ),
                    });
                }
                let text = decode_response_file_bytes(&buf, rsp_path_str, is_msvc)?;
                if is_msvc {
                    parse_msvc_response_file(&text, rsp_path_str)
                } else {
                    parse_gnu_response_file(&text, rsp_path_str)
                }
            })();

            let nested = match read_res {
                Ok(tokens) => tokens,
                Err(e) => {
                    active_files.remove(&canon);
                    return Err(e);
                }
            };
            let expand_res = expand_args_recursive(
                &nested,
                depth + 1,
                total_bytes,
                active_files,
                prev_skips_at,
                is_msvc,
                base_dir,
                out,
            );
            active_files.remove(&canon);
            expand_res?;
        } else {
            *prev_skips_at = !is_msvc
                && !*prev_skips_at
                && matches!(arg.as_str(), "-Xlinker" | "-rpath");
            *total_bytes = total_bytes.saturating_add(arg.len().max(1));
            if *total_bytes > MAX_RSP_EXPANDED_BYTES {
                return Err(LldDriverError::ResponseFile {
                    path: "<expanded>".to_string(),
                    reason: format!(
                        "total expanded argument bytes exceeded {MAX_RSP_EXPANDED_BYTES}"
                    ),
                });
            }
            out.push(arg.clone());
        }
    }
    Ok(())
}

/// Expands GNU `@rsp` response files in `args`, resolving relative `@rsp` paths against `cwd`.
pub(crate) fn expand_gnu_response_files(
    args: &[String],
    cwd: &Path,
) -> Result<Vec<String>, LldDriverError> {
    let mut expanded = Vec::with_capacity(args.len());
    let mut total_bytes = 0usize;
    let mut active_files = HashSet::new();
    let mut prev_skips_at = false;
    expand_args_recursive(
        args,
        0,
        &mut total_bytes,
        &mut active_files,
        &mut prev_skips_at,
        false,
        Some(cwd),
        &mut expanded,
    )?;
    Ok(expanded)
}

fn is_disallowed_thinlto_raw_flag(arg: &str) -> bool {
    let Some(rest) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
        return false;
    };
    if matches!(
        rest,
        "thinlto-distributor"
            | "thinlto-distributor-arg"
            | "thinlto-remote-compiler"
            | "thinlto-remote-compiler-arg"
            | "thinlto-remote-compiler-prepend-arg"
            | "thinlto-index-only"
            | "thinlto-emit-imports-files"
            | "thinlto-emit-index-files"
            | "thinlto-prefix-replace"
            | "thinlto-object-suffix-replace"
            | "thinlto-single-module"
    ) || rest.starts_with("thinlto-distributor=")
        || rest.starts_with("thinlto-distributor-arg=")
        || rest.starts_with("thinlto-remote-compiler=")
        || rest.starts_with("thinlto-remote-compiler-arg=")
        || rest.starts_with("thinlto-remote-compiler-prepend-arg=")
        || rest.starts_with("thinlto-index-only=")
        || rest.starts_with("thinlto-emit-imports-files=")
        || rest.starts_with("thinlto-emit-index-files=")
        || rest.starts_with("thinlto-prefix-replace=")
        || rest.starts_with("thinlto-object-suffix-replace=")
        || rest.starts_with("thinlto-single-module=")
    {
        return true;
    }
    rest.strip_prefix("plugin-opt=")
        .is_some_and(|val| val.starts_with("thinlto-"))
}

fn is_disallowed_raw_ld_flag(arg: &str) -> bool {
    arg.starts_with('@')
        || is_disallowed_thinlto_raw_flag(arg)
        || matches!(
            arg,
            "-static"
                | "--static"
                | "-dn"
                | "-non_shared"
                | "-static-pie"
                | "-r"
                | "-relocatable"
                | "--relocatable"
                | "-T"
                | "-script"
                | "--script"
                | "-default-script"
                | "--default-script"
                | "-dT"
                | "-dynamic-linker"
                | "--dynamic-linker"
                | "-no-dynamic-linker"
                | "--no-dynamic-linker"
                | "-I"
                | "-sysroot"
                | "--sysroot"
        )
        || arg.starts_with("-T")
        || arg.starts_with("-script=")
        || arg.starts_with("--script=")
        || arg.starts_with("-default-script=")
        || arg.starts_with("--default-script=")
        || arg.starts_with("-dT")
        || arg.starts_with("-dynamic-linker=")
        || arg.starts_with("--dynamic-linker=")
        || arg.starts_with("-I")
        || arg.starts_with("-sysroot=")
        || arg.starts_with("--sysroot=")
}

fn is_disallowed_standalone_flag(arg: &str) -> bool {
    matches!(arg, "-nostdlib" | "-nostartfiles") || is_disallowed_raw_ld_flag(arg)
}

fn push_raw_ld_arg(
    arg: &str,
    flavor: &mut LinkFlavor,
    translated_args: &mut Vec<String>,
) -> Result<(), LldDriverError> {
    match arg {
        "-shared" | "--shared" | "-Bshareable" => {
            *flavor = LinkFlavor::Shared;
            Ok(())
        }
        "-pie" | "--pie" | "--pic-executable" => {
            if *flavor != LinkFlavor::Shared {
                *flavor = LinkFlavor::Pie;
            }
            Ok(())
        }
        "-no-pie" | "-nopie" | "--no-pie" => {
            if *flavor != LinkFlavor::Shared {
                *flavor = LinkFlavor::NonPie;
            }
            Ok(())
        }
        _ if is_disallowed_raw_ld_flag(arg) => {
            Err(LldDriverError::UnsupportedFlag(arg.to_string()))
        }
        _ => {
            translated_args.push(arg.to_string());
            Ok(())
        }
    }
}

fn is_single_token_lto_flag(tok: &str) -> bool {
    tok.starts_with("-plugin-opt=")
        || tok.starts_with("--plugin-opt=")
        || tok.starts_with("--lto-")
        || tok.starts_with("-lto-")
        || tok == "-flto"
        || tok.starts_with("-flto=")
}

fn is_two_token_lto_flag(tok: &str) -> bool {
    matches!(tok, "-plugin-opt" | "--plugin-opt")
}

fn is_single_token_dwo_dir_flag(tok: &str) -> bool {
    tok.strip_prefix("-plugin-opt=")
        .or_else(|| tok.strip_prefix("--plugin-opt="))
        .is_some_and(|v| v.starts_with("dwo_dir="))
        || tok.starts_with("-lto-dwo-dir=")
        || tok.starts_with("--lto-dwo-dir=")
}

fn is_two_token_dwo_dir_flag(flag: &str, val: &str) -> bool {
    (is_two_token_lto_flag(flag) && val.starts_with("dwo_dir="))
        || matches!(flag, "-lto-dwo-dir" | "--lto-dwo-dir")
}

fn is_darwin_single_token_lto_flag(tok: &str) -> bool {
    is_single_token_lto_flag(tok)
}

fn is_darwin_two_token_lto_flag(tok: &str) -> bool {
    is_two_token_lto_flag(tok)
        || matches!(
            tok,
            "-lto_library" | "-object_path_lto" | "-cache_path_lto" | "-mllvm"
        )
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

fn absolutize_linker_path(
    raw: &str,
    cwd: Option<&Path>,
    err_tok: &str,
) -> Result<PathBuf, LldDriverError> {
    if raw.is_empty() {
        return Err(LldDriverError::UnsupportedFlag(err_tok.to_string()));
    }
    let p = Path::new(raw);
    let joined = if p.is_relative() {
        let Some(c) = cwd else {
            return Err(LldDriverError::UnsupportedFlag(raw.to_string()));
        };
        c.join(p)
    } else {
        p.to_path_buf()
    };
    Ok(lexical_normalize(&joined))
}

fn absolutize_darwin_path(
    raw: &str,
    cwd: Option<&Path>,
    err_tok: &str,
) -> Result<PathBuf, LldDriverError> {
    absolutize_linker_path(raw, cwd, err_tok)
}

fn is_darwin_paired_flag(tok: &str) -> bool {
    matches!(
        tok,
        "-L" | "-library-path"
            | "--library-path"
            | "-F"
            | "-o"
            | "-l"
            | "-framework"
            | "-weak_framework"
            | "-rpath"
            | "-undefined"
            | "-exported_symbols_list"
            | "-object_path_lto"
            | "-cache_path_lto"
            | "-force_load"
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_darwin_raw_token(
    tok: &str,
    next: Option<&str>,
    cwd: Option<&Path>,
    sandbox_root: &Path,
    rustlib_root: &Path,
    strip_lto_flags: bool,
    translated_args: &mut Vec<String>,
) -> Result<usize, LldDriverError> {
    if strip_lto_flags {
        if is_darwin_single_token_lto_flag(tok) {
            return Ok(1);
        }
        if is_darwin_two_token_lto_flag(tok) {
            return Ok(if next.is_some() { 2 } else { 1 });
        }
    }
    let confine_to_sandbox = |raw: &str, err_tok: &str| -> Result<String, LldDriverError> {
        let norm = absolutize_darwin_path(raw, cwd, err_tok)?;
        if norm.starts_with(sandbox_root) {
            Ok(norm.to_string_lossy().into_owned())
        } else {
            Err(LldDriverError::UnsupportedFlag(err_tok.to_string()))
        }
    };
    let confine_to_sandbox_or_rustlib =
        |raw: &str, err_tok: &str| -> Result<String, LldDriverError> {
            let norm = absolutize_darwin_path(raw, cwd, err_tok)?;
            if norm.starts_with(sandbox_root) || norm.starts_with(rustlib_root) {
                Ok(norm.to_string_lossy().into_owned())
            } else {
                Err(LldDriverError::UnsupportedFlag(err_tok.to_string()))
            }
        };

    match tok {
        "-L" | "-library-path" | "--library-path" => {
            let Some(dir) = next else {
                return Err(LldDriverError::UnsupportedFlag(tok.to_string()));
            };
            let abs = confine_to_sandbox_or_rustlib(dir, dir)?;
            translated_args.push("-L".to_string());
            translated_args.push(abs);
            return Ok(2);
        }
        "-F" => {
            let Some(dir) = next else {
                return Err(LldDriverError::UnsupportedFlag(tok.to_string()));
            };
            let abs = confine_to_sandbox_or_rustlib(dir, dir)?;
            translated_args.push("-F".to_string());
            translated_args.push(abs);
            return Ok(2);
        }
        "-o" => {
            let Some(path) = next else {
                return Err(LldDriverError::UnsupportedFlag(tok.to_string()));
            };
            let abs = confine_to_sandbox(path, path)?;
            translated_args.push("-o".to_string());
            translated_args.push(abs);
            return Ok(2);
        }
        "-l" => {
            let Some(name) = next else {
                return Err(LldDriverError::UnsupportedFlag(tok.to_string()));
            };
            if !is_valid_darwin_ident(name) {
                return Err(LldDriverError::UnsupportedFlag(format!("-l{name}")));
            }
            translated_args.push(format!("-l{name}"));
            return Ok(2);
        }
        "-framework" | "-weak_framework" => {
            let Some(name) = next else {
                return Err(LldDriverError::UnsupportedFlag(tok.to_string()));
            };
            if !is_valid_darwin_ident(name) {
                return Err(LldDriverError::UnsupportedFlag(format!("{tok} {name}")));
            }
            translated_args.push(tok.to_string());
            translated_args.push(name.to_string());
            return Ok(2);
        }
        "-rpath" => {
            let Some(val) = next else {
                return Err(LldDriverError::UnsupportedFlag(tok.to_string()));
            };
            if !is_valid_darwin_rpath_value(val) {
                return Err(LldDriverError::UnsupportedFlag(format!("-rpath {val}")));
            }
            translated_args.push("-rpath".to_string());
            translated_args.push(val.to_string());
            return Ok(2);
        }
        "-undefined" => {
            let Some(mode) = next else {
                return Err(LldDriverError::UnsupportedFlag(tok.to_string()));
            };
            if mode != "dynamic_lookup" {
                return Err(LldDriverError::UnsupportedFlag(format!("-undefined {mode}")));
            }
            translated_args.push("-undefined".to_string());
            translated_args.push("dynamic_lookup".to_string());
            return Ok(2);
        }
        "-exported_symbols_list" | "-object_path_lto" | "-cache_path_lto" => {
            let Some(path) = next else {
                return Err(LldDriverError::UnsupportedFlag(tok.to_string()));
            };
            let abs = confine_to_sandbox(path, path)?;
            translated_args.push(tok.to_string());
            translated_args.push(abs);
            return Ok(2);
        }
        "-force_load" => {
            let Some(path) = next else {
                return Err(LldDriverError::UnsupportedFlag(tok.to_string()));
            };
            let abs = confine_to_sandbox_or_rustlib(path, path)?;
            translated_args.push("-force_load".to_string());
            translated_args.push(abs);
            return Ok(2);
        }
        _ => {}
    }

    if let Some(dir) = tok
        .strip_prefix("-library-path=")
        .or_else(|| tok.strip_prefix("--library-path="))
    {
        let abs = confine_to_sandbox_or_rustlib(dir, tok)?;
        translated_args.push("-L".to_string());
        translated_args.push(abs);
        return Ok(1);
    }

    if matches!(
        tok,
        "-lto_library"
            | "-lazy_library"
            | "-lazy_framework"
            | "-load_hidden"
            | "-ld_classic"
            | "-ld_new"
    ) || tok.starts_with("-lazy-l")
    {
        return Err(LldDriverError::UnsupportedFlag(tok.to_string()));
    }

    if let Some(dir) = tok.strip_prefix("-L") {
        let abs = confine_to_sandbox_or_rustlib(dir, tok)?;
        translated_args.push("-L".to_string());
        translated_args.push(abs);
        return Ok(1);
    }

    if let Some(dir) = tok.strip_prefix("-F") {
        let abs = confine_to_sandbox_or_rustlib(dir, tok)?;
        translated_args.push("-F".to_string());
        translated_args.push(abs);
        return Ok(1);
    }

    if let Some(name) = tok.strip_prefix("-l") {
        if !is_valid_darwin_ident(name) {
            return Err(LldDriverError::UnsupportedFlag(tok.to_string()));
        }
        translated_args.push(format!("-l{name}"));
        return Ok(1);
    }

    if matches!(
        tok,
        "-dead_strip"
            | "-ObjC"
            | "-all_load"
            | "-no_deduplicate"
            | "-pie"
            | "-s"
            | "-S"
            | "-x"
            | "-no_exported_symbols"
            | "-fixup_chains"
            | "-no_fixup_chains"
            | "-no_adhoc_codesign"
            | "-adhoc_codesign"
            | "-no_warn_duplicate_libraries"
            | "-no_compact_unwind"
    ) {
        translated_args.push(tok.to_string());
        return Ok(1);
    }

    if !tok.starts_with('-') && !tok.starts_with('@') {
        let abs = confine_to_sandbox_or_rustlib(tok, tok)?;
        translated_args.push(abs);
        return Ok(1);
    }

    Err(LldDriverError::UnsupportedFlag(tok.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn translate_darwin_cc_args_to_lld(
    args: &[String],
    lld_bin: &Path,
    sysroot_dir: &Path,
    rustc_sysroot: &Path,
    meta: &crate::client::sysroot::SysrootMetadata,
    strip_lto_flags: bool,
    cwd: Option<&Path>,
) -> Result<(Vec<String>, Vec<String>), LldDriverError> {
    let sdk_version = meta
        .sdk_version
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LldDriverError::InvalidMetadata("missing sdk_version".into()))?;
    let min_macos_version = meta
        .min_macos_version
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LldDriverError::InvalidMetadata("missing min_macos_version".into()))?;
    let arch = meta
        .arch
        .as_deref()
        .filter(|a| *a == "arm64")
        .ok_or_else(|| LldDriverError::InvalidMetadata("expected arch=\"arm64\"".into()))?;

    if !sysroot_dir.is_absolute() {
        return Err(LldDriverError::InvalidEnv(format!(
            "sysroot_dir must be absolute: {}",
            sysroot_dir.display()
        )));
    }
    if !rustc_sysroot.is_absolute() {
        return Err(LldDriverError::InvalidEnv(format!(
            "rustc_sysroot must be absolute: {}",
            rustc_sysroot.display()
        )));
    }
    let norm_sysroot = lexical_normalize(sysroot_dir);
    let Some(parent) = norm_sysroot.parent() else {
        return Err(LldDriverError::InvalidEnv(format!(
            "sysroot_dir has no parent directory: {}",
            sysroot_dir.display()
        )));
    };
    let sandbox_root = lexical_normalize(parent);
    if sandbox_root == Path::new("/") {
        return Err(LldDriverError::InvalidEnv(
            "sysroot_dir parent must not be '/'".to_string(),
        ));
    }
    let rustlib_root = lexical_normalize(&rustc_sysroot.join("lib").join("rustlib"));
    let sdk_root = lexical_normalize(&norm_sysroot.join("sdk"));

    let mut expanded = Vec::with_capacity(args.len());
    let mut total_bytes = 0usize;
    let mut active_files = HashSet::new();
    let mut prev_skips_at = false;
    expand_args_recursive(
        args,
        0,
        &mut total_bytes,
        &mut active_files,
        &mut prev_skips_at,
        false,
        None,
        &mut expanded,
    )?;

    let mut translated_args = Vec::with_capacity(expanded.len());
    let mut i = 0;
    while i < expanded.len() {
        let arg = &expanded[i];

        if strip_lto_flags {
            if is_darwin_single_token_lto_flag(arg) {
                i += 1;
                continue;
            }
            if is_darwin_two_token_lto_flag(arg) {
                if i + 1 < expanded.len() {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
        }

        if matches!(
            arg.as_str(),
            "-nodefaultlibs" | "-m64" | "-m32" | "-static-libgcc" | "-shared-libgcc"
        ) || arg.starts_with("-fuse-ld=")
            || arg.starts_with("-mmacosx-version-min=")
            || arg.starts_with("-mmacos-version-min=")
            || arg.starts_with("-mtargetos=")
        {
            i += 1;
            continue;
        }
        if arg == "-B" {
            if i + 1 < expanded.len() {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with("-B") && arg != "-Bshareable" {
            i += 1;
            continue;
        }
        if arg == "-arch" {
            let Some(val) = expanded.get(i + 1) else {
                return Err(LldDriverError::UnsupportedFlag(arg.clone()));
            };
            if val != "arm64" {
                return Err(LldDriverError::UnsupportedFlag(format!("-arch {val}")));
            }
            i += 2;
            continue;
        }
        if arg == "-isysroot" {
            let Some(path) = expanded.get(i + 1) else {
                return Err(LldDriverError::UnsupportedFlag(arg.clone()));
            };
            let abs = absolutize_darwin_path(path, cwd, path)?;
            if abs != sdk_root {
                return Err(LldDriverError::UnsupportedFlag(format!("-isysroot {path}")));
            }
            i += 2;
            continue;
        }
        if let Some(path) = arg.strip_prefix("-isysroot=") {
            let abs = absolutize_darwin_path(path, cwd, arg)?;
            if abs != sdk_root {
                return Err(LldDriverError::UnsupportedFlag(arg.clone()));
            }
            i += 1;
            continue;
        }
        if arg == "-Xlinker" {
            let Some(next) = expanded.get(i + 1) else {
                return Err(LldDriverError::UnsupportedFlag("-Xlinker".to_string()));
            };
            if strip_lto_flags {
                if is_darwin_single_token_lto_flag(next) {
                    i += 2;
                    continue;
                }
                if is_darwin_two_token_lto_flag(next) {
                    if expanded.get(i + 2).map(String::as_str) == Some("-Xlinker")
                        && expanded.get(i + 3).is_some()
                    {
                        i += 4;
                    } else {
                        i += 2;
                    }
                    continue;
                }
            }
            if is_darwin_paired_flag(next) {
                if expanded.get(i + 2).map(String::as_str) != Some("-Xlinker") {
                    return Err(LldDriverError::UnsupportedFlag(next.clone()));
                }
                let Some(val) = expanded.get(i + 3) else {
                    return Err(LldDriverError::UnsupportedFlag(next.clone()));
                };
                handle_darwin_raw_token(
                    next,
                    Some(val.as_str()),
                    cwd,
                    &sandbox_root,
                    &rustlib_root,
                    strip_lto_flags,
                    &mut translated_args,
                )?;
                i += 4;
                continue;
            }
            handle_darwin_raw_token(
                next,
                None,
                cwd,
                &sandbox_root,
                &rustlib_root,
                strip_lto_flags,
                &mut translated_args,
            )?;
            i += 2;
            continue;
        }
        if let Some(wl_rest) = arg.strip_prefix("-Wl,") {
            let parts: Vec<&str> = wl_rest.split(',').collect();
            if parts.iter().any(|p| p.is_empty()) {
                return Err(LldDriverError::UnsupportedFlag(arg.clone()));
            }
            let mut j = 0;
            while j < parts.len() {
                let consumed = handle_darwin_raw_token(
                    parts[j],
                    parts.get(j + 1).copied(),
                    cwd,
                    &sandbox_root,
                    &rustlib_root,
                    strip_lto_flags,
                    &mut translated_args,
                )?;
                j += consumed;
            }
            i += 1;
            continue;
        }

        let consumed = handle_darwin_raw_token(
            arg,
            expanded.get(i + 1).map(String::as_str),
            cwd,
            &sandbox_root,
            &rustlib_root,
            strip_lto_flags,
            &mut translated_args,
        )?;
        i += consumed;
    }

    let prefix_args = if lld_bin.file_name().and_then(|n| n.to_str()) == Some("rust-lld") {
        vec!["-flavor".to_string(), "darwin".to_string()]
    } else {
        Vec::new()
    };

    let mut lld_args = Vec::with_capacity(
        8 + translated_args.len() + meta.ext_dirs.len() * 2 + meta.framework_dirs.len() * 2,
    );
    lld_args.push("-arch".to_string());
    lld_args.push(arch.to_string());
    lld_args.push("-platform_version".to_string());
    lld_args.push("macos".to_string());
    lld_args.push(min_macos_version.to_string());
    lld_args.push(sdk_version.to_string());
    lld_args.push("-syslibroot".to_string());
    lld_args.push(sdk_root.to_string_lossy().into_owned());
    lld_args.extend(translated_args);
    for ext_dir in &meta.ext_dirs {
        lld_args.push("-L".to_string());
        lld_args.push(norm_sysroot.join(ext_dir).to_string_lossy().into_owned());
    }
    for fw_dir in &meta.framework_dirs {
        lld_args.push("-F".to_string());
        lld_args.push(norm_sysroot.join(fw_dir).to_string_lossy().into_owned());
    }

    Ok((prefix_args, lld_args))
}

pub fn generate_msvc_vfs_overlay_yaml(roots: &[PathBuf]) -> Result<String, LldDriverError> {
    let mut seen_roots = HashSet::new();
    let mut root_entries = Vec::new();

    for root in roots {
        let norm_root = lexical_normalize(root);
        if !norm_root.is_absolute() || !seen_roots.insert(norm_root.clone()) {
            continue;
        }
        if !norm_root.is_dir() {
            continue;
        }
        let canon_root = match std::fs::canonicalize(&norm_root) {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(LldDriverError::InvalidEnv(format!(
                    "failed canonicalizing VFS overlay root {}: {e}",
                    norm_root.display()
                )));
            }
        };

        let read_dir = match std::fs::read_dir(&norm_root) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(LldDriverError::InvalidEnv(format!(
                    "failed reading VFS overlay root {}: {e}",
                    norm_root.display()
                )));
            }
        };

        let mut files: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in read_dir {
            let entry = entry_res.map_err(|e| {
                LldDriverError::InvalidEnv(format!(
                    "failed iterating VFS overlay root {}: {e}",
                    norm_root.display()
                ))
            })?;
            let Some(file_name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                continue;
            }
            if ft.is_symlink() {
                let Ok(canon_entry) = std::fs::canonicalize(entry.path()) else {
                    continue;
                };
                if !canon_entry.starts_with(&canon_root) || !canon_entry.is_file() {
                    continue;
                }
            } else if !ft.is_file() {
                continue;
            }
            files.push((file_name.clone(), norm_root.join(&file_name)));
        }

        files.sort_by(|a, b| a.0.cmp(&b.0));
        let mut seen_lower = HashSet::with_capacity(files.len());
        let mut contents = Vec::new();
        for (file_name, abs_entry_path) in files {
            if seen_lower.insert(file_name.to_ascii_lowercase()) {
                contents.push(serde_json::json!({
                    "type": "file",
                    "name": file_name,
                    "external-contents": abs_entry_path.to_string_lossy(),
                }));
            }
        }

        root_entries.push(serde_json::json!({
            "type": "directory",
            "name": norm_root.to_string_lossy(),
            "contents": contents,
        }));
    }

    let overlay = serde_json::json!({
        "version": 0,
        "case-sensitive": false,
        "use-external-names": true,
        "roots": root_entries,
    });
    serde_json::to_string(&overlay).map_err(|e| {
        LldDriverError::InvalidEnv(format!("failed serializing VFS overlay JSON: {e}"))
    })
}

fn is_bare_safe_lib_name(s: &str) -> bool {
    crate::toolchain::is_safe_filename(s)
        && s.len() > 4
        && s.as_bytes()[s.len() - 4..].eq_ignore_ascii_case(b".lib")
}

fn is_safe_msvc_symbol(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'$' | b'?'))
}

fn has_bad_msvc_path_chars(s: &str) -> bool {
    s.is_empty()
        || s.contains('\\')
        || s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

#[allow(clippy::too_many_arguments)]
fn translate_msvc_args_to_lld(
    args: &[String],
    lld_bin: &Path,
    sysroot_dir: &Path,
    rustc_sysroot: &Path,
    meta: &crate::client::sysroot::SysrootMetadata,
    strip_lto_flags: bool,
    cwd: Option<&Path>,
) -> Result<(Vec<String>, Vec<String>), LldDriverError> {
    if meta.arch.as_deref() != Some("x64") {
        return Err(LldDriverError::InvalidMetadata(
            "expected arch=\"x64\"".into(),
        ));
    }
    if meta.sdk_lib_dirs.is_empty() {
        return Err(LldDriverError::InvalidMetadata(
            "missing sdk_lib_dirs".into(),
        ));
    }
    if !sysroot_dir.is_absolute() {
        return Err(LldDriverError::InvalidEnv(format!(
            "sysroot_dir must be absolute: {}",
            sysroot_dir.display()
        )));
    }
    if !rustc_sysroot.is_absolute() {
        return Err(LldDriverError::InvalidEnv(format!(
            "rustc_sysroot must be absolute: {}",
            rustc_sysroot.display()
        )));
    }
    let norm_sysroot = lexical_normalize(sysroot_dir);
    let Some(parent) = norm_sysroot.parent() else {
        return Err(LldDriverError::InvalidEnv(format!(
            "sysroot_dir has no parent directory: {}",
            sysroot_dir.display()
        )));
    };
    let sandbox_root = lexical_normalize(parent);
    if sandbox_root == Path::new("/") {
        return Err(LldDriverError::InvalidEnv(
            "sysroot_dir parent must not be '/'".to_string(),
        ));
    }
    let rustlib_root = lexical_normalize(&rustc_sysroot.join("lib").join("rustlib"));

    let mut expanded = Vec::with_capacity(args.len());
    let mut total_bytes = 0usize;
    let mut active_files = HashSet::new();
    let mut prev_skips_at = false;
    expand_args_recursive(
        args,
        0,
        &mut total_bytes,
        &mut active_files,
        &mut prev_skips_at,
        true,
        None,
        &mut expanded,
    )?;

    let confine_to_sandbox = |raw: &str, err_tok: &str| -> Result<String, LldDriverError> {
        if has_bad_msvc_path_chars(raw) {
            return Err(LldDriverError::UnsupportedFlag(err_tok.to_string()));
        }
        let norm = absolutize_linker_path(raw, cwd, err_tok)?;
        if norm.starts_with(&sandbox_root) {
            Ok(norm.to_string_lossy().into_owned())
        } else {
            Err(LldDriverError::UnsupportedFlag(err_tok.to_string()))
        }
    };
    let confine_to_sandbox_or_rustlib =
        |raw: &str, err_tok: &str| -> Result<String, LldDriverError> {
            if has_bad_msvc_path_chars(raw) {
                return Err(LldDriverError::UnsupportedFlag(err_tok.to_string()));
            }
            let norm = absolutize_linker_path(raw, cwd, err_tok)?;
            if norm.starts_with(&sandbox_root) || norm.starts_with(&rustlib_root) {
                Ok(norm.to_string_lossy().into_owned())
            } else {
                Err(LldDriverError::UnsupportedFlag(err_tok.to_string()))
            }
        };

    let mut translated_args = Vec::with_capacity(expanded.len());
    for arg in &expanded {
        if !arg.starts_with('-') && (!arg.starts_with('/') || is_msvc_posix_abs_path(arg)) {
            if arg.starts_with('@') || has_bad_msvc_path_chars(arg) {
                return Err(LldDriverError::UnsupportedFlag(arg.clone()));
            }
            if is_bare_safe_lib_name(arg) {
                translated_args.push(arg.clone());
            } else {
                let confined = confine_to_sandbox_or_rustlib(arg, arg)?;
                translated_args.push(confined);
            }
            continue;
        }

        let Some(body) = arg.strip_prefix('/').or_else(|| arg.strip_prefix('-')) else {
            return Err(LldDriverError::UnsupportedFlag(arg.clone()));
        };
        let (raw_flag, opt_val) = match body.split_once(':') {
            Some((f, v)) => (f, Some(v)),
            None => (body, None),
        };
        if raw_flag.is_empty() || opt_val == Some("") {
            return Err(LldDriverError::UnsupportedFlag(arg.clone()));
        }
        let flag = raw_flag.to_ascii_uppercase();

        if matches!(
            flag.as_str(),
            "VFSOVERLAY"
                | "MANIFESTINPUT"
                | "MANIFESTFILE"
                | "STUB"
                | "WINSYSROOT"
                | "WINSDKDIR"
                | "VCTOOLSDIR"
                | "DIASDKDIR"
                | "REPRODUCE"
                | "LINKREPRO"
                | "LINKREPROFULLPATHRSP"
                | "PDBSTREAM"
                | "PDBSTRIPPED"
                | "THINLTO-DISTRIBUTOR"
                | "THINLTO-REMOTE-COMPILER"
                | "LLDLTOCACHE"
                | "LTO-OBJ-PATH"
                | "CALL-GRAPH-ORDERING-FILE"
                | "ORDER"
                | "MAP"
                | "-TIME-TRACE"
                | "TIME-TRACE"
        ) {
            return Err(LldDriverError::UnsupportedFlag(arg.clone()));
        }

        match (flag.as_str(), opt_val) {
            ("NOLOGO" | "LLDIGNOREENV", None) => continue,
            ("PDBALTPATH", Some(v)) if v.eq_ignore_ascii_case("%_PDB%") => continue,
            ("PDBALTPATH", _) => return Err(LldDriverError::UnsupportedFlag(arg.clone())),
            ("LTCG" | "MLLVM", _) => {
                if strip_lto_flags {
                    continue;
                }
                return Err(LldDriverError::UnsupportedFlag(arg.clone()));
            }
            ("OPT", Some(val))
                if val
                    .split(',')
                    .any(|item| item.to_ascii_uppercase().starts_with("LLDLTO")) =>
            {
                if !strip_lto_flags {
                    return Err(LldDriverError::UnsupportedFlag(arg.clone()));
                }
                let kept: Vec<&str> = val
                    .split(',')
                    .filter(|item| !item.to_ascii_uppercase().starts_with("LLDLTO"))
                    .collect();
                if !kept.is_empty() {
                    let rebuilt = format!("/OPT:{}", kept.join(","));
                    if crate::coordinator::validate::MsvcLinkArgValidator
                        .push_token(&rebuilt)
                        .is_err()
                    {
                        return Err(LldDriverError::UnsupportedFlag(arg.clone()));
                    }
                    translated_args.push(rebuilt);
                }
                continue;
            }
            ("OUT" | "IMPLIB" | "PDB", Some(val)) => {
                let confined = confine_to_sandbox(val, arg)?;
                translated_args.push(format!("/{flag}:{confined}"));
                continue;
            }
            ("LIBPATH" | "DEF" | "NATVIS", Some(val)) => {
                let confined = confine_to_sandbox_or_rustlib(val, arg)?;
                translated_args.push(format!("/{flag}:{confined}"));
                continue;
            }
            ("WHOLEARCHIVE", None) => {
                translated_args.push("/WHOLEARCHIVE".to_string());
                continue;
            }
            ("WHOLEARCHIVE", Some(val)) => {
                if has_bad_msvc_path_chars(val) {
                    return Err(LldDriverError::UnsupportedFlag(arg.clone()));
                }
                if is_bare_safe_lib_name(val) {
                    translated_args.push(format!("/WHOLEARCHIVE:{val}"));
                } else {
                    let confined = confine_to_sandbox_or_rustlib(val, arg)?;
                    translated_args.push(format!("/WHOLEARCHIVE:{confined}"));
                }
                continue;
            }
            _ => {}
        }

        if crate::coordinator::validate::MsvcLinkArgValidator
            .push_token(arg)
            .is_ok()
        {
            translated_args.push(arg.clone());
            continue;
        }

        let extra_allowed = match (flag.as_str(), opt_val) {
            ("NOIMPLIB" | "NOENTRY" | "INTEGRITYCHECK" | "FIXED", None) => true,
            ("SAFESEH", Some(val)) => val.eq_ignore_ascii_case("NO"),
            ("INCLUDE", Some(val)) => is_safe_msvc_symbol(val),
            ("ALTERNATENAME", Some(val)) => val
                .split_once('=')
                .is_some_and(|(lhs, rhs)| is_safe_msvc_symbol(lhs) && is_safe_msvc_symbol(rhs)),
            _ => false,
        };
        if !extra_allowed {
            return Err(LldDriverError::UnsupportedFlag(arg.clone()));
        }
        translated_args.push(arg.clone());
    }

    let prefix_args = if lld_bin.file_name().and_then(|n| n.to_str()) == Some("rust-lld") {
        vec!["-flavor".to_string(), "link".to_string()]
    } else {
        Vec::new()
    };

    let mut lld_args = Vec::with_capacity(
        3 + translated_args.len() + meta.ext_dirs.len() + meta.sdk_lib_dirs.len(),
    );
    lld_args.push("/NOLOGO".to_string());
    lld_args.push("/lldignoreenv".to_string());
    lld_args.push("/PDBALTPATH:%_PDB%".to_string());
    lld_args.extend(translated_args);
    for ext_dir in &meta.ext_dirs {
        lld_args.push(format!(
            "/LIBPATH:{}",
            norm_sysroot.join(ext_dir).to_string_lossy()
        ));
    }
    for sdk_lib_dir in &meta.sdk_lib_dirs {
        lld_args.push(format!(
            "/LIBPATH:{}",
            norm_sysroot.join(sdk_lib_dir).to_string_lossy()
        ));
    }

    Ok((prefix_args, lld_args))
}

/// Expands `@<response_file>` arguments (GNU/LLVM quoting: whitespace split, `'...'`, `"..."`
/// with `\"`/`\\`, backslash escapes outside quotes, max nesting depth 8, max expanded total
/// bytes 16 MiB) and translates `rustc` cc-flavor arguments into raw `ld.lld` / `ld64.lld`
/// arguments strictly rooted in `sysroot_dir` and `rustc_sysroot` (ZERO host `/usr/lib` paths!).
///
/// Returns `(prefix_args, lld_args)`:
/// - `prefix_args` is `vec!["-flavor", "gnu"]` (Linux) or `vec!["-flavor", "darwin"]` (Darwin)
///   when `lld_bin` basename is `"rust-lld"`, else `vec![]`.
///   `prefix_args` MUST ALWAYS be passed directly on `Command::args` (NEVER inside `@<rsp>`,
///   because LLVM `lld::lldMain` parses `-flavor` BEFORE expanding response files!).
/// - `lld_args` contains all remaining linker flags, eligible for GNU-quoted `@<rsp>` batching.
pub fn translate_cc_args_to_lld(
    args: &[String],
    lld_bin: &Path,
    sysroot_dir: &Path,
    rustc_sysroot: &Path,
    meta: &crate::client::sysroot::SysrootMetadata,
) -> Result<(Vec<String>, Vec<String>), LldDriverError> {
    translate_cc_args_to_lld_with_options(args, lld_bin, sysroot_dir, rustc_sysroot, meta, false)
}

/// Like [`translate_cc_args_to_lld`], additionally stripping LTO linker-plugin flags when
/// `strip_lto_flags` is `true` (used during Shard 0 bitcode `.o` swap linking).
pub fn translate_cc_args_to_lld_with_options(
    args: &[String],
    lld_bin: &Path,
    sysroot_dir: &Path,
    rustc_sysroot: &Path,
    meta: &crate::client::sysroot::SysrootMetadata,
    strip_lto_flags: bool,
) -> Result<(Vec<String>, Vec<String>), LldDriverError> {
    translate_cc_args_to_lld_with_cwd(
        args,
        lld_bin,
        sysroot_dir,
        rustc_sysroot,
        meta,
        strip_lto_flags,
        None,
    )
}

/// Like `translate_cc_args_to_lld_with_options`, additionally resolving relative paths
/// against `cwd` (required on Darwin because `lld` is spawned inside an empty worker-owned
/// `current_dir` to neutralize `@rpath`/`@loader_path`/`@executable_path` response-file expansion).
pub fn translate_cc_args_to_lld_with_cwd(
    args: &[String],
    lld_bin: &Path,
    sysroot_dir: &Path,
    rustc_sysroot: &Path,
    meta: &crate::client::sysroot::SysrootMetadata,
    strip_lto_flags: bool,
    cwd: Option<&Path>,
) -> Result<(Vec<String>, Vec<String>), LldDriverError> {
    let pt_interp = match meta.flavor {
        crate::client::sysroot::SysrootFlavor::Linux => meta
            .pt_interp
            .as_deref()
            .ok_or_else(|| LldDriverError::InvalidMetadata("missing pt_interp".into()))?,
        crate::client::sysroot::SysrootFlavor::Darwin => {
            return translate_darwin_cc_args_to_lld(
                args,
                lld_bin,
                sysroot_dir,
                rustc_sysroot,
                meta,
                strip_lto_flags,
                cwd,
            );
        }
        crate::client::sysroot::SysrootFlavor::WindowsMsvc => {
            return translate_msvc_args_to_lld(
                args,
                lld_bin,
                sysroot_dir,
                rustc_sysroot,
                meta,
                strip_lto_flags,
                cwd,
            );
        }
    };
    if !sysroot_dir.is_absolute() {
        return Err(LldDriverError::InvalidEnv(format!(
            "sysroot_dir must be absolute: {}",
            sysroot_dir.display()
        )));
    }
    if !rustc_sysroot.is_absolute() {
        return Err(LldDriverError::InvalidEnv(format!(
            "rustc_sysroot must be absolute: {}",
            rustc_sysroot.display()
        )));
    }
    let norm_sysroot = lexical_normalize(sysroot_dir);
    let Some(parent) = norm_sysroot.parent() else {
        return Err(LldDriverError::InvalidEnv(format!(
            "sysroot_dir has no parent directory: {}",
            sysroot_dir.display()
        )));
    };
    let sandbox_root = lexical_normalize(parent);
    if sandbox_root == Path::new("/") {
        return Err(LldDriverError::InvalidEnv(
            "sysroot_dir parent must not be '/'".to_string(),
        ));
    }
    let rustlib_root = lexical_normalize(&rustc_sysroot.join("lib").join("rustlib"));

    let validate_lib_search_dir = |dir: &str| -> Result<(), LldDriverError> {
        let p = Path::new(dir);
        if !p.is_absolute() {
            return Err(LldDriverError::UnsupportedFlag(format!("-L{dir}")));
        }
        let norm = lexical_normalize(p);
        if norm.starts_with(&sandbox_root) || norm.starts_with(&rustlib_root) {
            Ok(())
        } else {
            Err(LldDriverError::UnsupportedFlag(format!("-L{dir}")))
        }
    };

    let mut expanded = Vec::with_capacity(args.len());
    let mut total_bytes = 0usize;
    let mut active_files = HashSet::new();
    let mut prev_skips_at = false;
    expand_args_recursive(
        args,
        0,
        &mut total_bytes,
        &mut active_files,
        &mut prev_skips_at,
        false,
        None,
        &mut expanded,
    )?;

    let mut flavor = LinkFlavor::NonPie;
    let mut translated_args = Vec::with_capacity(expanded.len());

    let mut i = 0;
    while i < expanded.len() {
        let arg = &expanded[i];

        if strip_lto_flags {
            if is_single_token_lto_flag(arg) {
                i += 1;
                continue;
            }
            if is_two_token_lto_flag(arg) {
                if i + 1 < expanded.len() {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
        }

        // Strip GCC-only driver flags.
        if matches!(
            arg.as_str(),
            "-m64" | "-m32" | "-nodefaultlibs" | "-static-libgcc" | "-shared-libgcc"
        ) || arg.starts_with("-fuse-ld=")
        {
            i += 1;
            continue;
        }
        if arg == "-B" {
            if i + 1 < expanded.len() {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with("-B") && arg != "-Bshareable" {
            i += 1;
            continue;
        }

        // Translate GCC driver flags.
        match arg.as_str() {
            "-rdynamic" => {
                translated_args.push("--export-dynamic".to_string());
                i += 1;
                continue;
            }
            "-pthread" => {
                translated_args.push("-lpthread".to_string());
                i += 1;
                continue;
            }
            "-shared" | "--shared" | "-Bshareable" => {
                flavor = LinkFlavor::Shared;
                i += 1;
                continue;
            }
            "-pie" | "--pie" | "--pic-executable" => {
                if flavor != LinkFlavor::Shared {
                    flavor = LinkFlavor::Pie;
                }
                i += 1;
                continue;
            }
            "-no-pie" | "-nopie" | "--no-pie" => {
                if flavor != LinkFlavor::Shared {
                    flavor = LinkFlavor::NonPie;
                }
                i += 1;
                continue;
            }
            "-L" | "-library-path" | "--library-path" => {
                let Some(dir) = expanded.get(i + 1) else {
                    return Err(LldDriverError::UnsupportedFlag(arg.clone()));
                };
                validate_lib_search_dir(dir)?;
                translated_args.push("-L".to_string());
                translated_args.push(dir.clone());
                i += 2;
                continue;
            }
            "-Xlinker" => {
                let Some(next) = expanded.get(i + 1) else {
                    return Err(LldDriverError::UnsupportedFlag("-Xlinker".to_string()));
                };
                if strip_lto_flags {
                    if is_single_token_lto_flag(next) {
                        i += 2;
                        continue;
                    }
                    if is_two_token_lto_flag(next) {
                        if expanded.get(i + 2).map(String::as_str) == Some("-Xlinker")
                            && expanded.get(i + 3).is_some()
                        {
                            i += 4;
                        } else {
                            i += 2;
                        }
                        continue;
                    }
                }
                if is_two_token_lto_flag(next) {
                    if expanded.get(i + 2).map(String::as_str) == Some("-Xlinker")
                        && let Some(val) = expanded.get(i + 3)
                        && val.starts_with("thinlto-")
                    {
                        return Err(LldDriverError::UnsupportedFlag(format!("{next} {val}")));
                    }
                    if let Some(val) = expanded.get(i + 2)
                        && val.starts_with("thinlto-")
                    {
                        return Err(LldDriverError::UnsupportedFlag(format!("{next} {val}")));
                    }
                }
                if matches!(
                    next.as_str(),
                    "-L" | "-library-path" | "--library-path"
                ) {
                    if expanded.get(i + 2).map(String::as_str) != Some("-Xlinker") {
                        return Err(LldDriverError::UnsupportedFlag(next.clone()));
                    }
                    let Some(dir) = expanded.get(i + 3) else {
                        return Err(LldDriverError::UnsupportedFlag(next.clone()));
                    };
                    validate_lib_search_dir(dir)?;
                    translated_args.push("-L".to_string());
                    translated_args.push(dir.clone());
                    i += 4;
                    continue;
                }
                if let Some(dir) = next
                    .strip_prefix("-L")
                    .filter(|d| !d.is_empty())
                    .or_else(|| next.strip_prefix("-library-path="))
                    .or_else(|| next.strip_prefix("--library-path="))
                {
                    validate_lib_search_dir(dir)?;
                    translated_args.push(next.clone());
                    i += 2;
                    continue;
                }
                push_raw_ld_arg(next, &mut flavor, &mut translated_args)?;
                i += 2;
                continue;
            }
            _ => {}
        }

        if let Some(dir) = arg
            .strip_prefix("-L")
            .filter(|d| !d.is_empty())
            .or_else(|| arg.strip_prefix("-library-path="))
            .or_else(|| arg.strip_prefix("--library-path="))
        {
            validate_lib_search_dir(dir)?;
            translated_args.push(arg.clone());
            i += 1;
            continue;
        }

        if let Some(wl_rest) = arg.strip_prefix("-Wl,") {
            let parts: Vec<&str> = wl_rest.split(',').collect();
            let mut j = 0;
            while j < parts.len() {
                let tok = parts[j];
                if strip_lto_flags {
                    if is_single_token_lto_flag(tok) {
                        j += 1;
                        continue;
                    }
                    if is_two_token_lto_flag(tok) {
                        if j + 1 < parts.len() {
                            j += 2;
                        } else {
                            j += 1;
                        }
                        continue;
                    }
                }
                if is_two_token_lto_flag(tok)
                    && let Some(&val) = parts.get(j + 1)
                    && val.starts_with("thinlto-")
                {
                    return Err(LldDriverError::UnsupportedFlag(format!("{tok} {val}")));
                }
                if matches!(tok, "-L" | "-library-path" | "--library-path") {
                    let Some(&dir) = parts.get(j + 1) else {
                        return Err(LldDriverError::UnsupportedFlag(tok.to_string()));
                    };
                    validate_lib_search_dir(dir)?;
                    translated_args.push("-L".to_string());
                    translated_args.push(dir.to_string());
                    j += 2;
                    continue;
                }
                if let Some(dir) = tok
                    .strip_prefix("-L")
                    .filter(|d| !d.is_empty())
                    .or_else(|| tok.strip_prefix("-library-path="))
                    .or_else(|| tok.strip_prefix("--library-path="))
                {
                    validate_lib_search_dir(dir)?;
                    translated_args.push(tok.to_string());
                    j += 1;
                    continue;
                }
                push_raw_ld_arg(tok, &mut flavor, &mut translated_args)?;
                j += 1;
            }
            i += 1;
            continue;
        }

        if is_two_token_lto_flag(arg)
            && let Some(val) = expanded.get(i + 1)
            && val.starts_with("thinlto-")
        {
            return Err(LldDriverError::UnsupportedFlag(format!("{arg} {val}")));
        }

        if is_disallowed_standalone_flag(arg) {
            return Err(LldDriverError::UnsupportedFlag(arg.clone()));
        }

        translated_args.push(arg.clone());
        i += 1;
    }

    for w in translated_args.windows(2) {
        if is_two_token_lto_flag(&w[0]) && w[1].starts_with("thinlto-") {
            return Err(LldDriverError::UnsupportedFlag(format!(
                "{} {}",
                w[0], w[1]
            )));
        }
    }

    let mut filtered_args = Vec::with_capacity(translated_args.len());
    let mut k = 0;
    while k < translated_args.len() {
        if is_single_token_dwo_dir_flag(&translated_args[k]) {
            k += 1;
            continue;
        }
        if k + 1 < translated_args.len()
            && is_two_token_dwo_dir_flag(&translated_args[k], &translated_args[k + 1])
        {
            k += 2;
            continue;
        }
        if matches!(translated_args[k].as_str(), "-lto-dwo-dir" | "--lto-dwo-dir") {
            k += 1;
            continue;
        }
        filtered_args.push(std::mem::take(&mut translated_args[k]));
        k += 1;
    }
    let translated_args = filtered_args;

    let prefix_args = if lld_bin.file_name().and_then(|n| n.to_str()) == Some("rust-lld") {
        vec!["-flavor".to_string(), "gnu".to_string()]
    } else {
        Vec::new()
    };

    let crt_dir = sysroot_dir.join("crt");
    let lib_dir = sysroot_dir.join("lib");

    let mut lld_args = Vec::with_capacity(translated_args.len() + 14);
    lld_args.push(format!("--sysroot={}", sysroot_dir.display()));

    let (prelude, epilogue): (Vec<PathBuf>, Vec<PathBuf>) = match flavor {
        LinkFlavor::Shared => {
            lld_args.push("-shared".to_string());
            (
                vec![crt_dir.join("crti.o"), crt_dir.join("crtbeginS.o")],
                vec![crt_dir.join("crtendS.o"), crt_dir.join("crtn.o")],
            )
        }
        LinkFlavor::Pie => {
            lld_args.push("-pie".to_string());
            lld_args.push(format!("--dynamic-linker={pt_interp}"));
            (
                vec![
                    crt_dir.join("Scrt1.o"),
                    crt_dir.join("crti.o"),
                    crt_dir.join("crtbeginS.o"),
                ],
                vec![crt_dir.join("crtendS.o"), crt_dir.join("crtn.o")],
            )
        }
        LinkFlavor::NonPie => {
            if !meta.has_non_pie_crt {
                return Err(LldDriverError::MissingNonPieCrt);
            }
            lld_args.push(format!("--dynamic-linker={pt_interp}"));
            (
                vec![
                    crt_dir.join("crt1.o"),
                    crt_dir.join("crti.o"),
                    crt_dir.join("crtbegin.o"),
                ],
                vec![crt_dir.join("crtend.o"), crt_dir.join("crtn.o")],
            )
        }
    };

    for obj in prelude {
        lld_args.push(obj.to_string_lossy().into_owned());
    }
    lld_args.extend(translated_args);
    for ext_dir in &meta.ext_dirs {
        lld_args.push("-L".to_string());
        lld_args.push(sysroot_dir.join(ext_dir).to_string_lossy().into_owned());
    }
    lld_args.push("-L".to_string());
    lld_args.push(lib_dir.to_string_lossy().into_owned());
    for obj in epilogue {
        lld_args.push(obj.to_string_lossy().into_owned());
    }

    Ok((prefix_args, lld_args))
}

/// Formats `args` as a GNU libiberty response file (wrapping each arg in `"..."` with `\` -> `\\`
/// and `"` -> `\"` escapes, separated by `\n`) compatible with `ld.lld @<rsp>`.
pub fn format_gnu_response_file(args: &[String]) -> String {
    let mut out = String::with_capacity(args.iter().map(|a| a.len() + 3).sum());
    for (idx, arg) in args.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push('"');
        for ch in arg.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                _ => out.push(ch),
            }
        }
        out.push('"');
    }
    out
}

fn is_value_taking_lld_flag(arg: &str) -> bool {
    crate::worker::rlib_unpack::is_value_taking_gnu_lld_flag(arg)
        || matches!(
            arg,
            "-arch"
                | "-syslibroot"
                | "-F"
                | "-framework"
                | "-weak_framework"
                | "-undefined"
                | "-exported_symbols_list"
                | "-object_path_lto"
                | "-cache_path_lto"
                | "-force_load"
        )
}

fn collect_bitcode_object_arg_indices(
    lld_args: &[String],
    cwd: &Path,
    flavor: crate::client::sysroot::SysrootFlavor,
) -> Vec<(usize, PathBuf)> {
    let is_msvc = flavor == crate::client::sysroot::SysrootFlavor::WindowsMsvc;
    let mut out = Vec::new();
    let mut i = 0;
    while i < lld_args.len() {
        let arg = &lld_args[i];
        if !is_msvc {
            if arg == "-platform_version" {
                i += 4;
                continue;
            }
            if is_value_taking_lld_flag(arg) {
                i += 2;
                continue;
            }
        }
        let is_positional = if is_msvc {
            !arg.starts_with('-') && (!arg.starts_with('/') || is_msvc_posix_abs_path(arg))
        } else {
            !arg.starts_with('-')
        };
        if is_positional {
            let path = Path::new(arg);
            let is_obj_ext = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| {
                    if is_msvc {
                        let lower = n.to_ascii_lowercase();
                        lower.ends_with(".o") || lower.ends_with(".obj")
                    } else {
                        n.ends_with(".o")
                    }
                });
            if is_obj_ext {
                let abs_path = if path.is_relative() {
                    cwd.join(path)
                } else {
                    path.to_path_buf()
                };
                if let Ok(mut file) = File::open(&abs_path) {
                    let mut header = [0u8; 32];
                    let mut read = 0usize;
                    while read < header.len() {
                        match file.read(&mut header[read..]) {
                            Ok(0) => break,
                            Ok(n) => read += n,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => {
                                read = 0;
                                break;
                            }
                        }
                    }
                    if crate::worker::bitcode::is_llvm_bitcode_bytes(&header[..read]) {
                        out.push((i, abs_path));
                    }
                }
            }
        }
        i += 1;
    }
    out
}

fn record_fallback_and_report(fallback_file: Option<&Path>, msg: &str, code: i32) -> i32 {
    if let Some(path) = fallback_file {
        let _ = std::fs::write(path, msg);
    }
    eprintln!("{LLD_DRIVER_BIN_NAME}: {msg}");
    code
}

fn record_bitcode_error_and_report(
    bitcode_err_file: Option<&Path>,
    msg: &str,
    code: i32,
) -> i32 {
    if let Some(path) = bitcode_err_file {
        let _ = std::fs::write(path, msg);
    }
    eprintln!("{LLD_DRIVER_BIN_NAME}: {msg}");
    code
}

fn swap_bitcode_objects_over_uds(
    sock_path: &Path,
    bitcode_objects: Vec<String>,
) -> Result<HashMap<String, String>, String> {
    let mut stream = UnixStream::connect(sock_path).map_err(|e| {
        format!(
            "failed connecting to bitcode IPC socket {}: {e}",
            sock_path.display()
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(
        crate::config::DEFAULT_WORKER_JOB_TIMEOUT_SECS,
    )));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(
        crate::config::DEFAULT_WORKER_JOB_TIMEOUT_SECS,
    )));

    let req = LldBitcodeSwapRequest { bitcode_objects };
    let mut payload = serde_json::to_string(&req)
        .map_err(|e| format!("failed serializing bitcode swap request: {e}"))?;
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed sending bitcode swap request: {e}"))?;

    let mut reader = BufReader::new(stream.take(MAX_BITCODE_IPC_RESPONSE_BYTES as u64 + 1));
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("failed reading bitcode swap response: {e}"))?;
    if n == 0 {
        return Err("bitcode IPC socket closed before response".to_string());
    }
    if line.len() > MAX_BITCODE_IPC_RESPONSE_BYTES {
        return Err("bitcode swap response exceeded 4 MiB limit".to_string());
    }
    let resp: LldBitcodeSwapResponse = serde_json::from_str(line.trim_end_matches(['\r', '\n']))
        .map_err(|e| format!("invalid bitcode swap response JSON: {e}"))?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "bitcode swap failed without error message".to_string()));
    }
    Ok(resp.replacements)
}

fn request_link_boost_over_uds(sock_path: &Path, desired_threads: u32) -> Result<u32, String> {
    let mut stream = UnixStream::connect(sock_path).map_err(|e| {
        format!(
            "failed connecting to lld boost IPC socket {}: {e}",
            sock_path.display()
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let req = LldLinkBoostRequest { desired_threads };
    let mut payload = serde_json::to_string(&req)
        .map_err(|e| format!("failed serializing lld boost request: {e}"))?;
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed sending lld boost request: {e}"))?;

    let mut reader = BufReader::new(stream.take(MAX_LLD_BOOST_IPC_RESPONSE_BYTES as u64 + 1));
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("failed reading lld boost response: {e}"))?;
    if n == 0 {
        return Err("lld boost IPC socket closed before response".to_string());
    }
    if line.len() > MAX_LLD_BOOST_IPC_RESPONSE_BYTES {
        return Err("lld boost response exceeded 4 KiB limit".to_string());
    }
    let resp: LldLinkBoostResponse = serde_json::from_str(line.trim_end_matches(['\r', '\n']))
        .map_err(|e| format!("invalid lld boost response JSON: {e}"))?;
    if resp.threads < 1 {
        return Err("lld boost response threads must be >= 1".to_string());
    }
    Ok(resp.threads)
}

fn write_fallback_sentinel(sentinel_path: Option<&Path>, reason: &str) {
    if let Some(path) = sentinel_path {
        let _ = std::fs::write(path, reason);
    }
}

fn write_fallback_sentinel_if_set(reason: &str) {
    let sentinel = std::env::var_os(ENV_LLD_DTLTO_FALLBACK_SENTINEL).filter(|v| !v.is_empty());
    write_fallback_sentinel(sentinel.as_deref().map(Path::new), reason);
}

fn write_mold_handoff_payload_atomic(
    handoff_file: &Path,
    payload: &DtltoMoldHandoffPayload,
) -> Result<(), String> {
    let parent = handoff_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let encoded = serde_json::to_vec(payload)
        .map_err(|e| format!("failed serializing DTLTO mold handoff payload: {e}"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|e| {
        format!(
            "failed creating temp DTLTO mold handoff file in {}: {e}",
            parent.display()
        )
    })?;
    tmp.write_all(&encoded)
        .and_then(|()| tmp.flush())
        .map_err(|e| format!("failed writing DTLTO mold handoff payload: {e}"))?;
    tmp.persist(handoff_file).map_err(|e| {
        format!(
            "failed persisting DTLTO mold handoff payload to {}: {}",
            handoff_file.display(),
            e.error
        )
    })?;
    Ok(())
}

fn send_dtlto_ipc_request(
    sock_path: &Path,
    req: &LldDtltoIpcRequest,
    op_name: &str,
    read_timeout: Option<Duration>,
) -> Result<LldDtltoIpcResponse, String> {
    let mut stream = UnixStream::connect(sock_path).map_err(|e| {
        format!(
            "failed connecting to DTLTO IPC socket {} for {op_name}: {e}",
            sock_path.display()
        )
    })?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| format!("failed setting DTLTO {op_name} write timeout: {e}"))?;
    stream
        .set_read_timeout(read_timeout)
        .map_err(|e| format!("failed setting DTLTO {op_name} read timeout: {e}"))?;

    let mut payload = serde_json::to_string(req)
        .map_err(|e| format!("failed serializing DTLTO {op_name} request: {e}"))?;
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed sending DTLTO {op_name} request: {e}"))?;

    let mut reader = BufReader::new(stream.take(MAX_DTLTO_IPC_RESPONSE_BYTES as u64 + 1));
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("failed reading DTLTO {op_name} response: {e}"))?;
    if n == 0 {
        return Err(format!("DTLTO IPC socket closed before {op_name} response"));
    }
    if line.len() > MAX_DTLTO_IPC_RESPONSE_BYTES {
        return Err(format!(
            "DTLTO {op_name} response exceeded {MAX_DTLTO_IPC_RESPONSE_BYTES} byte limit"
        ));
    }
    serde_json::from_str::<LldDtltoIpcResponse>(line.trim_end_matches(['\r', '\n']))
        .map_err(|e| format!("invalid DTLTO {op_name} response JSON: {e}"))
}

fn distribute_over_uds(
    ipc_sock: &Path,
    dist_file_path: String,
) -> Result<LldDtltoIpcResponse, String> {
    send_dtlto_ipc_request(
        ipc_sock,
        &LldDtltoIpcRequest::Distribute { dist_file_path },
        "distribute",
        None,
    )
}

fn run_dtlto_distributor_inner(
    args: &[String],
    sock_path: Option<&Path>,
    fallback_sentinel: Option<&Path>,
    handoff_file: Option<&Path>,
) -> i32 {
    let Some(raw_dist_path) = args
        .iter()
        .rev()
        .find(|a| !a.is_empty() && !a.starts_with('-'))
    else {
        let msg = "missing dist-file.json argument";
        write_fallback_sentinel(fallback_sentinel, msg);
        eprintln!("{LLD_DRIVER_BIN_NAME} (dtlto): {msg}");
        return 1;
    };

    let dist_file_path = {
        let p = Path::new(raw_dist_path);
        let joined = if p.is_relative() {
            match std::env::current_dir() {
                Ok(cwd) => cwd.join(p),
                Err(e) => {
                    let msg = format!("failed reading current_dir for DTLTO dist file: {e}");
                    write_fallback_sentinel(fallback_sentinel, &msg);
                    eprintln!("{LLD_DRIVER_BIN_NAME} (dtlto): {msg}");
                    return 1;
                }
            }
        } else {
            p.to_path_buf()
        };
        lexical_normalize(&joined).to_string_lossy().into_owned()
    };

    let Some(sock_path) = sock_path else {
        let msg = format!("missing {ENV_LLD_DTLTO_IPC_SOCKET}");
        write_fallback_sentinel(fallback_sentinel, &msg);
        eprintln!("{LLD_DRIVER_BIN_NAME} (dtlto): {msg}");
        return 1;
    };

    let ipc_res = distribute_over_uds(sock_path, dist_file_path);

    match ipc_res {
        Ok(resp) => {
            if resp.ok {
                if resp.handoff_to_mold {
                    let Some(handoff_path) = handoff_file else {
                        let msg = format!(
                            "DTLTO requested mold handoff but {ENV_LLD_DTLTO_MOLD_HANDOFF_FILE} is unset"
                        );
                        write_fallback_sentinel(fallback_sentinel, &msg);
                        eprintln!("{LLD_DRIVER_BIN_NAME} (dtlto): {msg}");
                        return 1;
                    };
                    let payload = DtltoMoldHandoffPayload {
                        rewritten_args: resp.rewritten_args,
                        resumed_threads: resp.resumed_threads,
                    };
                    if let Err(err) = write_mold_handoff_payload_atomic(handoff_path, &payload) {
                        write_fallback_sentinel(fallback_sentinel, &err);
                        eprintln!("{LLD_DRIVER_BIN_NAME} (dtlto): {err}");
                        return 1;
                    }
                    DTLTO_MOLD_HANDOFF_EXIT_CODE
                } else {
                    0
                }
            } else if resp.fallback_whole_link {
                let msg = if resp.error.is_empty() {
                    "DTLTO distribute requested whole-link fallback"
                } else {
                    &resp.error
                };
                write_fallback_sentinel(fallback_sentinel, msg);
                eprintln!("{LLD_DRIVER_BIN_NAME} (dtlto): {msg}");
                1
            } else {
                let msg = if resp.error.is_empty() {
                    "DTLTO distribute failed without whole-link fallback"
                } else {
                    &resp.error
                };
                eprintln!("{LLD_DRIVER_BIN_NAME} (dtlto): {msg}");
                1
            }
        }
        Err(err) => {
            write_fallback_sentinel(fallback_sentinel, &err);
            eprintln!("{LLD_DRIVER_BIN_NAME} (dtlto): {err}");
            1
        }
    }
}

pub fn run_dtlto_distributor_from_args(args: &[String]) -> i32 {
    if std::env::var_os(ENV_LLD_DTLTO_IPC_SOCKET)
        .filter(|v| !v.is_empty())
        .is_none()
    {
        let msg = format!("missing {ENV_LLD_DTLTO_IPC_SOCKET}");
        write_fallback_sentinel_if_set(&msg);
        eprintln!("{LLD_DRIVER_BIN_NAME} (dtlto): {msg}");
        return 1;
    }
    let sock_path = std::env::var_os(ENV_LLD_DTLTO_IPC_SOCKET)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let fallback_sentinel = std::env::var_os(ENV_LLD_DTLTO_FALLBACK_SENTINEL)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let handoff_file = std::env::var_os(ENV_LLD_DTLTO_MOLD_HANDOFF_FILE)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    run_dtlto_distributor_inner(
        args,
        sock_path.as_deref(),
        fallback_sentinel.as_deref(),
        handoff_file.as_deref(),
    )
}

fn send_cleanup_for_fallback_and_wait(sock_path: &Path, reason: &str) {
    let res: Result<(), String> = (|| {
        let mut stream = UnixStream::connect(sock_path).map_err(|e| {
            format!(
                "failed connecting to DTLTO IPC socket {} for cleanup: {e}",
                sock_path.display()
            )
        })?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

        let req = LldDtltoIpcRequest::CleanupForFallback {
            reason: reason.to_string(),
        };
        let mut payload = serde_json::to_string(&req)
            .map_err(|e| format!("failed serializing DTLTO cleanup request: {e}"))?;
        payload.push('\n');
        stream
            .write_all(payload.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| format!("failed sending DTLTO cleanup request: {e}"))?;

        let mut reader = BufReader::new(stream.take(MAX_DTLTO_IPC_RESPONSE_BYTES as u64 + 1));
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed reading DTLTO cleanup response: {e}"))?;
        if n == 0 {
            return Err("DTLTO IPC socket closed before cleanup response".to_string());
        }
        if line.len() > MAX_DTLTO_IPC_RESPONSE_BYTES {
            return Err(format!(
                "DTLTO cleanup response exceeded {MAX_DTLTO_IPC_RESPONSE_BYTES} byte limit"
            ));
        }
        let resp: LldDtltoIpcResponse =
            serde_json::from_str(line.trim_end_matches(['\r', '\n']))
                .map_err(|e| format!("invalid DTLTO cleanup response JSON: {e}"))?;
        if !resp.ok && !resp.error.is_empty() {
            return Err(format!("DTLTO cleanup returned error: {}", resp.error));
        }
        Ok(())
    })();
    if let Err(err) = res {
        eprintln!("{LLD_DRIVER_BIN_NAME} (dtlto): cleanup warning: {err}");
    }
}

fn stage_inputs_over_uds(
    sock_path: &Path,
    lld_args: &[String],
    cwd: &Path,
    extract_embedded_llvmbc: bool,
    mold_handoff_capable: bool,
) -> Result<(crate::worker::rlib_unpack::UnpackRlibsOutcome, bool), crate::worker::rlib_unpack::UnpackRlibsError>
{
    use crate::worker::rlib_unpack::{UnpackRlibsError, UnpackRlibsOutcome};

    let req = LldDtltoIpcRequest::StageInputs {
        lld_args: lld_args.to_vec(),
        cwd: cwd.to_string_lossy().into_owned(),
        extract_embedded_llvmbc,
        mold_handoff_capable,
    };
    let resp = send_dtlto_ipc_request(sock_path, &req, "StageInputs", None)
        .map_err(UnpackRlibsError::Fallback)?;
    if !resp.ok {
        let msg = if resp.error.is_empty() {
            "DTLTO host staging failed".to_string()
        } else {
            resp.error
        };
        return Err(UnpackRlibsError::Fallback(msg));
    }
    Ok((
        UnpackRlibsOutcome {
            rewritten_args: resp.rewritten_args,
            staged_bitcode_count: resp.staged_bitcode_count,
            staged_native_count: resp.staged_native_count,
            staged_total_bytes: resp.staged_total_bytes,
        },
        resp.prelink_cache_hit,
    ))
}

fn request_thin_link_over_uds(
    ipc_sock: &Path,
    lld_args: &[String],
    cwd: &Path,
) -> Result<String, String> {
    let req = LldDtltoIpcRequest::ThinLink {
        lld_args: lld_args.to_vec(),
        cwd: cwd.to_string_lossy().into_owned(),
    };
    let resp = send_dtlto_ipc_request(ipc_sock, &req, "ThinLink", None)?;
    if resp.ok && !resp.dist_file_path.is_empty() {
        Ok(resp.dist_file_path)
    } else if resp.error.is_empty() {
        Err("DTLTO host ThinLink failed".to_string())
    } else {
        Err(resp.error)
    }
}

fn request_reset_for_lld_dtlto_fallback_over_uds(
    ipc_sock: &Path,
    reason: &str,
) -> Result<(), String> {
    let req = LldDtltoIpcRequest::ResetForLldDtltoFallback {
        reason: reason.to_string(),
    };
    let resp = send_dtlto_ipc_request(ipc_sock, &req, "ResetForLldDtltoFallback", None)?;
    if resp.ok {
        Ok(())
    } else if resp.error.is_empty() {
        Err("DTLTO reset for rust-lld fallback failed".to_string())
    } else {
        Err(resp.error)
    }
}

#[derive(serde::Deserialize)]
struct MaterializedDistFileJson {
    #[serde(default)]
    jobs: Vec<MaterializedDistFileJob>,
}

#[derive(serde::Deserialize)]
struct MaterializedDistFileJob {
    #[serde(default)]
    inputs: Vec<String>,
    #[serde(default)]
    outputs: Vec<String>,
}

fn is_lto_only_two_token_flag(arg: &str) -> bool {
    matches!(
        arg,
        "-plugin-opt"
            | "--plugin-opt"
            | "-thinlto-jobs"
            | "--thinlto-jobs"
            | "-thinlto-cache-dir"
            | "--thinlto-cache-dir"
            | "-thinlto-cache-policy"
            | "--thinlto-cache-policy"
            | "-thinlto-prefix-replace"
            | "--thinlto-prefix-replace"
            | "-thinlto-object-suffix-replace"
            | "--thinlto-object-suffix-replace"
            | "-thinlto-distributor"
            | "--thinlto-distributor"
            | "-thinlto-distributor-arg"
            | "--thinlto-distributor-arg"
            | "-thinlto-remote-compiler"
            | "--thinlto-remote-compiler"
            | "-mllvm"
            | "--mllvm"
    )
}

fn is_lto_only_single_token_flag(arg: &str) -> bool {
    arg.starts_with("--thinlto-")
        || arg.starts_with("-thinlto-")
        || arg.starts_with("--lto-")
        || arg.starts_with("-lto-")
        || arg.starts_with("--plugin-opt=")
        || arg.starts_with("-plugin-opt=")
        || arg.starts_with("-mllvm=")
        || arg.starts_with("--mllvm=")
        || arg.starts_with("-flto")
}

fn is_staged_bitcode_arg(arg: &str, bc_prefix: &str) -> bool {
    arg.strip_prefix(bc_prefix)
        .is_some_and(|rest| rest.ends_with(".bc") && !rest.contains('/'))
}

fn rewrite_args_for_materialized_thin_link(
    staged_args: &[String],
    dist_file_path: &Path,
) -> Result<Vec<String>, String> {
    let bytes = std::fs::read(dist_file_path).map_err(|e| {
        format!(
            "failed reading dist-file.json {}: {e}",
            dist_file_path.display()
        )
    })?;
    let dist: MaterializedDistFileJson = serde_json::from_slice(&bytes).map_err(|e| {
        format!(
            "failed parsing dist-file.json {}: {e}",
            dist_file_path.display()
        )
    })?;

    let mut bc_to_obj: HashMap<String, String> = HashMap::with_capacity(dist.jobs.len());
    for (idx, job) in dist.jobs.iter().enumerate() {
        let primary_bc = job
            .inputs
            .first()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("dist-file.json job {idx} missing primary input"))?;
        let output_o = job
            .outputs
            .first()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("dist-file.json job {idx} missing output"))?;
        bc_to_obj.insert(primary_bc.clone(), output_o.clone());
    }

    let mut stripped = Vec::with_capacity(staged_args.len());
    let mut i = 0usize;
    while i < staged_args.len() {
        let arg = &staged_args[i];
        if is_lto_only_two_token_flag(arg) {
            i += if i + 1 < staged_args.len() { 2 } else { 1 };
            continue;
        }
        if is_lto_only_single_token_flag(arg) {
            i += 1;
            continue;
        }
        stripped.push(arg.clone());
        i += 1;
    }

    let bc_prefix = format!(
        "{}/",
        crate::dtlto_validate::DTLTO_CANONICAL_DIR.trim_end_matches('/')
    );
    let mut out = Vec::with_capacity(stripped.len());
    let mut j = 0usize;
    while j < stripped.len() {
        if matches!(stripped[j].as_str(), "--start-lib" | "-start-lib")
            && let Some(end_rel) = stripped[j + 1..]
                .iter()
                .position(|a| matches!(a.as_str(), "--end-lib" | "-end-lib"))
        {
            let end_idx = j + 1 + end_rel;
            let group = &stripped[j + 1..end_idx];
            let mut compiled_objs = Vec::new();
            let mut remaining_lazy = Vec::new();
            for member in group {
                if is_staged_bitcode_arg(member, &bc_prefix) {
                    if let Some(obj_o) = bc_to_obj.get(member) {
                        compiled_objs.push(obj_o.clone());
                    }
                } else {
                    remaining_lazy.push(member.clone());
                }
            }
            out.extend(compiled_objs);
            if !remaining_lazy.is_empty() {
                out.push("--start-lib".to_string());
                out.extend(remaining_lazy);
                out.push("--end-lib".to_string());
            }
            j = end_idx + 1;
            continue;
        }

        let arg = &stripped[j];
        if is_staged_bitcode_arg(arg, &bc_prefix) {
            let Some(obj_o) = bc_to_obj.get(arg) else {
                return Err(format!(
                    "dist-file.json missing output mapping for non-lazy bitcode input {arg:?}"
                ));
            };
            out.push(obj_o.clone());
        } else {
            out.push(arg.clone());
        }
        j += 1;
    }
    Ok(out)
}

fn prepare_mold_args_for_native_link(args: &[String], max_threads: Option<usize>) -> Option<Vec<String>> {
    let mut out = Vec::with_capacity(args.len() + 3);
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if matches!(
            a.as_str(),
            "-T" | "-script"
                | "--script"
                | "-r"
                | "--relocatable"
                | "-default-script"
                | "--default-script"
                | "-dT"
        ) || a.starts_with("-T")
            || a.starts_with("-script=")
            || a.starts_with("--script=")
            || a.starts_with("-default-script=")
            || a.starts_with("--default-script=")
        {
            return None;
        }
        if matches!(
            a.as_str(),
            "-mllvm" | "--mllvm" | "-plugin-opt" | "--plugin-opt" | "--thread-count" | "-thread-count"
        ) {
            i += 2;
            continue;
        }
        if matches!(a.as_str(), "--threads" | "-threads") {
            let next_is_count = args.get(i + 1).is_some_and(|v| {
                matches!(v.as_str(), "all" | "true" | "false")
                    || (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            });
            i += if next_is_count { 2 } else { 1 };
            continue;
        }
        if a.starts_with("-plugin-opt=")
            || a.starts_with("--plugin-opt=")
            || a.starts_with("-mllvm=")
            || a.starts_with("--mllvm=")
            || a.starts_with("--lto-")
            || a.starts_with("-lto-")
            || a.starts_with("--thinlto-")
            || a.starts_with("-thinlto-")
            || a.starts_with("--threads=")
            || a.starts_with("-threads=")
            || a.starts_with("--thread-count=")
            || a.starts_with("-thread-count=")
            || matches!(a.as_str(), "--no-threads" | "-no-threads")
        {
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    out.push("--no-fork".to_string());
    if let Some(threads) = max_threads {
        out.push(format!("--threads={threads}"));
    }
    Some(out)
}

fn spawn_lld_with_optional_rsp(
    lld_bin: &Path,
    prefix_args: &[String],
    lld_args: &[String],
    tmp_dir: &Path,
    flavor: crate::client::sysroot::SysrootFlavor,
    fallback_ref: Option<&Path>,
) -> i32 {
    spawn_lld_with_optional_rsp_with_opts(
        lld_bin,
        prefix_args,
        lld_args,
        tmp_dir,
        flavor,
        fallback_ref,
        None,
        false,
    )
    .0
}

#[allow(clippy::too_many_arguments)]
fn spawn_lld_with_optional_rsp_with_opts(
    lld_bin: &Path,
    prefix_args: &[String],
    lld_args: &[String],
    tmp_dir: &Path,
    flavor: crate::client::sysroot::SysrootFlavor,
    fallback_ref: Option<&Path>,
    mold_handoff_file: Option<&Path>,
    capture_stderr: bool,
) -> (i32, Vec<u8>) {
    let is_darwin = flavor == crate::client::sysroot::SysrootFlavor::Darwin;
    let is_msvc = flavor == crate::client::sysroot::SysrootFlavor::WindowsMsvc;
    let total_bytes: usize = lld_args.iter().map(String::len).sum();
    let mut _rsp_guard: Option<tempfile::NamedTempFile> = None;
    let mut _rsp_dir_guard: Option<tempfile::TempDir> = None;
    let mut _empty_cwd_guard: Option<tempfile::TempDir> = None;

    let mut cmd = Command::new(lld_bin);
    cmd.args(prefix_args);
    if let Some(handoff_path) = mold_handoff_file {
        cmd.env(ENV_LLD_DTLTO_MOLD_HANDOFF_FILE, handoff_path);
    } else {
        cmd.env_remove(ENV_LLD_DTLTO_MOLD_HANDOFF_FILE);
    }
    if is_darwin {
        let empty_cwd = match tempfile::TempDir::new_in(tmp_dir) {
            Ok(d) => d,
            Err(e) => {
                return (
                    record_fallback_and_report(
                        fallback_ref,
                        &format!(
                            "failed creating empty Darwin lld cwd in {}: {e}",
                            tmp_dir.display()
                        ),
                        2,
                    ),
                    Vec::new(),
                );
            }
        };
        cmd.current_dir(empty_cwd.path());
        _empty_cwd_guard = Some(empty_cwd);
    }
    if total_bytes > DRIVER_RSP_THRESHOLD_BYTES {
        if is_darwin {
            let rsp_dir = match tempfile::TempDir::new_in(tmp_dir) {
                Ok(d) => d,
                Err(e) => {
                    return (
                        record_fallback_and_report(
                            fallback_ref,
                            &format!(
                                "failed creating isolated Darwin rsp dir in {}: {e}",
                                tmp_dir.display()
                            ),
                            2,
                        ),
                        Vec::new(),
                    );
                }
            };
            let rsp_path = rsp_dir.path().join("args.rsp");
            let body = format_gnu_response_file(lld_args);
            if let Err(e) = std::fs::write(&rsp_path, body.as_bytes()) {
                return (
                    record_fallback_and_report(
                        fallback_ref,
                        &format!("failed writing lld response file {}: {e}", rsp_path.display()),
                        2,
                    ),
                    Vec::new(),
                );
            }
            cmd.arg(format!("@{}", rsp_path.display()));
            _rsp_dir_guard = Some(rsp_dir);
        } else {
            let mut rsp = match tempfile::NamedTempFile::new_in(tmp_dir) {
                Ok(f) => f,
                Err(e) => {
                    return (
                        record_fallback_and_report(
                            fallback_ref,
                            &format!("failed creating lld response file in {}: {e}", tmp_dir.display()),
                            2,
                        ),
                        Vec::new(),
                    );
                }
            };
            let body = if is_msvc {
                format_msvc_response_file(lld_args)
            } else {
                format_gnu_response_file(lld_args)
            };
            if let Err(e) = rsp.write_all(body.as_bytes()).and_then(|()| rsp.flush()) {
                return (
                    record_fallback_and_report(
                        fallback_ref,
                        &format!("failed writing lld response file: {e}"),
                        2,
                    ),
                    Vec::new(),
                );
            }
            cmd.arg(format!("@{}", rsp.path().display()));
            _rsp_guard = Some(rsp);
        }
    } else {
        cmd.args(lld_args);
    }

    cmd.stdin(Stdio::inherit()).stdout(Stdio::inherit());
    if capture_stderr {
        cmd.stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return (
                    record_fallback_and_report(
                        fallback_ref,
                        &format!("failed spawning {}: {e}", lld_bin.display()),
                        1,
                    ),
                    Vec::new(),
                );
            }
        };
        let stderr_pipe = child.stderr.take();
        let reader_handle = stderr_pipe.map(|mut pipe| {
            std::thread::spawn(move || {
                let mut captured = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if captured.len() < MAX_CAPTURED_LLD_STDERR_BYTES {
                                let take = (MAX_CAPTURED_LLD_STDERR_BYTES - captured.len()).min(n);
                                captured.extend_from_slice(&buf[..take]);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                captured
            })
        });
        let status_res = child.wait();
        let captured = reader_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        match status_res {
            Ok(status) => (status.code().unwrap_or(1), captured),
            Err(e) => {
                if !captured.is_empty() {
                    let _ = std::io::stderr().write_all(&captured);
                    let _ = std::io::stderr().flush();
                }
                (
                    record_fallback_and_report(
                        fallback_ref,
                        &format!("failed waiting on {}: {e}", lld_bin.display()),
                        1,
                    ),
                    Vec::new(),
                )
            }
        }
    } else {
        cmd.stderr(Stdio::inherit());
        match cmd.status() {
            Ok(status) => (status.code().unwrap_or(1), Vec::new()),
            Err(e) => (
                record_fallback_and_report(
                    fallback_ref,
                    &format!("failed spawning {}: {e}", lld_bin.display()),
                    1,
                ),
                Vec::new(),
            ),
        }
    }
}

fn read_required_path_env(name: &str) -> Result<PathBuf, LldDriverError> {
    let val = std::env::var_os(name).filter(|v| !v.is_empty()).ok_or_else(|| {
        LldDriverError::InvalidEnv(format!("missing required environment variable {name}"))
    })?;
    Ok(PathBuf::from(val))
}

fn apply_lld_thread_limit(
    lld_args: &mut Vec<String>,
    max_threads: usize,
    flavor: crate::client::sysroot::SysrootFlavor,
) {
    let mut filtered = Vec::with_capacity(lld_args.len() + 1);
    if flavor == crate::client::sysroot::SysrootFlavor::WindowsMsvc {
        for arg in lld_args.iter() {
            let lower = arg.to_ascii_lowercase();
            if lower.starts_with("/threads:")
                || lower.starts_with("-threads:")
                || lower.starts_with("/opt:lldltojobs=")
                || lower.starts_with("-opt:lldltojobs=")
            {
                continue;
            }
            filtered.push(arg.clone());
        }
        filtered.push(format!("/threads:{}", max_threads.max(1)));
        *lld_args = filtered;
        return;
    }
    let mut i = 0;
    while i < lld_args.len() {
        let arg = &lld_args[i];
        if arg == "--threads"
            || arg == "-threads"
            || arg == "--thinlto-jobs"
            || arg == "-thinlto-jobs"
        {
            if i + 1 < lld_args.len() {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with("--threads=")
            || arg.starts_with("-threads=")
            || arg == "--no-threads"
            || arg == "-no-threads"
            || arg.starts_with("--thinlto-jobs=")
            || arg.starts_with("-thinlto-jobs=")
        {
            i += 1;
            continue;
        }
        filtered.push(arg.clone());
        i += 1;
    }
    filtered.push(format!("--threads={}", max_threads.max(1)));
    *lld_args = filtered;
}

#[allow(clippy::too_many_arguments)]
fn run_dtlto_whole_link_fallback(
    dtlto_cfg: DtltoDriverConfig<'_>,
    reason: &str,
    lld_boost_sock: Option<&Path>,
    initial_max_threads: Option<usize>,
    original_lld_args: &mut Vec<String>,
    lld_bin: &Path,
    prefix_args: &[String],
    tmp_dir: &Path,
    flavor: crate::client::sysroot::SysrootFlavor,
    fallback_ref: Option<&Path>,
) -> i32 {
    if dtlto_cfg.transparent_dtlto {
        eprintln!(
            "{LLD_DRIVER_BIN_NAME} (dtlto): transparent whole-link fallback requested: {reason}"
        );
        send_cleanup_for_fallback_and_wait(dtlto_cfg.ipc_sock, reason);
        write_fallback_sentinel(dtlto_cfg.fallback_sentinel, reason);
        return 1;
    }
    if let Some(sentinel) = dtlto_cfg.fallback_sentinel {
        let _ = std::fs::remove_file(sentinel);
    }
    eprintln!(
        "{LLD_DRIVER_BIN_NAME} (dtlto): falling back to single-worker rust-lld: {reason}"
    );
    send_cleanup_for_fallback_and_wait(dtlto_cfg.ipc_sock, reason);
    let fallback_threads = lld_boost_sock
        .and_then(|boost_sock| {
            request_link_boost_over_uds(boost_sock, DEFAULT_LINK_BOOST_SLOTS)
                .ok()
                .filter(|&t| t >= 1)
                .map(|t| t as usize)
        })
        .or(initial_max_threads);
    if let Some(threads) = fallback_threads {
        apply_lld_thread_limit(original_lld_args, threads, flavor);
    }
    spawn_lld_with_optional_rsp(
        lld_bin,
        prefix_args,
        original_lld_args,
        tmp_dir,
        flavor,
        fallback_ref,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_lld_driver_inner(
    args: &[String],
    lld_bin: &Path,
    sysroot_dir: &Path,
    rustc_sysroot: &Path,
    fallback_ref: Option<&Path>,
    bitcode_ipc_sock: Option<&Path>,
    bitcode_err_file: Option<&Path>,
    mut max_threads: Option<usize>,
    lld_boost_sock: Option<&Path>,
    dtlto: Option<DtltoDriverConfig<'_>>,
) -> i32 {
    let meta = match crate::client::sysroot::load_sysroot_metadata(sysroot_dir) {
        Ok(m) => m,
        Err(e) => {
            return record_fallback_and_report(
                fallback_ref,
                &format!("failed loading sysroot metadata: {e:#}"),
                2,
            );
        }
    };

    let orig_cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            return record_fallback_and_report(
                fallback_ref,
                &format!("failed reading current_dir: {e}"),
                2,
            );
        }
    };

    let (prefix_args, mut lld_args) = match translate_cc_args_to_lld_with_cwd(
        args,
        lld_bin,
        sysroot_dir,
        rustc_sysroot,
        &meta,
        bitcode_ipc_sock.is_some(),
        Some(orig_cwd.as_path()),
    ) {
        Ok(res) => res,
        Err(e) => return record_fallback_and_report(fallback_ref, &e.to_string(), 2),
    };

    if let Some(sock_path) = bitcode_ipc_sock {
        let targets = collect_bitcode_object_arg_indices(&lld_args, &orig_cwd, meta.flavor);
        if !targets.is_empty() {
            let mut seen = HashSet::new();
            let mut bitcode_objects = Vec::new();
            for (_, abs_path) in &targets {
                let s = abs_path.to_string_lossy().into_owned();
                if seen.insert(s.clone()) {
                    bitcode_objects.push(s);
                }
            }
            let replacements = match swap_bitcode_objects_over_uds(sock_path, bitcode_objects) {
                Ok(r) => r,
                Err(msg) => return record_bitcode_error_and_report(bitcode_err_file, &msg, 3),
            };
            for (idx, abs_path) in targets {
                let key = abs_path.to_string_lossy().into_owned();
                let Some(replacement) = replacements.get(&key) else {
                    return record_bitcode_error_and_report(
                        bitcode_err_file,
                        &format!("bitcode swap response missing replacement for {key}"),
                        3,
                    );
                };
                lld_args[idx] = replacement.clone();
            }
        }
    }

    let initial_max_threads = max_threads;
    if let Some(boost_sock) = lld_boost_sock
        && let Ok(threads) = request_link_boost_over_uds(boost_sock, DEFAULT_LINK_BOOST_SLOTS)
        && threads >= 1
    {
        max_threads = Some(threads as usize);
    }

    let tmp_dir = std::env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);

    let dtlto_armed = dtlto.filter(|_| {
        meta.flavor == crate::client::sysroot::SysrootFlavor::Linux
            && bitcode_ipc_sock.is_none()
            && prefix_args.len() == 2
            && prefix_args[0] == "-flavor"
            && prefix_args[1] == "gnu"
    });
    if dtlto_armed.is_none()
        && let Some(dtlto_cfg) = dtlto.filter(|c| c.transparent_dtlto)
    {
        let reason = format!(
            "transparent DTLTO could not arm lld driver (flavor={:?}, bitcode_ipc={})",
            meta.flavor,
            bitcode_ipc_sock.is_some()
        );
        send_cleanup_for_fallback_and_wait(dtlto_cfg.ipc_sock, &reason);
        write_fallback_sentinel(dtlto_cfg.fallback_sentinel, &reason);
        return 1;
    }
    if let Some(dtlto_cfg) = dtlto_armed {
        let mut original_lld_args = lld_args.clone();
        let mold_handoff_capable = dtlto_cfg.host_stage
            && dtlto_cfg.mold_bin.is_some()
            && prepare_mold_args_for_native_link(&original_lld_args, max_threads).is_some();
        let stage_res = if dtlto_cfg.host_stage {
            stage_inputs_over_uds(
                dtlto_cfg.ipc_sock,
                &original_lld_args,
                &orig_cwd,
                dtlto_cfg.extract_embedded_llvmbc,
                mold_handoff_capable,
            )
        } else {
            crate::worker::rlib_unpack::unpack_rlibs_for_dtlto(
                &original_lld_args,
                dtlto_cfg.dtlto_dir,
                crate::dtlto_validate::DTLTO_CANONICAL_DIR,
                crate::worker::rlib_unpack::DEFAULT_MAX_DTLTO_STAGED_BYTES,
                &orig_cwd,
                dtlto_cfg.extract_embedded_llvmbc,
            )
            .map(|o| (o, false))
        };
        match stage_res {
            Ok((outcome, true)) => {
                // Sound ThinLTO pre-link cache hit: all bitcode inputs were replaced with cached
                // native ELF `.o` objects. Link directly with mold (if available) or rust-lld!
                if let Some(mold_bin) = dtlto_cfg.mold_bin
                    && let Some(mold_args) =
                        prepare_mold_args_for_native_link(&outcome.rewritten_args, max_threads)
                {
                    let code = spawn_lld_with_optional_rsp(
                        mold_bin,
                        &[],
                        &mold_args,
                        &tmp_dir,
                        meta.flavor,
                        None,
                    );
                    if code == 0 {
                        return 0;
                    }
                    eprintln!(
                        "{LLD_DRIVER_BIN_NAME} (prelink-cache): mold exited {code}; falling back to rust-lld"
                    );
                }
                let mut native_args = outcome.rewritten_args;
                if let Some(threads) = max_threads {
                    apply_lld_thread_limit(&mut native_args, threads, meta.flavor);
                }
                return spawn_lld_with_optional_rsp(
                    lld_bin,
                    &prefix_args,
                    &native_args,
                    &tmp_dir,
                    meta.flavor,
                    fallback_ref,
                );
            }
            Ok((outcome, false)) if outcome.staged_bitcode_count > 0 => {
                if dtlto_cfg.host_stage
                    && let Ok(dist_file_path) = request_thin_link_over_uds(
                        dtlto_cfg.ipc_sock,
                        &outcome.rewritten_args,
                        &orig_cwd,
                    )
                {
                    if let Some(sentinel) = dtlto_cfg.fallback_sentinel {
                        let _ = std::fs::remove_file(sentinel);
                    }
                    match distribute_over_uds(dtlto_cfg.ipc_sock, dist_file_path.clone()) {
                        Ok(resp) if resp.ok => {
                            let native_threads = if resp.resumed_threads > 0 {
                                Some(resp.resumed_threads as usize)
                            } else {
                                max_threads
                            };
                            let native_args_res = if resp.handoff_to_mold {
                                Ok(resp.rewritten_args)
                            } else {
                                rewrite_args_for_materialized_thin_link(
                                    &outcome.rewritten_args,
                                    Path::new(&dist_file_path),
                                )
                            };
                            match native_args_res {
                                Ok(mut native_args) => {
                                    let mut mold_err_snippet = String::new();
                                    if let Some(mold_bin) = dtlto_cfg.mold_bin
                                        && let Some(mold_args) = prepare_mold_args_for_native_link(
                                            &native_args,
                                            native_threads,
                                        )
                                    {
                                        let (mold_code, mold_stderr) =
                                            spawn_lld_with_optional_rsp_with_opts(
                                                mold_bin,
                                                &[],
                                                &mold_args,
                                                &tmp_dir,
                                                meta.flavor,
                                                None,
                                                None,
                                                true,
                                            );
                                        if mold_code == 0 {
                                            return 0;
                                        }
                                        let s = String::from_utf8_lossy(&mold_stderr);
                                        mold_err_snippet = s
                                            .lines()
                                            .map(str::trim)
                                            .filter(|l| !l.is_empty())
                                            .take(3)
                                            .collect::<Vec<_>>()
                                            .join(" | ");
                                        eprintln!(
                                            "{LLD_DRIVER_BIN_NAME} (dtlto-mold): mold exited {mold_code} ({mold_err_snippet}); falling back to rust-lld"
                                        );
                                    }
                                    if let Some(threads) = native_threads {
                                        apply_lld_thread_limit(
                                            &mut native_args,
                                            threads,
                                            meta.flavor,
                                        );
                                    }
                                    let (lld_code, lld_stderr) =
                                        spawn_lld_with_optional_rsp_with_opts(
                                            lld_bin,
                                            &prefix_args,
                                            &native_args,
                                            &tmp_dir,
                                            meta.flavor,
                                            None,
                                            None,
                                            true,
                                        );
                                    if lld_code == 0 {
                                        return 0;
                                    }
                                    let lld_s = String::from_utf8_lossy(&lld_stderr);
                                    let lld_snippet = lld_s
                                        .lines()
                                        .map(str::trim)
                                        .filter(|l| !l.is_empty())
                                        .take(3)
                                        .collect::<Vec<_>>()
                                        .join(" | ");
                                    let raw_detail = if !lld_snippet.is_empty() {
                                        lld_snippet
                                    } else {
                                        mold_err_snippet
                                    };
                                    let detail = if raw_detail.trim().is_empty() {
                                        format!("code={lld_code}")
                                    } else {
                                        raw_detail.trim().to_string()
                                    };
                                    let stripped = detail
                                        .strip_prefix("rust-lld: error: ")
                                        .or_else(|| detail.strip_prefix("ld.lld: error: "))
                                        .or_else(|| detail.strip_prefix("mold: error: "))
                                        .unwrap_or(&detail)
                                        .trim();
                                    let compact_detail = if stripped.is_empty() {
                                        format!("code={lld_code}")
                                    } else {
                                        stripped.to_string()
                                    };
                                    match request_reset_for_lld_dtlto_fallback_over_uds(
                                        dtlto_cfg.ipc_sock,
                                        &compact_detail,
                                    ) {
                                        Ok(()) => {
                                            eprintln!(
                                                "{LLD_DRIVER_BIN_NAME} (dtlto-thin-link): final native link failed (code={lld_code}): {detail}; falling back to rust-lld DTLTO"
                                            );
                                        }
                                        Err(reset_err) => {
                                            let reason = format!(
                                                "thin-link reset failed ({reset_err}); native link: {detail}"
                                            );
                                            return run_dtlto_whole_link_fallback(
                                                dtlto_cfg,
                                                &reason,
                                                lld_boost_sock,
                                                initial_max_threads,
                                                &mut original_lld_args,
                                                lld_bin,
                                                &prefix_args,
                                                &tmp_dir,
                                                meta.flavor,
                                                fallback_ref,
                                            );
                                        }
                                    }
                                }
                                Err(err) => {
                                    return run_dtlto_whole_link_fallback(
                                        dtlto_cfg,
                                        &err,
                                        lld_boost_sock,
                                        initial_max_threads,
                                        &mut original_lld_args,
                                        lld_bin,
                                        &prefix_args,
                                        &tmp_dir,
                                        meta.flavor,
                                        fallback_ref,
                                    );
                                }
                            }
                        }
                        Ok(resp) if !resp.fallback_whole_link => {
                            let msg = if resp.error.is_empty() {
                                "DTLTO distribute failed without whole-link fallback"
                            } else {
                                &resp.error
                            };
                            eprintln!("{LLD_DRIVER_BIN_NAME} (dtlto): {msg}");
                            return 1;
                        }
                        Ok(resp) => {
                            let reason = if resp.error.is_empty() {
                                "DTLTO distribute requested whole-link fallback".to_string()
                            } else {
                                resp.error
                            };
                            return run_dtlto_whole_link_fallback(
                                dtlto_cfg,
                                &reason,
                                lld_boost_sock,
                                initial_max_threads,
                                &mut original_lld_args,
                                lld_bin,
                                &prefix_args,
                                &tmp_dir,
                                meta.flavor,
                                fallback_ref,
                            );
                        }
                        Err(err) => {
                            return run_dtlto_whole_link_fallback(
                                dtlto_cfg,
                                &err,
                                lld_boost_sock,
                                initial_max_threads,
                                &mut original_lld_args,
                                lld_bin,
                                &prefix_args,
                                &tmp_dir,
                                meta.flavor,
                                fallback_ref,
                            );
                        }
                    }
                }
                let mut dtlto_args = outcome.rewritten_args;
                dtlto_args.push(format!(
                    "--thinlto-distributor={}",
                    dtlto_cfg.helper.display()
                ));
                dtlto_args.push(format!(
                    "--thinlto-distributor-arg={}",
                    crate::cli::INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND
                ));
                dtlto_args.push(format!(
                    "--thinlto-remote-compiler={DTLTO_REMOTE_COMPILER_MARKER}"
                ));
                if let Some(threads) = max_threads {
                    apply_lld_thread_limit(&mut dtlto_args, threads, meta.flavor);
                }
                if let Some(sentinel) = dtlto_cfg.fallback_sentinel {
                    let _ = std::fs::remove_file(sentinel);
                }
                let _handoff_dir_guard = if mold_handoff_capable {
                    tempfile::Builder::new()
                        .prefix("shardc-mold-handoff-")
                        .tempdir_in(&tmp_dir)
                        .ok()
                } else {
                    None
                };
                let handoff_file_path = _handoff_dir_guard
                    .as_ref()
                    .map(|dir| dir.path().join("mold-handoff.json"));
                let (code, captured_stderr) = spawn_lld_with_optional_rsp_with_opts(
                    lld_bin,
                    &prefix_args,
                    &dtlto_args,
                    &tmp_dir,
                    meta.flavor,
                    fallback_ref,
                    handoff_file_path.as_deref(),
                    mold_handoff_capable,
                );
                if code == 0 {
                    if !captured_stderr.is_empty() {
                        let _ = std::io::stderr().write_all(&captured_stderr);
                        let _ = std::io::stderr().flush();
                    }
                    return 0;
                }
                if let Some(ref handoff_path) = handoff_file_path
                    && let Ok(raw) = std::fs::read(handoff_path)
                    && let Ok(payload) = serde_json::from_slice::<DtltoMoldHandoffPayload>(&raw)
                {
                    let _ = std::fs::remove_file(handoff_path);
                    drop(captured_stderr);
                    let mold_threads = if payload.resumed_threads > 0 {
                        Some(payload.resumed_threads as usize)
                    } else {
                        max_threads
                    };
                    if let Some(mold_bin) = dtlto_cfg.mold_bin
                        && let Some(mold_args) =
                            prepare_mold_args_for_native_link(&payload.rewritten_args, mold_threads)
                    {
                        let mold_code = spawn_lld_with_optional_rsp(
                            mold_bin,
                            &[],
                            &mold_args,
                            &tmp_dir,
                            meta.flavor,
                            None,
                        );
                        if mold_code == 0 {
                            return 0;
                        }
                        eprintln!(
                            "{LLD_DRIVER_BIN_NAME} (dtlto-mold): mold exited {mold_code}; falling back to rust-lld"
                        );
                    } else {
                        eprintln!(
                            "{LLD_DRIVER_BIN_NAME} (dtlto-mold): mold args incompatible; falling back to rust-lld"
                        );
                    }
                    let mut native_args = payload.rewritten_args;
                    if let Some(threads) = mold_threads {
                        apply_lld_thread_limit(&mut native_args, threads, meta.flavor);
                    }
                    return spawn_lld_with_optional_rsp(
                        lld_bin,
                        &prefix_args,
                        &native_args,
                        &tmp_dir,
                        meta.flavor,
                        fallback_ref,
                    );
                }
                if !captured_stderr.is_empty() {
                    let _ = std::io::stderr().write_all(&captured_stderr);
                    let _ = std::io::stderr().flush();
                }
                let fallback_reason = dtlto_cfg.fallback_sentinel.and_then(|sentinel| {
                    if sentinel.exists() {
                        let raw = std::fs::read_to_string(sentinel).ok();
                        let trimmed = raw
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let reason = trimmed.unwrap_or_else(|| {
                            format!(
                                "DTLTO distributor requested whole-link fallback (exit {code})"
                            )
                        });
                        if !dtlto_cfg.transparent_dtlto {
                            let _ = std::fs::remove_file(sentinel);
                        }
                        Some(reason)
                    } else {
                        None
                    }
                });
                let Some(reason) = fallback_reason else {
                    return code;
                };
                return run_dtlto_whole_link_fallback(
                    dtlto_cfg,
                    &reason,
                    lld_boost_sock,
                    initial_max_threads,
                    &mut original_lld_args,
                    lld_bin,
                    &prefix_args,
                    &tmp_dir,
                    meta.flavor,
                    fallback_ref,
                );
            }
            Ok((_outcome, false)) => {
                if dtlto_cfg.transparent_dtlto {
                    let reason = "transparent DTLTO staged 0 bitcode objects".to_string();
                    eprintln!("{LLD_DRIVER_BIN_NAME} (dtlto): {reason}");
                    send_cleanup_for_fallback_and_wait(dtlto_cfg.ipc_sock, &reason);
                    write_fallback_sentinel(dtlto_cfg.fallback_sentinel, &reason);
                    return 1;
                }
            }
            Err(crate::worker::rlib_unpack::UnpackRlibsError::Fallback(reason)) => {
                if dtlto_cfg.transparent_dtlto {
                    eprintln!(
                        "{LLD_DRIVER_BIN_NAME} (dtlto): transparent unpack fallback: {reason}"
                    );
                    send_cleanup_for_fallback_and_wait(dtlto_cfg.ipc_sock, &reason);
                    write_fallback_sentinel(dtlto_cfg.fallback_sentinel, &reason);
                    return 1;
                }
                eprintln!(
                    "{LLD_DRIVER_BIN_NAME} (dtlto): unpack fallback to single-worker rust-lld: {reason}"
                );
                send_cleanup_for_fallback_and_wait(dtlto_cfg.ipc_sock, &reason);
                if let Some(threads) = max_threads {
                    apply_lld_thread_limit(&mut original_lld_args, threads, meta.flavor);
                }
                return spawn_lld_with_optional_rsp(
                    lld_bin,
                    &prefix_args,
                    &original_lld_args,
                    &tmp_dir,
                    meta.flavor,
                    fallback_ref,
                );
            }
        }
    }

    if let Some(threads) = max_threads {
        apply_lld_thread_limit(&mut lld_args, threads, meta.flavor);
    }

    let is_msvc = meta.flavor == crate::client::sysroot::SysrootFlavor::WindowsMsvc;
    let mut _vfs_guard: Option<tempfile::NamedTempFile> = None;
    if is_msvc {
        let vfs_roots: Vec<PathBuf> = lld_args
            .iter()
            .filter_map(|arg| {
                let body = arg.strip_prefix('/').or_else(|| arg.strip_prefix('-'))?;
                let (flag, val) = body.split_once(':')?;
                if flag.eq_ignore_ascii_case("LIBPATH") && !val.is_empty() {
                    Some(PathBuf::from(val))
                } else {
                    None
                }
            })
            .collect();
        let vfs_json = match generate_msvc_vfs_overlay_yaml(&vfs_roots) {
            Ok(j) => j,
            Err(e) => {
                return record_fallback_and_report(
                    fallback_ref,
                    &format!("failed generating MSVC VFS overlay: {e}"),
                    2,
                );
            }
        };
        let mut vfs_file = match tempfile::NamedTempFile::new_in(&tmp_dir) {
            Ok(f) => f,
            Err(e) => {
                return record_fallback_and_report(
                    fallback_ref,
                    &format!("failed creating MSVC VFS overlay file in {}: {e}", tmp_dir.display()),
                    2,
                );
            }
        };
        if let Err(e) = vfs_file.write_all(vfs_json.as_bytes()).and_then(|()| vfs_file.flush()) {
            return record_fallback_and_report(
                fallback_ref,
                &format!("failed writing MSVC VFS overlay file: {e}"),
                2,
            );
        }
        lld_args.push(format!("/vfsoverlay:{}", vfs_file.path().display()));
        _vfs_guard = Some(vfs_file);
    }

    spawn_lld_with_optional_rsp(
        lld_bin,
        &prefix_args,
        &lld_args,
        &tmp_dir,
        meta.flavor,
        fallback_ref,
    )
}

/// Entry point invoked synchronously from `main.rs` when `argv[0]` is `shardc-lld-driver`.
/// - Reads `ENV_LLD_BIN`, `ENV_SYSROOT_DIR`, `ENV_RUSTC_SYSROOT`, optional `ENV_LLD_FALLBACK_FILE`,
///   and optional `ENV_LLD_BITCODE_IPC_SOCKET` / `ENV_LLD_BITCODE_ERROR_FILE`.
/// - Delegates to `run_lld_driver_inner` to validate sysroot metadata, translate args (stripping
///   LTO plugin flags when `ENV_LLD_BITCODE_IPC_SOCKET` is set), swap any bitcode `.o` inputs via
///   UDS (recording swap errors to `ENV_LLD_BITCODE_ERROR_FILE` with exit code `3`, never
///   `ENV_LLD_FALLBACK_FILE`), and spawn `lld_bin` with `@rsp` batching.
pub fn run_lld_driver_from_env(args: &[String]) -> i32 {
    let fallback_file = std::env::var_os(ENV_LLD_FALLBACK_FILE)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let fallback_ref = fallback_file.as_deref();

    let lld_bin = match read_required_path_env(ENV_LLD_BIN) {
        Ok(p) => p,
        Err(e) => return record_fallback_and_report(fallback_ref, &e.to_string(), 2),
    };
    let sysroot_dir = match read_required_path_env(ENV_SYSROOT_DIR) {
        Ok(p) => p,
        Err(e) => return record_fallback_and_report(fallback_ref, &e.to_string(), 2),
    };
    let rustc_sysroot = match read_required_path_env(ENV_RUSTC_SYSROOT) {
        Ok(p) => p,
        Err(e) => return record_fallback_and_report(fallback_ref, &e.to_string(), 2),
    };
    let bitcode_ipc_sock = std::env::var_os(ENV_LLD_BITCODE_IPC_SOCKET)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let bitcode_err_file = std::env::var_os(ENV_LLD_BITCODE_ERROR_FILE)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let max_threads = match std::env::var(ENV_LLD_THREADS) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                match trimmed.parse::<usize>() {
                    Ok(n) if n >= 1 => Some(n),
                    _ => {
                        return record_fallback_and_report(
                            fallback_ref,
                            &format!("invalid {ENV_LLD_THREADS}={raw:?}: expected integer >= 1"),
                            2,
                        );
                    }
                }
            }
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return record_fallback_and_report(
                fallback_ref,
                &format!("invalid non-UTF-8 {ENV_LLD_THREADS}"),
                2,
            );
        }
    };

    let lld_boost_sock = std::env::var_os(ENV_LLD_BOOST_IPC_SOCKET)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let dtlto_ipc_sock = std::env::var_os(ENV_LLD_DTLTO_IPC_SOCKET)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let dtlto_dir = std::env::var_os(ENV_LLD_DTLTO_DIR)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let dtlto_helper = std::env::var_os(ENV_LLD_DTLTO_HELPER)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let dtlto_fallback_sentinel = std::env::var_os(ENV_LLD_DTLTO_FALLBACK_SENTINEL)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let dtlto_transparent = std::env::var_os(ENV_LLD_DTLTO_TRANSPARENT).is_some_and(|v| v == "1");
    let dtlto_extract_embedded = dtlto_transparent
        || std::env::var_os(ENV_LLD_DTLTO_EXTRACT_EMBEDDED).is_some_and(|v| v == "1");
    let dtlto_host_stage = std::env::var_os(ENV_LLD_DTLTO_HOST_STAGE).is_some_and(|v| v == "1");
    let dtlto_mold_bin = std::env::var_os(ENV_LLD_MOLD_BIN)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let dtlto_cfg = match (dtlto_ipc_sock.as_deref(), dtlto_dir.as_deref(), dtlto_helper.as_deref())
    {
        (Some(ipc_sock), Some(dtlto_dir), Some(helper)) => Some(DtltoDriverConfig {
            ipc_sock,
            dtlto_dir,
            helper,
            fallback_sentinel: dtlto_fallback_sentinel.as_deref(),
            transparent_dtlto: dtlto_transparent,
            extract_embedded_llvmbc: dtlto_extract_embedded,
            host_stage: dtlto_host_stage,
            mold_bin: dtlto_mold_bin.as_deref(),
        }),
        _ => None,
    };

    run_lld_driver_inner(
        args,
        &lld_bin,
        &sysroot_dir,
        &rustc_sysroot,
        fallback_ref,
        bitcode_ipc_sock.as_deref(),
        bitcode_err_file.as_deref(),
        max_threads,
        lld_boost_sock.as_deref(),
        dtlto_cfg,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::sysroot::{SYSROOT_METADATA_VERSION, SysrootFlavor, SysrootMetadata};
    use tempfile::TempDir;

    fn sample_meta(has_non_pie_crt: bool) -> SysrootMetadata {
        SysrootMetadata {
            version: SYSROOT_METADATA_VERSION,
            flavor: SysrootFlavor::Linux,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            client_glibc: Some((2, 31)),
            pt_interp: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
            has_pie_crt: true,
            has_non_pie_crt,
            sdk_version: None,
            min_macos_version: None,
            arch: None,
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        }
    }

    #[test]
    fn ensure_lld_driver_symlink_is_atomic_and_absolute() {
        let dir = TempDir::new().unwrap();
        let bin_dir = dir.path().join("worker").join("bin");
        let self_a = dir.path().join("bin-a");
        let self_b = dir.path().join("bin-b");
        std::fs::write(&self_a, b"a").unwrap();
        std::fs::write(&self_b, b"b").unwrap();

        let link = ensure_lld_driver_symlink(&bin_dir, &self_a).unwrap();
        assert!(link.is_absolute());
        assert_eq!(link.file_name().unwrap(), LLD_DRIVER_BIN_NAME);
        assert_eq!(std::fs::read_link(&link).unwrap(), self_a);

        // Idempotent when target unchanged.
        let link2 = ensure_lld_driver_symlink(&bin_dir, &self_a).unwrap();
        assert_eq!(link, link2);

        // Atomically updates when target changes.
        let link3 = ensure_lld_driver_symlink(&bin_dir, &self_b).unwrap();
        assert_eq!(link, link3);
        assert_eq!(std::fs::read_link(&link).unwrap(), self_b);
    }

    #[test]
    fn translate_cc_args_pie_non_pie_shared_rsp_and_rejections() {
        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("job_1");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let rustc_sysroot = dir.path().join("toolchain");
        let rustlib_target = rustc_sysroot
            .join("lib")
            .join("rustlib")
            .join("x86_64-unknown-linux-gnu")
            .join("lib");
        let deps_dir = sandbox_dir.join("deps").join("0");
        let raw_dylibs = sandbox_dir.join("tmp").join("rustc123").join("raw-dylibs");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        std::fs::create_dir_all(&rustlib_target).unwrap();
        std::fs::create_dir_all(&deps_dir).unwrap();
        std::fs::create_dir_all(&raw_dylibs).unwrap();

        let rust_lld = PathBuf::from("/opt/rust/bin/rust-lld");
        let ld_lld = PathBuf::from("/usr/bin/ld.lld");
        let meta = sample_meta(true);

        // 1. PIE via -Wl,-pie, stripping -m64/-fuse-ld/-B/-nodefaultlibs, translating -rdynamic/-pthread,
        //    allowing sandbox & rustlib -L dirs, and emitting -flavor gnu ONLY for rust-lld.
        let (prefix, lld_args) = translate_cc_args_to_lld(
            &[
                "-m64".into(),
                "-fuse-ld=lld".into(),
                "-B/usr/lib/gcc".into(),
                "-B".into(),
                "/usr/libexec/gcc".into(),
                "-nodefaultlibs".into(),
                "-rdynamic".into(),
                "-pthread".into(),
                "-Wl,--as-needed,-pie,-Bstatic".into(),
                "-L".into(),
                rustlib_target.to_string_lossy().into_owned(),
                format!("-L{}", deps_dir.display()),
                format!("-Wl,-L,{}", raw_dylibs.display()),
                "main.o".into(),
                "-o".into(),
                "app".into(),
                "-B".into(), // trailing -B must not panic!
            ],
            &rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
        )
        .unwrap();
        assert_eq!(prefix, vec!["-flavor", "gnu"]);
        assert_eq!(lld_args[0], format!("--sysroot={}", sysroot_dir.display()));
        assert_eq!(lld_args[1], "-pie");
        assert_eq!(lld_args[2], "--dynamic-linker=/lib64/ld-linux-x86-64.so.2");
        assert_eq!(lld_args[3], sysroot_dir.join("crt/Scrt1.o").to_string_lossy());
        assert_eq!(lld_args[4], sysroot_dir.join("crt/crti.o").to_string_lossy());
        assert_eq!(
            lld_args[5],
            sysroot_dir.join("crt/crtbeginS.o").to_string_lossy()
        );
        assert!(lld_args.contains(&"--export-dynamic".to_string()));
        assert!(lld_args.contains(&"-lpthread".to_string()));
        assert!(lld_args.contains(&"--as-needed".to_string()));
        assert!(lld_args.contains(&"-Bstatic".to_string()));
        assert!(!lld_args.iter().any(|a| a == "-m64" || a == "-nodefaultlibs" || a.starts_with("-B/usr") || a == "/usr/libexec/gcc"));
        let len = lld_args.len();
        assert_eq!(lld_args[len - 4], "-L");
        assert_eq!(lld_args[len - 3], sysroot_dir.join("lib").to_string_lossy());
        assert_eq!(
            lld_args[len - 2],
            sysroot_dir.join("crt/crtendS.o").to_string_lossy()
        );
        assert_eq!(
            lld_args[len - 1],
            sysroot_dir.join("crt/crtn.o").to_string_lossy()
        );

        // 2. Non-PIE with ld.lld (no -flavor gnu), plus missing non-PIE CRT error.
        let (prefix_ld, non_pie_args) = translate_cc_args_to_lld(
            &["-pie".into(), "-no-pie".into(), "main.o".into()],
            &ld_lld,
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
        )
        .unwrap();
        assert!(prefix_ld.is_empty());
        assert!(!non_pie_args.contains(&"-pie".to_string()));
        assert!(non_pie_args.contains(&sysroot_dir.join("crt/crt1.o").to_string_lossy().into_owned()));
        assert!(non_pie_args.contains(&sysroot_dir.join("crt/crtbegin.o").to_string_lossy().into_owned()));
        assert!(non_pie_args.contains(&sysroot_dir.join("crt/crtend.o").to_string_lossy().into_owned()));

        let err_missing_crt = translate_cc_args_to_lld(
            &["main.o".into()],
            &rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            &sample_meta(false),
        )
        .unwrap_err();
        assert!(matches!(err_missing_crt, LldDriverError::MissingNonPieCrt));

        // 3. -shared with --version-script (and -no-pie cannot override -shared).
        let (_, shared_args) = translate_cc_args_to_lld(
            &[
                "-shared".into(),
                "-no-pie".into(),
                "-Wl,--version-script=/tmp/ver.list".into(),
                "pm.o".into(),
            ],
            &ld_lld,
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
        )
        .unwrap();
        assert_eq!(shared_args[1], "-shared");
        assert!(!shared_args.iter().any(|a| a.starts_with("--dynamic-linker=")));
        assert!(shared_args.contains(&"--version-script=/tmp/ver.list".to_string()));
        assert!(shared_args.contains(&sysroot_dir.join("crt/crtbeginS.o").to_string_lossy().into_owned()));
        assert!(shared_args.contains(&sysroot_dir.join("crt/crtendS.o").to_string_lossy().into_owned()));

        // 4. @rsp expansion + GNU quoting + format_gnu_response_file roundtrip + depth limit.
        let special_args = vec![
            "plain".to_string(),
            "with space".to_string(),
            "with\"quote".to_string(),
            "with\\slash".to_string(),
        ];
        let formatted_rsp = format_gnu_response_file(&special_args);
        let reparsed = parse_gnu_response_file(&formatted_rsp, "roundtrip.rsp").unwrap();
        assert_eq!(reparsed, special_args);

        let rsp_file = dir.path().join("args.rsp");
        std::fs::write(
            &rsp_file,
            "'-pie'\n\"path with\\\\slash\\\"quote\" 'foo bar' main.o\n",
        )
        .unwrap();
        let (_, rsp_out) = translate_cc_args_to_lld(
            &[format!("@{}", rsp_file.display())],
            &ld_lld,
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
        )
        .unwrap();
        assert_eq!(rsp_out[1], "-pie");
        assert!(rsp_out.contains(&"path with\\slash\"quote".to_string()));
        assert!(rsp_out.contains(&"foo bar".to_string()));

        // Depth limit (> 8) rejection.
        let mut chain_paths = Vec::new();
        for idx in 0..=MAX_RSP_DEPTH {
            chain_paths.push(dir.path().join(format!("chain_{idx}.rsp")));
        }
        std::fs::write(&chain_paths[MAX_RSP_DEPTH], "leaf.o\n").unwrap();
        for idx in (0..MAX_RSP_DEPTH).rev() {
            std::fs::write(
                &chain_paths[idx],
                format!("@\"{}\"\n", chain_paths[idx + 1].display()),
            )
            .unwrap();
        }
        let depth_err = translate_cc_args_to_lld(
            &[format!("@{}", chain_paths[0].display())],
            &ld_lld,
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
        )
        .unwrap_err();
        assert!(matches!(depth_err, LldDriverError::ResponseFile { .. }));

        // 5. Rejections: host -L (/usr/lib, relative -L, -Wl,-L split across -Wl,), -static, -T, --sysroot, --dynamic-linker, -I.
        let bad_cases: Vec<Vec<String>> = vec![
            vec!["-L/usr/lib".into()],
            vec!["-L".into(), "/usr/lib/x86_64-linux-gnu".into()],
            vec!["-Lrelative/dir".into()],
            vec!["-L".into(), format!("{}/..", sandbox_dir.display())],
            vec!["-Wl,-L".into(), format!("-Wl,{}", deps_dir.display())],
            vec!["-Xlinker".into(), "-L".into(), format!("{}", deps_dir.display())],
            vec!["-static".into()],
            vec!["-Wl,-static".into()],
            vec!["-Xlinker".into(), "-dn".into()],
            vec!["-Tscript.ld".into()],
            vec!["-Wl,-T,script.ld".into()],
            vec!["--sysroot=/".into()],
            vec!["-Wl,--sysroot=/tmp".into()],
            vec!["--dynamic-linker=/lib/ld.so".into()],
            vec!["-Wl,-I/lib/ld.so".into()],
            vec!["-Wl,@evil.rsp".into()],
            vec!["-Xlinker".into(), "@evil.rsp".into()],
            vec!["-Wl,--no-dynamic-linker".into()],
            vec!["--no-dynamic-linker".into()],
        ];
        for bad in bad_cases {
            let err = translate_cc_args_to_lld(
                &bad,
                &ld_lld,
                &sysroot_dir,
                &rustc_sysroot,
                &meta,
            )
            .unwrap_err();
            assert!(
                matches!(err, LldDriverError::UnsupportedFlag(_)),
                "expected UnsupportedFlag for {bad:?}, got {err:?}"
            );
        }

        // Valid -Xlinker -L -Xlinker <sandbox_dir> works.
        let (_, xlinker_ok) = translate_cc_args_to_lld(
            &[
                "-Xlinker".into(),
                "-L".into(),
                "-Xlinker".into(),
                deps_dir.to_string_lossy().into_owned(),
                "a.o".into(),
            ],
            &ld_lld,
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
        )
        .unwrap();
        assert!(xlinker_ok.contains(&deps_dir.to_string_lossy().into_owned()));

        // 6. ld.lld mode aliases (--shared, -Bshareable, --pie, --pic-executable) via -Wl, and top-level
        //    must select the corresponding CRT prelude/epilogue without emitting duplicate mode flags.
        for shared_flag in [
            vec!["-Wl,--shared".into(), "pm.o".into()],
            vec!["-Wl,-Bshareable".into(), "pm.o".into()],
            vec!["--shared".into(), "pm.o".into()],
            vec!["-Bshareable".into(), "pm.o".into()],
        ] {
            let (_, args_out) = translate_cc_args_to_lld(
                &shared_flag,
                &ld_lld,
                &sysroot_dir,
                &rustc_sysroot,
                &meta,
            )
            .unwrap();
            assert_eq!(args_out[1], "-shared", "for {shared_flag:?}");
            assert_eq!(
                args_out
                    .iter()
                    .filter(|a| matches!(a.as_str(), "-shared" | "--shared" | "-Bshareable"))
                    .count(),
                1,
                "duplicate shared flag for {shared_flag:?}: {args_out:?}"
            );
            assert_eq!(
                args_out[2],
                sysroot_dir.join("crt/crti.o").to_string_lossy()
            );
            assert_eq!(
                args_out[3],
                sysroot_dir.join("crt/crtbeginS.o").to_string_lossy()
            );
            assert_eq!(
                args_out[args_out.len() - 2],
                sysroot_dir.join("crt/crtendS.o").to_string_lossy()
            );
            assert_eq!(
                args_out[args_out.len() - 1],
                sysroot_dir.join("crt/crtn.o").to_string_lossy()
            );
        }

        for pie_flag in [
            vec!["-Wl,--pie".into(), "main.o".into()],
            vec!["-Wl,--pic-executable".into(), "main.o".into()],
            vec!["--pie".into(), "main.o".into()],
            vec!["--pic-executable".into(), "main.o".into()],
        ] {
            let (_, args_out) = translate_cc_args_to_lld(
                &pie_flag,
                &ld_lld,
                &sysroot_dir,
                &rustc_sysroot,
                &meta,
            )
            .unwrap();
            assert_eq!(args_out[1], "-pie", "for {pie_flag:?}");
            assert_eq!(
                args_out
                    .iter()
                    .filter(|a| matches!(a.as_str(), "-pie" | "--pie" | "--pic-executable"))
                    .count(),
                1,
                "duplicate pie flag for {pie_flag:?}: {args_out:?}"
            );
            assert_eq!(args_out[2], "--dynamic-linker=/lib64/ld-linux-x86-64.so.2");
            assert_eq!(
                args_out[3],
                sysroot_dir.join("crt/Scrt1.o").to_string_lossy()
            );
            assert_eq!(
                args_out[4],
                sysroot_dir.join("crt/crti.o").to_string_lossy()
            );
            assert_eq!(
                args_out[5],
                sysroot_dir.join("crt/crtbeginS.o").to_string_lossy()
            );
            assert_eq!(
                args_out[args_out.len() - 2],
                sysroot_dir.join("crt/crtendS.o").to_string_lossy()
            );
            assert_eq!(
                args_out[args_out.len() - 1],
                sysroot_dir.join("crt/crtn.o").to_string_lossy()
            );
        }

        // 7. Empty-token expansion accounting charges at least 1 byte per token.
        let mut total_bytes = MAX_RSP_EXPANDED_BYTES;
        let mut active_files = HashSet::new();
        let mut prev_is_xlinker = false;
        let mut out = Vec::new();
        let empty_err = expand_args_recursive(
            &[String::new()],
            0,
            &mut total_bytes,
            &mut active_files,
            &mut prev_is_xlinker,
            false,
            None,
            &mut out,
        )
        .unwrap_err();
        assert!(matches!(empty_err, LldDriverError::ResponseFile { .. }));
    }

    #[test]
    fn translate_cc_args_emits_ext_dirs_ahead_of_sysroot_lib() {
        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("job_ext");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let native_0 = sandbox_dir.join("native").join("0");
        let rustc_sysroot = dir.path().join("toolchain");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        std::fs::create_dir_all(&native_0).unwrap();
        std::fs::create_dir_all(&rustc_sysroot).unwrap();

        let mut meta = sample_meta(true);
        meta.ext_dirs = vec!["ext/0".to_string(), "ext/1".to_string()];

        let (_, lld_args) = translate_cc_args_to_lld(
            &[
                "-pie".into(),
                "-L".into(),
                native_0.to_string_lossy().into_owned(),
                "main.o".into(),
                "-lfoo".into(),
            ],
            Path::new("/usr/bin/ld.lld"),
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
        )
        .unwrap();

        let search_dirs: Vec<String> = lld_args
            .windows(2)
            .filter(|w| w[0] == "-L")
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(
            search_dirs,
            vec![
                native_0.to_string_lossy().into_owned(),
                sysroot_dir.join("ext/0").to_string_lossy().into_owned(),
                sysroot_dir.join("ext/1").to_string_lossy().into_owned(),
                sysroot_dir.join("lib").to_string_lossy().into_owned(),
            ]
        );
    }

    #[test]
    fn lld_driver_strips_lto_plugin_flags_and_detects_bitcode_objects() {
        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("job_bc");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let rustc_sysroot = dir.path().join("toolchain");
        let work_dir = dir.path().join("work");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();

        let meta = sample_meta(true);
        let ld_lld = PathBuf::from("/usr/bin/ld.lld");
        let input_args = vec![
            "-pie".into(),
            "-Wl,-plugin-opt=O2,-plugin-opt=mcpu=x86-64,--as-needed".into(),
            "-Wl,-plugin-opt,O1".into(),
            "-Xlinker".into(),
            "-plugin-opt".into(),
            "-Xlinker".into(),
            "O3".into(),
            "-Xlinker".into(),
            "--plugin-opt=thinlto".into(),
            "-Xlinker".into(),
            "-plugin-opt".into(),
            "main.o".into(),
            "--lto-O2".into(),
            "-lto-O3".into(),
            "-flto=thin".into(),
            "-flto".into(),
            "-plugin-opt".into(),
            "emulated".into(),
            "dep.rlib".into(),
            "-o".into(),
            "out_bin".into(),
        ];

        // 1. strip_lto_flags == true strips all LTO plugin flags while preserving regular flags,
        //    dangling-followed positional `main.o`, and `dep.rlib`.
        let (_, stripped) = translate_cc_args_to_lld_with_options(
            &input_args,
            &ld_lld,
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
            true,
        )
        .unwrap();
        assert!(stripped.contains(&"--as-needed".to_string()));
        assert!(stripped.contains(&"main.o".to_string()));
        assert!(stripped.contains(&"dep.rlib".to_string()));
        assert!(stripped.contains(&"out_bin".to_string()));
        for forbidden in [
            "-plugin-opt=O2",
            "-plugin-opt=mcpu=x86-64",
            "-plugin-opt",
            "O1",
            "O3",
            "--plugin-opt=thinlto",
            "--lto-O2",
            "-lto-O3",
            "-flto=thin",
            "-flto",
            "emulated",
        ] {
            assert!(
                !stripped.contains(&forbidden.to_string()),
                "expected {forbidden:?} to be stripped from {stripped:?}"
            );
        }

        // 2. strip_lto_flags == false preserves LTO flags untouched.
        let (_, unstripped) = translate_cc_args_to_lld_with_options(
            &[
                "-pie".into(),
                "-Wl,-plugin-opt=O2".into(),
                "--lto-O2".into(),
                "-flto=thin".into(),
                "main.o".into(),
            ],
            &ld_lld,
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
            false,
        )
        .unwrap();
        assert!(unstripped.contains(&"-plugin-opt=O2".to_string()));
        assert!(unstripped.contains(&"--lto-O2".to_string()));
        assert!(unstripped.contains(&"-flto=thin".to_string()));

        // 3. collect_bitcode_object_arg_indices detects BC magic, skips ELF .o, -o <out>.o, short/missing files, and .rlib.
        let bc_rel = work_dir.join("rel.rcgu.o");
        let bc_abs = work_dir.join("abs.rcgu.o");
        let elf_o = work_dir.join("native.o");
        let out_bc_o = work_dir.join("out.o");
        let short_o = work_dir.join("short.o");
        let rlib = work_dir.join("libfoo.rlib");
        let mut bc_bytes = crate::worker::bitcode::LLVM_BITCODE_MAGIC.to_vec();
        bc_bytes.extend_from_slice(&[0u8; 16]);
        std::fs::write(&bc_rel, &bc_bytes).unwrap();
        std::fs::write(&bc_abs, &bc_bytes).unwrap();
        std::fs::write(&elf_o, b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::write(&out_bc_o, &bc_bytes).unwrap();
        std::fs::write(&short_o, b"BC").unwrap();
        std::fs::write(&rlib, &bc_bytes).unwrap();

        let lld_args = vec![
            "--sysroot=/tmp/sys".to_string(),
            "rel.rcgu.o".to_string(),
            "-o".to_string(),
            "out.o".to_string(),
            elf_o.to_string_lossy().into_owned(),
            bc_abs.to_string_lossy().into_owned(),
            "short.o".to_string(),
            "missing.o".to_string(),
            rlib.to_string_lossy().into_owned(),
        ];
        let detected =
            collect_bitcode_object_arg_indices(&lld_args, &work_dir, SysrootFlavor::Linux);
        assert_eq!(detected, vec![(1, bc_rel), (5, bc_abs)]);
    }

    #[test]
    fn lld_driver_uds_bitcode_swap_succeeds_and_separates_ipc_error_from_fallback() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("job_uds");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let rustc_sysroot = dir.path().join("toolchain");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();

        let meta = sample_meta(true);
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let recorded_args_path = dir.path().join("recorded_lld_args.txt");
        let fake_lld = dir.path().join("fake-ld.lld");
        std::fs::write(
            &fake_lld,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                recorded_args_path.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        let bc_o = dir.path().join("cgu.0.rcgu.o");
        let elf_o = dir.path().join("swapped.0.o");
        let mut bc_bytes = crate::worker::bitcode::LLVM_BITCODE_MAGIC.to_vec();
        bc_bytes.extend_from_slice(&[1, 2, 3, 4]);
        std::fs::write(&bc_o, &bc_bytes).unwrap();
        std::fs::write(&elf_o, b"\x7fELF\x02\x01\x01\x00").unwrap();

        let sock_ok = std::env::temp_dir().join(format!(
            "mr-test-lld-ok-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&sock_ok);
        let listener_ok = UnixListener::bind(&sock_ok).unwrap();
        let bc_o_str = bc_o.to_string_lossy().into_owned();
        let elf_o_str = elf_o.to_string_lossy().into_owned();
        let server_ok = std::thread::spawn(move || {
            let (mut stream, _) = listener_ok.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: LldBitcodeSwapRequest = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(req.bitcode_objects, vec![bc_o_str.clone()]);
            let mut replacements = HashMap::new();
            replacements.insert(bc_o_str, elf_o_str);
            let resp = LldBitcodeSwapResponse {
                ok: true,
                replacements,
                error: None,
            };
            let mut out = serde_json::to_string(&resp).unwrap();
            out.push('\n');
            stream.write_all(out.as_bytes()).unwrap();
            stream.flush().unwrap();
        });

        let fallback_file = dir.path().join("fallback.txt");
        let bitcode_err_file = dir.path().join("bc_err.txt");
        let code_ok = run_lld_driver_inner(
            &[
                "-pie".to_string(),
                "-Wl,-plugin-opt=O2".to_string(),
                bc_o.to_string_lossy().into_owned(),
            ],
            &fake_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            Some(&sock_ok),
            Some(&bitcode_err_file),
            None,
            None,
            None,
        );
        server_ok.join().unwrap();
        let _ = std::fs::remove_file(&sock_ok);

        assert_eq!(code_ok, 0);
        assert!(!fallback_file.exists());
        assert!(!bitcode_err_file.exists());
        let recorded = std::fs::read_to_string(&recorded_args_path).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        assert!(lines.contains(&elf_o.to_string_lossy().as_ref()));
        assert!(!lines.contains(&bc_o.to_string_lossy().as_ref()));
        assert!(!lines.iter().any(|l| l.contains("plugin-opt")));

        // (b) ok: false response writes bitcode_err_file (NOT fallback_file) and returns exit code 3.
        let sock_err = std::env::temp_dir().join(format!(
            "mr-test-lld-err-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&sock_err);
        let listener_err = UnixListener::bind(&sock_err).unwrap();
        let server_err = std::thread::spawn(move || {
            let (mut stream, _) = listener_err.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let resp = LldBitcodeSwapResponse {
                ok: false,
                replacements: HashMap::new(),
                error: Some("remote CGU swap rejected".to_string()),
            };
            let mut out = serde_json::to_string(&resp).unwrap();
            out.push('\n');
            stream.write_all(out.as_bytes()).unwrap();
            stream.flush().unwrap();
        });

        let code_err = run_lld_driver_inner(
            &["-pie".to_string(), bc_o.to_string_lossy().into_owned()],
            &fake_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            Some(&sock_err),
            Some(&bitcode_err_file),
            None,
            None,
            None,
        );
        server_err.join().unwrap();
        let _ = std::fs::remove_file(&sock_err);

        assert_eq!(code_err, 3);
        assert!(
            !fallback_file.exists(),
            "IPC error must NOT write fallback_file"
        );
        let err_contents = std::fs::read_to_string(&bitcode_err_file).unwrap();
        assert!(
            err_contents.contains("remote CGU swap rejected"),
            "unexpected bitcode_err_file contents: {err_contents}"
        );
    }

    #[test]
    fn apply_lld_thread_limit_overrides_client_flags() {
        let mut args = vec![
            "--eh-frame-hdr".to_string(),
            "--threads=64".to_string(),
            "-threads=64".to_string(),
            "-o".to_string(),
            "out.bin".to_string(),
            "--threads".to_string(),
            "64".to_string(),
            "-threads".to_string(),
            "32".to_string(),
            "--no-threads".to_string(),
            "-no-threads".to_string(),
            "main.o".to_string(),
            "--thinlto-jobs=64".to_string(),
            "-thinlto-jobs=64".to_string(),
            "--thinlto-jobs".to_string(),
            "64".to_string(),
            "-thinlto-jobs".to_string(),
            "32".to_string(),
            "-lc".to_string(),
        ];
        apply_lld_thread_limit(&mut args, 3, SysrootFlavor::Linux);
        assert_eq!(
            args,
            vec![
                "--eh-frame-hdr",
                "-o",
                "out.bin",
                "main.o",
                "-lc",
                "--threads=3",
            ]
        );

        // Trailing 2-token flag without value and 0 clamps to 1.
        let mut edge = vec!["a.o".to_string(), "--threads".to_string()];
        apply_lld_thread_limit(&mut edge, 0, SysrootFlavor::Linux);
        assert_eq!(edge, vec!["a.o", "--threads=1"]);

        let mut msvc_args = vec![
            "/NOLOGO".to_string(),
            "/threads:16".to_string(),
            "-THREADS:8".to_string(),
            "/opt:lldltojobs=12".to_string(),
            "-OPT:LLDLTOJOBS=4".to_string(),
            "main.obj".to_string(),
        ];
        apply_lld_thread_limit(&mut msvc_args, 2, SysrootFlavor::WindowsMsvc);
        assert_eq!(msvc_args, vec!["/NOLOGO", "main.obj", "/threads:2"]);
    }

    #[test]
    fn request_link_boost_over_uds_overrides_threads_and_falls_back_silently_on_error() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = TempDir::new().unwrap();
        let sysroot_dir = dir.path().join("sysroot");
        let rustc_sysroot = dir.path().join("rustc-sysroot");
        std::fs::create_dir_all(sysroot_dir.join("lib")).unwrap();
        std::fs::create_dir_all(rustc_sysroot.join("lib")).unwrap();
        let meta = sample_meta(false);
        std::fs::write(
            sysroot_dir.join("metadata.json"),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let recorded_args_path = dir.path().join("recorded_args.txt");
        let fake_lld = dir.path().join("fake-lld");
        let script = format!(
            "#!/bin/sh\n: > \"{}\"\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> \"{}\"; done\n",
            recorded_args_path.display(),
            recorded_args_path.display()
        );
        std::fs::write(&fake_lld, script).unwrap();
        std::fs::set_permissions(&fake_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        let obj = dir.path().join("main.o");
        std::fs::write(&obj, b"ELF").unwrap();

        // (a) Valid boost response overrides static max_threads=2 with 6.
        let sock_ok = std::env::temp_dir().join(format!(
            "mr-test-boost-ok-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&sock_ok);
        let listener_ok = UnixListener::bind(&sock_ok).unwrap();
        let server_ok = std::thread::spawn(move || {
            let (mut stream, _) = listener_ok.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: LldLinkBoostRequest = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(req.desired_threads, DEFAULT_LINK_BOOST_SLOTS);
            let resp = LldLinkBoostResponse { threads: 6 };
            let mut out = serde_json::to_string(&resp).unwrap();
            out.push('\n');
            stream.write_all(out.as_bytes()).unwrap();
            stream.flush().unwrap();
        });

        let fallback_file = dir.path().join("fallback.txt");
        let code_ok = run_lld_driver_inner(
            &[
                "-pie".to_string(),
                "-Wl,-threads=99".to_string(),
                obj.to_string_lossy().into_owned(),
            ],
            &fake_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            Some(2),
            Some(&sock_ok),
            None,
        );
        server_ok.join().unwrap();
        let _ = std::fs::remove_file(&sock_ok);

        assert_eq!(code_ok, 0);
        assert!(!fallback_file.exists());
        let recorded = std::fs::read_to_string(&recorded_args_path).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        assert!(lines.contains(&"--threads=6"), "lines={lines:?}");
        assert!(!lines.contains(&"--threads=2"), "lines={lines:?}");
        assert!(!lines.iter().any(|l| l.contains("threads=99")));

        // (b) Missing/unreachable socket silently falls back to static max_threads=2.
        let missing_sock = dir.path().join("missing-boost.sock");
        let code_fb = run_lld_driver_inner(
            &["-pie".to_string(), obj.to_string_lossy().into_owned()],
            &fake_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            Some(2),
            Some(&missing_sock),
            None,
        );
        assert_eq!(code_fb, 0);
        assert!(!fallback_file.exists());
        let recorded_fb = std::fs::read_to_string(&recorded_args_path).unwrap();
        let lines_fb: Vec<&str> = recorded_fb.lines().collect();
        assert!(lines_fb.contains(&"--threads=2"), "lines_fb={lines_fb:?}");

        // (c) Oversized (>4 KiB) response is rejected cleanly by request_link_boost_over_uds.
        let sock_big = std::env::temp_dir().join(format!(
            "mr-test-boost-big-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&sock_big);
        let listener_big = UnixListener::bind(&sock_big).unwrap();
        let server_big = std::thread::spawn(move || {
            let (mut stream, _) = listener_big.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let pad = " ".repeat(MAX_LLD_BOOST_IPC_RESPONSE_BYTES + 16);
            let _ = stream.write_all(format!("{{\"threads\":4}}{pad}\n").as_bytes());
            let _ = stream.flush();
        });
        let err = request_link_boost_over_uds(&sock_big, 8).unwrap_err();
        server_big.join().unwrap();
        let _ = std::fs::remove_file(&sock_big);
        assert!(err.contains("4 KiB"), "unexpected error: {err}");
    }

    fn sample_darwin_meta() -> SysrootMetadata {
        SysrootMetadata {
            version: SYSROOT_METADATA_VERSION,
            flavor: SysrootFlavor::Darwin,
            target_triple: "aarch64-apple-darwin".to_string(),
            client_glibc: None,
            pt_interp: None,
            has_pie_crt: false,
            has_non_pie_crt: false,
            sdk_version: Some("14.5".to_string()),
            min_macos_version: Some("13.0".to_string()),
            arch: Some("arm64".to_string()),
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        }
    }

    #[test]
    fn translate_cc_args_validates_darwin_and_linux_metadata_and_requires_cwd_for_relative_paths() {
        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("job_meta");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let rustc_sysroot = dir.path().join("rustc-sysroot");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();

        let base_darwin = sample_darwin_meta();

        for (label, mutate) in [
            (
                "missing sdk_version",
                Box::new(|m: &mut SysrootMetadata| m.sdk_version = None)
                    as Box<dyn Fn(&mut SysrootMetadata)>,
            ),
            (
                "empty sdk_version",
                Box::new(|m: &mut SysrootMetadata| m.sdk_version = Some(String::new())),
            ),
            (
                "missing min_macos_version",
                Box::new(|m: &mut SysrootMetadata| m.min_macos_version = None),
            ),
            (
                "empty min_macos_version",
                Box::new(|m: &mut SysrootMetadata| m.min_macos_version = Some(String::new())),
            ),
            (
                "missing arch",
                Box::new(|m: &mut SysrootMetadata| m.arch = None),
            ),
            (
                "bad arch",
                Box::new(|m: &mut SysrootMetadata| m.arch = Some("x86_64".to_string())),
            ),
        ] {
            let mut m = base_darwin.clone();
            mutate(&mut m);
            let err = translate_cc_args_to_lld(
                &["foo.o".to_string(), "-o".to_string(), "app".to_string()],
                Path::new("/usr/bin/rust-lld"),
                &sysroot_dir,
                &rustc_sysroot,
                &m,
            )
            .unwrap_err();
            assert!(
                matches!(err, LldDriverError::InvalidMetadata(_)),
                "expected InvalidMetadata for {label}, got {err:?}"
            );
        }

        // Relative paths with cwd == None must fail with UnsupportedFlag.
        for rel_case in [
            vec!["foo.o".to_string()],
            vec!["-o".to_string(), "app".to_string()],
            vec!["-Lrel".to_string()],
            vec!["-Frel".to_string()],
            vec!["-isysroot".to_string(), "sdk".to_string()],
        ] {
            let err = translate_cc_args_to_lld_with_cwd(
                &rel_case,
                Path::new("/usr/bin/rust-lld"),
                &sysroot_dir,
                &rustc_sysroot,
                &base_darwin,
                false,
                None,
            )
            .unwrap_err();
            assert!(
                matches!(err, LldDriverError::UnsupportedFlag(_)),
                "expected UnsupportedFlag for {rel_case:?} with cwd=None, got {err:?}"
            );
        }

        // Missing Linux pt_interp returns InvalidMetadata.
        let mut broken_linux_meta = sample_meta(false);
        broken_linux_meta.pt_interp = None;
        let meta_err = translate_cc_args_to_lld(
            &["foo.o".to_string(), "-o".to_string(), "app".to_string()],
            Path::new("/usr/bin/rust-lld"),
            &sysroot_dir,
            &rustc_sysroot,
            &broken_linux_meta,
        )
        .unwrap_err();
        assert!(
            matches!(meta_err, LldDriverError::InvalidMetadata(_)),
            "expected InvalidMetadata for missing Linux pt_interp, got {meta_err:?}"
        );
    }

    #[test]
    fn translate_darwin_basic_rustc_invocation_emits_flavor_platform_syslibroot_ext_and_frameworks() {
        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("job_darwin_basic");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let sdk_dir = sysroot_dir.join("sdk");
        let work_dir = sandbox_dir.join("src");
        let deps_dir = sandbox_dir.join("deps");
        let rustc_sysroot = dir.path().join("toolchain");
        let rustlib_dir = rustc_sysroot
            .join("lib")
            .join("rustlib")
            .join("aarch64-apple-darwin")
            .join("lib");
        std::fs::create_dir_all(&sdk_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&deps_dir).unwrap();
        std::fs::create_dir_all(&rustlib_dir).unwrap();

        let mut meta = sample_darwin_meta();
        meta.ext_dirs = vec!["ext/0".to_string()];
        meta.framework_dirs = vec!["ext/frameworks/0".to_string()];

        let args = vec![
            "-arch".to_string(),
            "arm64".to_string(),
            "-mmacosx-version-min=13.0".to_string(),
            "-mmacos-version-min=13.0".to_string(),
            "-mtargetos=macos13.0".to_string(),
            "-nodefaultlibs".to_string(),
            "-m64".to_string(),
            "-fuse-ld=lld".to_string(),
            "-B/usr/bin".to_string(),
            "-B".to_string(),
            "/usr/libexec".to_string(),
            "-isysroot".to_string(),
            "../sysroot/sdk".to_string(),
            format!("-isysroot={}", sdk_dir.display()),
            "-library-path".to_string(),
            deps_dir.to_string_lossy().into_owned(),
            "-L".to_string(),
            rustlib_dir.to_string_lossy().into_owned(),
            "-Wl,-x".to_string(),
            "-Wl,-no_exported_symbols".to_string(),
            "-dead_strip".to_string(),
            "-lSystem".to_string(),
            "-l".to_string(),
            "c++".to_string(),
            "main.o".to_string(),
            "-o".to_string(),
            "../emit/app".to_string(),
        ];

        let (prefix_rust_lld, lld_args) = translate_cc_args_to_lld_with_cwd(
            &args,
            Path::new("/opt/rust/bin/rust-lld"),
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
            false,
            Some(&work_dir),
        )
        .unwrap();
        assert_eq!(prefix_rust_lld, vec!["-flavor", "darwin"]);

        let (prefix_ld64, lld_args_ld64) = translate_cc_args_to_lld_with_cwd(
            &args,
            Path::new("/usr/bin/ld64.lld"),
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
            false,
            Some(&work_dir),
        )
        .unwrap();
        assert!(prefix_ld64.is_empty());
        assert_eq!(lld_args, lld_args_ld64);

        assert_eq!(
            &lld_args[0..8],
            &[
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "13.0",
                "14.5",
                "-syslibroot",
                &sdk_dir.to_string_lossy(),
            ]
        );
        assert!(lld_args.contains(&"-x".to_string()));
        assert!(lld_args.contains(&"-no_exported_symbols".to_string()));
        assert!(lld_args.contains(&"-dead_strip".to_string()));
        assert!(lld_args.contains(&"-lSystem".to_string()));
        assert!(lld_args.contains(&"-lc++".to_string()));
        assert!(lld_args.contains(&work_dir.join("main.o").to_string_lossy().into_owned()));
        assert!(lld_args.contains(&sandbox_dir.join("emit/app").to_string_lossy().into_owned()));
        assert!(lld_args.windows(2).any(|w| w == ["-L", &deps_dir.to_string_lossy()]));
        assert!(lld_args.windows(2).any(|w| w == ["-L", &rustlib_dir.to_string_lossy()]));
        assert!(!lld_args.iter().any(|a| {
            a == "-nodefaultlibs"
                || a == "-m64"
                || a.starts_with("-mmacos")
                || a.starts_with("-mtargetos")
                || a.starts_with("-isysroot")
                || a.starts_with("-fuse-ld")
                || a.starts_with("-B")
                || a == "/usr/libexec"
        }));

        let len = lld_args.len();
        assert_eq!(
            &lld_args[len - 4..len],
            &[
                "-L",
                &sysroot_dir.join("ext/0").to_string_lossy(),
                "-F",
                &sysroot_dir.join("ext/frameworks/0").to_string_lossy(),
            ]
        );
    }

    #[test]
    fn translate_darwin_allows_rpath_at_tokens_without_rsp_expansion() {
        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("job_rpath");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let work_dir = sandbox_dir.join("src");
        let rustc_sysroot = dir.path().join("toolchain");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&rustc_sysroot).unwrap();

        let meta = sample_darwin_meta();
        let (_, lld_args) = translate_cc_args_to_lld_with_cwd(
            &[
                "-Wl,-rpath,@loader_path/../lib".to_string(),
                "-Xlinker".to_string(),
                "-rpath".to_string(),
                "-Xlinker".to_string(),
                "@rpath/Frameworks".to_string(),
                "-rpath".to_string(),
                "@executable_path/lib".to_string(),
                "-rpath".to_string(),
                "@loader_path".to_string(),
                "main.o".to_string(),
            ],
            Path::new("/usr/bin/rust-lld"),
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
            false,
            Some(&work_dir),
        )
        .unwrap();

        assert!(lld_args.windows(2).any(|w| w == ["-rpath", "@loader_path/../lib"]));
        assert!(lld_args.windows(2).any(|w| w == ["-rpath", "@rpath/Frameworks"]));
        assert!(lld_args.windows(2).any(|w| w == ["-rpath", "@executable_path/lib"]));
        assert!(lld_args.windows(2).any(|w| w == ["-rpath", "@loader_path"]));
    }

    #[test]
    fn translate_darwin_allows_confined_rustc_paths_and_rejects_escape() {
        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("job_confine");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let work_dir = sandbox_dir.join("src");
        let tmp_dir = sandbox_dir.join("tmp");
        let rustc_sysroot = dir.path().join("toolchain");
        let rustlib_dir = rustc_sysroot
            .join("lib")
            .join("rustlib")
            .join("aarch64-apple-darwin")
            .join("lib");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&tmp_dir).unwrap();
        std::fs::create_dir_all(&rustlib_dir).unwrap();

        let meta = sample_darwin_meta();
        let syms = tmp_dir.join("syms");
        let lto_o = tmp_dir.join("lto.o");
        let lto_cache = tmp_dir.join("lto_cache");
        let rlib = rustlib_dir.join("libfoo.rlib");

        let (_, ok_args) = translate_cc_args_to_lld_with_cwd(
            &[
                format!("-Wl,-exported_symbols_list,{}", syms.display()),
                format!("-Wl,-object_path_lto,{}", lto_o.display()),
                "-cache_path_lto".to_string(),
                lto_cache.to_string_lossy().into_owned(),
                format!("-Wl,-force_load,{}", rlib.display()),
                "-framework".to_string(),
                "CoreFoundation".to_string(),
                "-weak_framework".to_string(),
                "Metal".to_string(),
                "-Wl,-undefined,dynamic_lookup".to_string(),
                "main.o".to_string(),
            ],
            Path::new("/usr/bin/ld64.lld"),
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
            false,
            Some(&work_dir),
        )
        .unwrap();

        assert!(ok_args.windows(2).any(|w| w == ["-exported_symbols_list", &syms.to_string_lossy()]));
        assert!(ok_args.windows(2).any(|w| w == ["-object_path_lto", &lto_o.to_string_lossy()]));
        assert!(ok_args.windows(2).any(|w| w == ["-cache_path_lto", &lto_cache.to_string_lossy()]));
        assert!(ok_args.windows(2).any(|w| w == ["-force_load", &rlib.to_string_lossy()]));
        assert!(ok_args.windows(2).any(|w| w == ["-framework", "CoreFoundation"]));
        assert!(ok_args.windows(2).any(|w| w == ["-weak_framework", "Metal"]));
        assert!(ok_args.windows(2).any(|w| w == ["-undefined", "dynamic_lookup"]));

        let bad_cases: Vec<Vec<String>> = vec![
            vec!["-exported_symbols_list".into(), "/etc/passwd".into()],
            vec!["-exported_symbols_list".into(), rlib.to_string_lossy().into_owned()],
            vec!["-isysroot".into(), "/host/sdk".into()],
            vec!["-F".into(), "/opt/homebrew/Frameworks".into()],
            vec!["-L".into(), "/usr/lib".into()],
            vec!["-o".into(), "/tmp/escape".into()],
            vec!["-o".into(), String::new()],
            vec!["-oapp".into()],
            vec!["-order_file".into(), "x".into()],
            vec!["-Wl,-order_file,x".into()],
            vec!["-lto_library".into(), "/tmp/x".into()],
            vec!["-lazy_library".into(), "/tmp/x".into()],
            vec!["-lazy_framework".into(), "Foo".into()],
            vec!["-load_hidden".into(), "x".into()],
            vec!["-ld_classic".into()],
            vec!["-ld_new".into()],
            vec!["-lazy-lSystem".into()],
            vec!["/etc/passwd".into()],
            vec!["-dylib".into()],
            vec!["-shared".into()],
            vec!["-bundle".into()],
            vec!["-install_name".into(), "foo".into()],
            vec!["-sectcreate".into(), "a".into(), "b".into(), "c".into()],
            vec!["-filelist".into(), "x".into()],
            vec!["-syslibroot".into(), "/".into()],
            vec!["-arch".into(), "x86_64".into()],
            vec!["-Xlinker".into(), "-rpath".into(), "main.o".into()],
            vec!["-Wl,@evil.rsp".into()],
            vec!["-Xlinker".into(), "@evil.rsp".into()],
            vec!["@".into()],
            vec!["-undefined".into(), "suppress".into()],
            vec!["-Wl,-rpath".into()],
            vec!["-Wl,".into()],
            vec!["-Wl,-x,".into()],
            vec!["-l:libfoo.a".into()],
            vec!["-l../evil".into()],
            vec!["-rpath".into(), "/usr/lib".into()],
            vec!["-rpath".into(), "@loader_path/bad path".into()],
            vec!["-Bshareable".into()],
        ];
        for bad in bad_cases {
            let err = translate_cc_args_to_lld_with_cwd(
                &bad,
                Path::new("/usr/bin/ld64.lld"),
                &sysroot_dir,
                &rustc_sysroot,
                &meta,
                false,
                Some(&work_dir),
            )
            .unwrap_err();
            assert!(
                matches!(err, LldDriverError::UnsupportedFlag(_)),
                "expected UnsupportedFlag for {bad:?}, got {err:?}"
            );
        }

        let missing_rsp_err = translate_cc_args_to_lld_with_cwd(
            &["@evil.rsp".to_string()],
            Path::new("/usr/bin/ld64.lld"),
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
            false,
            Some(&work_dir),
        )
        .unwrap_err();
        assert!(
            matches!(missing_rsp_err, LldDriverError::ResponseFile { .. }),
            "expected ResponseFile for missing @evil.rsp, got {missing_rsp_err:?}"
        );
    }

    #[test]
    fn run_lld_driver_darwin_spawns_in_empty_cwd_and_isolated_rsp_dir() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("job_darwin_spawn");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let decoy_dir = sandbox_dir.join("decoy_src");
        let rustc_sysroot = dir.path().join("toolchain");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        std::fs::create_dir_all(&decoy_dir).unwrap();
        std::fs::create_dir_all(&rustc_sysroot).unwrap();

        let meta = sample_darwin_meta();
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        // Decoy @loader_path file inside decoy_dir must NOT be opened as a response file.
        std::fs::write(decoy_dir.join("@loader_path"), b"-evil-flag\n").unwrap();
        let (_, decoy_args) = translate_cc_args_to_lld_with_cwd(
            &[
                "-rpath".to_string(),
                "@loader_path".to_string(),
                "main.o".to_string(),
            ],
            Path::new("/usr/bin/ld64.lld"),
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
            false,
            Some(&decoy_dir),
        )
        .unwrap();
        assert!(decoy_args.windows(2).any(|w| w == ["-rpath", "@loader_path"]));
        assert!(!decoy_args.contains(&"-evil-flag".to_string()));

        let pwd_file = dir.path().join("child_pwd.txt");
        let cwd_entries_file = dir.path().join("child_cwd_entries.txt");
        let args_file = dir.path().join("child_args.txt");
        let rsp_dir_pwd_file = dir.path().join("rsp_dir_pwd.txt");
        let rsp_dir_entries_file = dir.path().join("rsp_dir_entries.txt");
        let fake_ld64 = dir.path().join("ld64.lld");
        let script = format!(
            "#!/bin/sh\npwd -P > '{}'\nls -A > '{}'\nprintf '%s\\n' \"$@\" > '{}'\n: > '{}'\n: > '{}'\nfor a in \"$@\"; do\n  case \"$a\" in\n    @*)\n      rsp=\"${{a#@}}\"\n      rsp_dir=\"$(dirname \"$rsp\")\"\n      (cd \"$rsp_dir\" && pwd -P) > '{}'\n      ls -A \"$rsp_dir\" > '{}'\n      ;;\n  esac\ndone\n",
            pwd_file.display(),
            cwd_entries_file.display(),
            args_file.display(),
            rsp_dir_pwd_file.display(),
            rsp_dir_entries_file.display(),
            rsp_dir_pwd_file.display(),
            rsp_dir_entries_file.display(),
        );
        std::fs::write(&fake_ld64, script).unwrap();
        std::fs::set_permissions(&fake_ld64, std::fs::Permissions::from_mode(0o755)).unwrap();

        let expected_tmp_root = std::fs::canonicalize(
            std::env::var_os("TMPDIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir),
        )
        .unwrap();
        let orig_cwd = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();

        let fallback_file = dir.path().join("fallback.txt");
        let main_o = sandbox_dir.join("main.o");
        let out_bin = sandbox_dir.join("app");
        let small_code = run_lld_driver_inner(
            &[
                main_o.to_string_lossy().into_owned(),
                "-o".to_string(),
                out_bin.to_string_lossy().into_owned(),
            ],
            &fake_ld64,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(small_code, 0);
        assert!(!fallback_file.exists());

        let small_pwd = PathBuf::from(std::fs::read_to_string(&pwd_file).unwrap().trim());
        assert!(
            small_pwd.starts_with(&expected_tmp_root),
            "expected child pwd {} under {}",
            small_pwd.display(),
            expected_tmp_root.display()
        );
        assert_ne!(small_pwd, orig_cwd);
        assert!(std::fs::read_to_string(&cwd_entries_file).unwrap().trim().is_empty());

        // Above DRIVER_RSP_THRESHOLD_BYTES: @<rsp> lives in a separate temp dir containing only args.rsp.
        let mut big_args = Vec::new();
        let mut approx_bytes = 0usize;
        let mut idx = 0usize;
        while approx_bytes <= DRIVER_RSP_THRESHOLD_BYTES + 1024 {
            let obj = sandbox_dir.join(format!("obj_{idx}_{}.o", "x".repeat(64)));
            approx_bytes += obj.as_os_str().len();
            big_args.push(obj.to_string_lossy().into_owned());
            idx += 1;
        }
        big_args.push("-o".to_string());
        big_args.push(out_bin.to_string_lossy().into_owned());

        let big_code = run_lld_driver_inner(
            &big_args,
            &fake_ld64,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(big_code, 0);
        assert!(!fallback_file.exists());

        let big_pwd = PathBuf::from(std::fs::read_to_string(&pwd_file).unwrap().trim());
        assert!(big_pwd.starts_with(&expected_tmp_root));
        assert_ne!(big_pwd, orig_cwd);
        assert!(std::fs::read_to_string(&cwd_entries_file).unwrap().trim().is_empty());

        let recorded_args = std::fs::read_to_string(&args_file).unwrap();
        let rsp_arg = recorded_args
            .lines()
            .find(|l| l.starts_with('@'))
            .expect("expected @rsp arg above DRIVER_RSP_THRESHOLD_BYTES");
        let rsp_path = PathBuf::from(rsp_arg.strip_prefix('@').unwrap());
        assert_eq!(rsp_path.file_name().and_then(|n| n.to_str()), Some("args.rsp"));
        let rsp_dir = PathBuf::from(std::fs::read_to_string(&rsp_dir_pwd_file).unwrap().trim());
        assert!(rsp_dir.starts_with(&expected_tmp_root));
        assert_ne!(rsp_dir, big_pwd);
        assert_eq!(
            std::fs::read_to_string(&rsp_dir_entries_file).unwrap().trim(),
            "args.rsp"
        );
    }

    #[test]
    fn translate_darwin_strips_lto_flags_including_xlinker_and_plugin_opt_and_collect_bitcode_skips_darwin_flags(
    ) {
        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("sandbox");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let sdk_dir = sysroot_dir.join("sdk");
        let emit_dir = sandbox_dir.join("emit");
        let work_dir = sandbox_dir.join("src");
        let rustc_sysroot = dir.path().join("rustc-sysroot");
        std::fs::create_dir_all(&sdk_dir).unwrap();
        std::fs::create_dir_all(&emit_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(rustc_sysroot.join("lib/rustlib")).unwrap();

        let meta = crate::client::sysroot::SysrootMetadata {
            version: crate::client::sysroot::SYSROOT_METADATA_VERSION,
            flavor: crate::client::sysroot::SysrootFlavor::Darwin,
            target_triple: "aarch64-apple-darwin".to_string(),
            client_glibc: None,
            pt_interp: None,
            has_pie_crt: false,
            has_non_pie_crt: false,
            sdk_version: Some("15.2".to_string()),
            min_macos_version: Some("11.0".to_string()),
            arch: Some("arm64".to_string()),
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        };
        let rust_lld = dir.path().join("rust-lld");

        let bc_obj = emit_dir.join("cgu0.rcgu.o");
        let wrapped_bc_obj = emit_dir.join("cgu1.rcgu.o");
        let fake_o_named_arg = emit_dir.join("exported.o");
        let macho_obj = emit_dir.join("native.o");
        std::fs::write(&bc_obj, b"BC\xc0\xde_bitcode_payload").unwrap();
        let mut wrapped_bc = vec![0u8; 28];
        wrapped_bc[0..4].copy_from_slice(&crate::worker::bitcode::LLVM_BITCODE_WRAPPER_MAGIC);
        wrapped_bc[8..12].copy_from_slice(&20u32.to_le_bytes());
        wrapped_bc[20..24].copy_from_slice(&crate::worker::bitcode::LLVM_BITCODE_MAGIC);
        std::fs::write(&wrapped_bc_obj, &wrapped_bc).unwrap();
        std::fs::write(&fake_o_named_arg, b"BC\xc0\xde_should_not_be_collected").unwrap();
        let mut macho_hdr = vec![0u8; 32];
        macho_hdr[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        std::fs::write(&macho_obj, &macho_hdr).unwrap();

        let out_bin = emit_dir.join("app");
        let cc_args = vec![
            "-arch".to_string(),
            "arm64".to_string(),
            "-isysroot".to_string(),
            sdk_dir.to_string_lossy().into_owned(),
            "-flto=thin".to_string(),
            "-plugin-opt=O2".to_string(),
            "--plugin-opt".to_string(),
            "mcpu=apple-m1".to_string(),
            "-lto-O2".to_string(),
            "--lto-partitions=4".to_string(),
            "-Xlinker".to_string(),
            "-flto=thin".to_string(),
            "-Xlinker".to_string(),
            "-object_path_lto".to_string(),
            "-Xlinker".to_string(),
            emit_dir.join("app.lto.o").to_string_lossy().into_owned(),
            "-Xlinker".to_string(),
            "-mllvm".to_string(),
            "-Xlinker".to_string(),
            "-threads=2".to_string(),
            "-Wl,-lto_library,/opt/libLTO.dylib".to_string(),
            "-Wl,-cache_path_lto,/tmp/outside_cache".to_string(),
            "-Wl,-plugin-opt,-O3".to_string(),
            "-Wl,-dead_strip".to_string(),
            "-Xlinker".to_string(),
            "-exported_symbols_list".to_string(),
            "-Xlinker".to_string(),
            fake_o_named_arg.to_string_lossy().into_owned(),
            "-framework".to_string(),
            "Security".to_string(),
            bc_obj.to_string_lossy().into_owned(),
            wrapped_bc_obj.to_string_lossy().into_owned(),
            macho_obj.to_string_lossy().into_owned(),
            "-o".to_string(),
            out_bin.to_string_lossy().into_owned(),
        ];

        // With strip_lto_flags = false, -Wl,-lto_library,/opt/libLTO.dylib is rejected.
        assert!(
            translate_cc_args_to_lld_with_cwd(
                &cc_args,
                &rust_lld,
                &sysroot_dir,
                &rustc_sysroot,
                &meta,
                false,
                Some(&work_dir),
            )
            .is_err()
        );

        let (prefix_args, lld_args) = translate_cc_args_to_lld_with_cwd(
            &cc_args,
            &rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
            true,
            Some(&work_dir),
        )
        .expect("translate_cc_args_to_lld_with_cwd with strip_lto_flags=true must succeed");

        assert_eq!(prefix_args, vec!["-flavor", "darwin"]);
        for forbidden in [
            "-flto=thin",
            "-plugin-opt=O2",
            "--plugin-opt",
            "mcpu=apple-m1",
            "-lto-O2",
            "--lto-partitions=4",
            "-object_path_lto",
            "-mllvm",
            "-threads=2",
            "-lto_library",
            "-cache_path_lto",
            "-plugin-opt",
            "-O3",
        ] {
            assert!(
                !lld_args.iter().any(|a| a == forbidden),
                "unexpected LTO flag {forbidden:?} remaining in {lld_args:?}"
            );
        }
        assert!(lld_args.iter().any(|a| a == "-dead_strip"));
        assert!(lld_args.windows(2).any(|w| w == ["-framework", "Security"]));

        // Also test collect_bitcode_object_arg_indices skips -platform_version <plat> <min> <sdk>
        // (even if one of its tokens happens to look like *.o) and all Darwin value-taking flags.
        let mut synthetic_lld_args = vec![
            "-platform_version".to_string(),
            "macos".to_string(),
            "11.0".to_string(),
            bc_obj.to_string_lossy().into_owned(), // skipped as 4th token of -platform_version
        ];
        synthetic_lld_args.extend(lld_args.clone());
        let collected =
            collect_bitcode_object_arg_indices(&synthetic_lld_args, &work_dir, SysrootFlavor::Darwin);
        assert_eq!(
            collected.len(),
            2,
            "expected cgu0.rcgu.o and wrapped cgu1.rcgu.o, got {collected:?}"
        );
        assert_eq!(collected[0].1, bc_obj);
        assert_eq!(synthetic_lld_args[collected[0].0], bc_obj.to_string_lossy());
        assert_eq!(collected[1].1, wrapped_bc_obj);
        assert_eq!(
            synthetic_lld_args[collected[1].0],
            wrapped_bc_obj.to_string_lossy()
        );
    }

    fn sample_msvc_meta() -> SysrootMetadata {
        SysrootMetadata {
            version: SYSROOT_METADATA_VERSION,
            flavor: SysrootFlavor::WindowsMsvc,
            target_triple: "x86_64-pc-windows-msvc".to_string(),
            client_glibc: None,
            pt_interp: None,
            has_pie_crt: false,
            has_non_pie_crt: false,
            sdk_version: Some("10.0.26100.0".to_string()),
            min_macos_version: None,
            arch: Some("x64".to_string()),
            ext_dirs: vec!["ext/0".to_string()],
            framework_dirs: Vec::new(),
            msvc_version: Some("14.42.34433".to_string()),
            sdk_lib_dirs: vec![
                "sdk/msvc/lib/x64".to_string(),
                "sdk/ucrt/x64".to_string(),
                "sdk/um/x64".to_string(),
            ],
        }
    }

    #[test]
    fn decode_and_parse_utf16le_bom_msvc_response_file_with_spaces_and_quotes() {
        let raw_text = r#"/NOLOGO "/OUT:dir with spaces/app.exe" "quoted\"arg" C:\path\with\single'quote "trail\\""#;
        let mut utf16le_bytes = vec![0xFFu8, 0xFE];
        for unit in raw_text.encode_utf16() {
            utf16le_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded = decode_response_file_bytes(&utf16le_bytes, "linker.rsp", true).unwrap();
        assert_eq!(decoded, raw_text);

        let parsed = parse_msvc_response_file(&decoded, "linker.rsp").unwrap();
        assert_eq!(
            parsed,
            vec![
                "/NOLOGO",
                "/OUT:dir with spaces/app.exe",
                "quoted\"arg",
                "C:\\path\\with\\single'quote",
                "trail\\",
            ]
        );

        // Roundtrip format_msvc_response_file -> parse_msvc_response_file
        let roundtrip_in = vec![
            "".to_string(),
            "simple.obj".to_string(),
            "with space\\".to_string(),
            "say \"hi\"".to_string(),
            "a'b".to_string(),
        ];
        let formatted = format_msvc_response_file(&roundtrip_in);
        let roundtrip_out = parse_msvc_response_file(&formatted, "rt.rsp").unwrap();
        assert_eq!(roundtrip_out, roundtrip_in);

        // Odd byte length UTF-16LE fails closed
        let mut odd_bytes = utf16le_bytes.clone();
        odd_bytes.push(0x00);
        assert!(matches!(
            decode_response_file_bytes(&odd_bytes, "odd.rsp", true),
            Err(LldDriverError::ResponseFile { .. })
        ));

        // Invalid UTF-16LE surrogate fails closed
        let bad_surrogate = vec![0xFF, 0xFE, 0x00, 0xD8];
        assert!(matches!(
            decode_response_file_bytes(&bad_surrogate, "surrogate.rsp", true),
            Err(LldDriverError::ResponseFile { .. })
        ));

        // Unterminated quote fails closed
        assert!(matches!(
            parse_msvc_response_file(r#""unclosed"#, "bad.rsp"),
            Err(LldDriverError::ResponseFile { .. })
        ));

        // UTF-8 BOM also works
        let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
        utf8_bom.extend_from_slice(b"/NOLOGO main.obj");
        assert_eq!(
            decode_response_file_bytes(&utf8_bom, "u8.rsp", true).unwrap(),
            "/NOLOGO main.obj"
        );
    }

    #[test]
    fn generate_msvc_vfs_overlay_yaml_is_valid_case_insensitive_json_and_dedups_case_collisions() {
        let dir = TempDir::new().unwrap();
        let lib_a = dir.path().join("lib_a");
        let lib_b = dir.path().join("lib_b");
        let sub_dir = lib_a.join("subdir");
        let outside_file = dir.path().join("outside.lib");
        let missing_dir = dir.path().join("does_not_exist");
        std::fs::create_dir_all(&lib_a).unwrap();
        std::fs::create_dir_all(&lib_b).unwrap();
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::write(&outside_file, b"outside").unwrap();
        std::fs::write(lib_a.join("Kernel32.lib"), b"k32-upper").unwrap();
        std::fs::write(lib_a.join("kernel32.lib"), b"k32-lower").unwrap();
        std::fs::write(lib_a.join("advapi32.lib"), b"adv").unwrap();
        std::fs::write(lib_b.join("ucrt.lib"), b"ucrt").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(lib_a.join("advapi32.lib"), lib_a.join("alias.lib")).unwrap();
            std::os::unix::fs::symlink(&outside_file, lib_a.join("escape.lib")).unwrap();
            std::os::unix::fs::symlink(&sub_dir, lib_a.join("dir_link")).unwrap();
        }

        let roots = vec![
            lib_a.clone(),
            lib_a.join(".").join("../lib_a"), // normalized duplicate
            missing_dir,
            lib_b.clone(),
        ];
        let json_str = generate_msvc_vfs_overlay_yaml(&roots).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["version"], 0);
        assert_eq!(parsed["case-sensitive"], false);
        assert_eq!(parsed["use-external-names"], true);

        let arr = parsed["roots"].as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["name"], lib_a.to_string_lossy().as_ref());
        assert_eq!(arr[1]["name"], lib_b.to_string_lossy().as_ref());

        let contents_a = arr[0]["contents"].as_array().unwrap();
        let names_a: Vec<&str> = contents_a
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        // Kernel32.lib (ASCII 'K' < 'k') deduplicates kernel32.lib; subdir, escape.lib, dir_link skipped.
        assert_eq!(names_a, vec!["Kernel32.lib", "advapi32.lib", "alias.lib"]);
        assert!(!names_a.contains(&"kernel32.lib"));
        assert!(!names_a.contains(&"escape.lib"));
        assert!(!names_a.contains(&"subdir"));
    }

    #[test]
    fn translate_msvc_args_injects_vfsoverlay_libpaths_in_precedence_order_pdbaltpath_lldignoreenv_and_threads()
    {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("job_msvc");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let deps_dir = sandbox_dir.join("deps").join("0");
        let emit_dir = sandbox_dir.join("emit");
        let src_dir = sandbox_dir.join("src");
        let rustc_sysroot = dir.path().join("toolchain");
        let rustlib_target = rustc_sysroot
            .join("lib")
            .join("rustlib")
            .join("x86_64-pc-windows-msvc")
            .join("lib");
        let ext_0 = sysroot_dir.join("ext").join("0");
        let sdk_msvc = sysroot_dir.join("sdk").join("msvc").join("lib").join("x64");
        let sdk_ucrt = sysroot_dir.join("sdk").join("ucrt").join("x64");
        let sdk_um = sysroot_dir.join("sdk").join("um").join("x64");
        for d in [
            &deps_dir,
            &emit_dir,
            &src_dir,
            &rustlib_target,
            &ext_0,
            &sdk_msvc,
            &sdk_ucrt,
            &sdk_um,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(sdk_um.join("Kernel32.lib"), b"k32").unwrap();

        let meta = sample_msvc_meta();
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        // Create UTF-16LE BOM response file as rustc does on windows-msvc
        let rsp_path = sandbox_dir.join("linker.rsp");
        let rsp_args = format!(
            "/NOLOGO\n/LIBPATH:{}\n/LIBPATH:{}\n{}/main.rcgu.o\nkernel32.lib\n/WHOLEARCHIVE:foo.lib\n/INCLUDE:__fltused\n/ALTERNATENAME:__imp_a=b\n/SAFESEH:NO\n/NOIMPLIB\n/OUT:{}/app.exe\n/PDB:{}/app.pdb\n/IMPLIB:{}/app.lib\n",
            deps_dir.display(),
            rustlib_target.display(),
            emit_dir.display(),
            emit_dir.display(),
            emit_dir.display(),
            emit_dir.display(),
        );
        let mut rsp_bytes = vec![0xFFu8, 0xFE];
        for unit in rsp_args.encode_utf16() {
            rsp_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&rsp_path, &rsp_bytes).unwrap();

        let rust_lld = dir.path().join("rust-lld");
        let (prefix_args, lld_args) = translate_cc_args_to_lld_with_cwd(
            &[format!("@{}", rsp_path.display())],
            &rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
            false,
            Some(&src_dir),
        )
        .unwrap();
        assert_eq!(prefix_args, vec!["-flavor", "link"]);
        assert_eq!(
            &lld_args[..3],
            &["/NOLOGO", "/lldignoreenv", "/PDBALTPATH:%_PDB%"]
        );
        assert!(lld_args.contains(&"kernel32.lib".to_string()));
        assert!(lld_args.contains(&"/WHOLEARCHIVE:foo.lib".to_string()));
        assert!(lld_args.contains(&"/INCLUDE:__fltused".to_string()));
        assert!(lld_args.contains(&"/ALTERNATENAME:__imp_a=b".to_string()));
        assert!(lld_args.contains(&"/SAFESEH:NO".to_string()));
        assert!(lld_args.contains(&"/NOIMPLIB".to_string()));

        let libpaths: Vec<&str> = lld_args
            .iter()
            .filter_map(|a| a.strip_prefix("/LIBPATH:"))
            .collect();
        assert_eq!(
            libpaths,
            vec![
                deps_dir.to_string_lossy().as_ref(),
                rustlib_target.to_string_lossy().as_ref(),
                ext_0.to_string_lossy().as_ref(),
                sdk_msvc.to_string_lossy().as_ref(),
                sdk_ucrt.to_string_lossy().as_ref(),
                sdk_um.to_string_lossy().as_ref(),
            ]
        );

        // Now run through run_lld_driver_inner and verify /vfsoverlay:<path> and /threads:<N>
        let recorded_args_path = dir.path().join("recorded_msvc_args.txt");
        let captured_vfs_path = dir.path().join("captured_vfs.json");
        let fake_lld = dir.path().join("lld-link");
        std::fs::write(
            &fake_lld,
            format!(
                "#!/bin/sh\n: > '{}'\nfor a in \"$@\"; do\n  printf '%s\\n' \"$a\" >> '{}'\n  case \"$a\" in\n    /vfsoverlay:*) cp \"${{a#/vfsoverlay:}}\" '{}' ;;\n  esac\ndone\n",
                recorded_args_path.display(),
                recorded_args_path.display(),
                captured_vfs_path.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        let fallback_file = dir.path().join("fallback.txt");
        let code = run_lld_driver_inner(
            &[format!("@{}", rsp_path.display())],
            &fake_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            Some(3),
            None,
            None,
        );
        assert_eq!(code, 0);
        assert!(!fallback_file.exists());

        let recorded = std::fs::read_to_string(&recorded_args_path).unwrap();
        let recorded_lines: Vec<&str> = recorded.lines().collect();
        assert!(recorded_lines.contains(&"/NOLOGO"));
        assert!(recorded_lines.contains(&"/lldignoreenv"));
        assert!(recorded_lines.contains(&"/PDBALTPATH:%_PDB%"));
        assert!(recorded_lines.contains(&"/threads:3"));
        assert!(recorded_lines.iter().any(|l| l.starts_with("/vfsoverlay:")));

        let vfs_json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&captured_vfs_path).unwrap()).unwrap();
        assert_eq!(vfs_json["case-sensitive"], false);
        let vfs_roots = vfs_json["roots"].as_array().unwrap();
        assert!(
            vfs_roots
                .iter()
                .any(|r| r["name"] == sdk_um.to_string_lossy().as_ref()
                    && r["contents"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|f| f["name"] == "Kernel32.lib"))
        );
    }

    #[test]
    fn translate_msvc_args_distinguishes_posix_sandbox_paths_from_msvc_flags_and_rejects_forbidden_and_host_paths()
    {
        assert!(is_msvc_posix_abs_path("/__shardc__/emit/foo.rcgu.o"));
        assert!(is_msvc_posix_abs_path("/opt/rust/lib/libstd.rlib"));
        assert!(!is_msvc_posix_abs_path("/NOLOGO"));
        assert!(!is_msvc_posix_abs_path("/OUT:/__shardc__/emit/app.exe"));
        assert!(!is_msvc_posix_abs_path("/LIBPATH:/__shardc__/deps/0"));
        assert!(!is_msvc_posix_abs_path("kernel32.lib"));

        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("job_msvc_sec");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let emit_dir = sandbox_dir.join("emit");
        let src_dir = sandbox_dir.join("src");
        let rustc_sysroot = dir.path().join("toolchain");
        let rustlib_target = rustc_sysroot
            .join("lib")
            .join("rustlib")
            .join("x86_64-pc-windows-msvc")
            .join("lib");
        for d in [&sysroot_dir, &emit_dir, &src_dir, &rustlib_target] {
            std::fs::create_dir_all(d).unwrap();
        }
        let meta = sample_msvc_meta();
        let lld_link = PathBuf::from("/usr/bin/lld-link");

        // Confined POSIX paths (sandbox + rustlib) and bare .lib succeed
        let (prefix, translated) = translate_cc_args_to_lld_with_cwd(
            &[
                format!("{}/foo.rcgu.o", emit_dir.display()),
                format!("{}/libstd.rlib", rustlib_target.display()),
                "bcrypt.lib".to_string(),
                format!("/OUT:{}/out.exe", emit_dir.display()),
                format!("/LIBPATH:{}", rustlib_target.display()),
            ],
            &lld_link,
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
            false,
            Some(&src_dir),
        )
        .unwrap();
        assert!(prefix.is_empty());
        assert!(translated.contains(&format!("{}/foo.rcgu.o", emit_dir.display())));
        assert!(translated.contains(&format!("{}/libstd.rlib", rustlib_target.display())));

        // Output flags must NOT target rustlib_root
        assert!(
            translate_cc_args_to_lld_with_cwd(
                &[format!("/OUT:{}/evil.exe", rustlib_target.display())],
                &lld_link,
                &sysroot_dir,
                &rustc_sysroot,
                &meta,
                false,
                Some(&src_dir),
            )
            .is_err()
        );

        // Reject host paths, traversal, backslashes, and forbidden MSVC flags
        let bad_cases = [
            "/etc/passwd".to_string(),
            "/LIBPATH:/usr/lib".to_string(),
            format!("/OUT:{}/../../escape.exe", emit_dir.display()),
            "/OUT:C:\\temp\\bad.exe".to_string(),
            "/VFSOVERLAY:/tmp/evil.yaml".to_string(),
            "/MANIFESTINPUT:/tmp/app.manifest".to_string(),
            "/MANIFESTFILE:/tmp/out.manifest".to_string(),
            "/STUB:/tmp/stub.exe".to_string(),
            "/WINSYSROOT:/tmp/winsys".to_string(),
            "/WINSDKDIR:/tmp/winsdk".to_string(),
            "/VCTOOLSDIR:/tmp/vc".to_string(),
            "/DIASDKDIR:/tmp/dia".to_string(),
            "/REPRODUCE:/tmp/repro.tar".to_string(),
            "/PDBALTPATH:C:\\secret".to_string(),
            "/DELAYLOAD:foo.dll".to_string(),
            "/WHOLEARCHIVE:/etc/passwd".to_string(),
            "/LTCG".to_string(),
            "/OPT:LLDLTO=2".to_string(),
            "/MLLVM:-debug".to_string(),
        ];
        for bad in bad_cases {
            let res = translate_cc_args_to_lld_with_cwd(
                &[bad.clone()],
                &lld_link,
                &sysroot_dir,
                &rustc_sysroot,
                &meta,
                false,
                Some(&src_dir),
            );
            assert!(
                matches!(res, Err(LldDriverError::UnsupportedFlag(_))),
                "expected UnsupportedFlag for {bad:?}, got {res:?}"
            );
        }

        // With strip_lto_flags = true, /LTCG, /MLLVM:..., and /OPT:REF,LLDLTO=2 are stripped/cleaned
        let (_, lto_stripped) = translate_cc_args_to_lld_with_cwd(
            &[
                "/LTCG".to_string(),
                "/MLLVM:-O2".to_string(),
                "/OPT:LLDLTO=2".to_string(),
                "/OPT:REF,LLDLTO=2,NOICF".to_string(),
                format!("{}/foo.rcgu.o", emit_dir.display()),
            ],
            &lld_link,
            &sysroot_dir,
            &rustc_sysroot,
            &meta,
            true,
            Some(&src_dir),
        )
        .unwrap();
        assert!(!lto_stripped.iter().any(|a| a.contains("LTCG")));
        assert!(!lto_stripped.iter().any(|a| a.contains("MLLVM")));
        assert!(!lto_stripped.iter().any(|a| a.contains("LLDLTO")));
        assert!(lto_stripped.contains(&"/OPT:REF,NOICF".to_string()));
    }

    fn build_test_ar(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = b"!<arch>\n".to_vec();
        for (name, data) in members {
            let hdr = format!(
                "{name:<16}0           0     0     644     {:<10}`\n",
                data.len()
            );
            assert_eq!(hdr.len(), 60);
            out.extend_from_slice(hdr.as_bytes());
            out.extend_from_slice(data);
            if data.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    }

    #[test]
    fn dtlto_distributor_ipc_and_tier2_whole_link_fallback() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = TempDir::new().unwrap();
        let sentinel_path = dir.path().join("dtlto_fallback.sentinel");

        // 1. Missing dist-file.json arg -> writes sentinel and returns 1.
        let _ = std::fs::remove_file(&sentinel_path);
        assert_eq!(
            run_dtlto_distributor_inner(&[], None, Some(&sentinel_path), None),
            1
        );
        assert!(sentinel_path.exists());

        // 2. Relative dist_file_path is absolutized & lexically normalized; ok: true -> exit 0, no sentinel.
        let sock_dist = std::env::temp_dir().join(format!(
            "mr-test-dtlto-dist-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&sock_dist);
        let listener = UnixListener::bind(&sock_dist).unwrap();
        let expected_abs_dist = lexical_normalize(
            &std::env::current_dir()
                .unwrap()
                .join("sub/dist-file.json"),
        )
        .to_string_lossy()
        .into_owned();
        let server_dist = std::thread::spawn(move || {
            // (a) ok: true
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(&mut s1);
            let mut l1 = String::new();
            r1.read_line(&mut l1).unwrap();
            let req1: LldDtltoIpcRequest = serde_json::from_str(l1.trim()).unwrap();
            match req1 {
                LldDtltoIpcRequest::Distribute { dist_file_path } => {
                    assert_eq!(dist_file_path, expected_abs_dist);
                }
                other => panic!("expected Distribute, got {other:?}"),
            }
            let mut resp1 = serde_json::to_string(&LldDtltoIpcResponse::ok_empty()).unwrap();
            resp1.push('\n');
            s1.write_all(resp1.as_bytes()).unwrap();
            s1.flush().unwrap();

            // (b) ok: false, fallback_whole_link: true
            let (mut s2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(&mut s2);
            let mut l2 = String::new();
            r2.read_line(&mut l2).unwrap();
            let mut resp2 =
                serde_json::to_string(&LldDtltoIpcResponse::err(true, "transient cap reached"))
                    .unwrap();
            resp2.push('\n');
            s2.write_all(resp2.as_bytes()).unwrap();
            s2.flush().unwrap();

            // (c) IPC transport error (close without writing)
            let (s3, _) = listener.accept().unwrap();
            drop(s3);

            // (d) ok: false, fallback_whole_link: false (no sentinel!)
            let (mut s4, _) = listener.accept().unwrap();
            let mut r4 = BufReader::new(&mut s4);
            let mut l4 = String::new();
            r4.read_line(&mut l4).unwrap();
            let mut resp4 =
                serde_json::to_string(&LldDtltoIpcResponse::err(false, "fatal user error"))
                    .unwrap();
            resp4.push('\n');
            s4.write_all(resp4.as_bytes()).unwrap();
            s4.flush().unwrap();
        });

        let _ = std::fs::remove_file(&sentinel_path);
        assert_eq!(
            run_dtlto_distributor_inner(
                &["./sub/./../sub/dist-file.json".to_string()],
                Some(&sock_dist),
                Some(&sentinel_path),
                None,
            ),
            0
        );
        assert!(!sentinel_path.exists());

        assert_eq!(
            run_dtlto_distributor_inner(
                &["/abs/dist-file.json".to_string()],
                Some(&sock_dist),
                Some(&sentinel_path),
                None,
            ),
            1
        );
        assert_eq!(
            std::fs::read_to_string(&sentinel_path).unwrap(),
            "transient cap reached"
        );

        let _ = std::fs::remove_file(&sentinel_path);
        assert_eq!(
            run_dtlto_distributor_inner(
                &["/abs/dist-file.json".to_string()],
                Some(&sock_dist),
                Some(&sentinel_path),
                None,
            ),
            1
        );
        assert!(sentinel_path.exists(), "IPC EOF must write fallback sentinel");

        let _ = std::fs::remove_file(&sentinel_path);
        assert_eq!(
            run_dtlto_distributor_inner(
                &["/abs/dist-file.json".to_string()],
                Some(&sock_dist),
                Some(&sentinel_path),
                None,
            ),
            1
        );
        assert!(
            !sentinel_path.exists(),
            "explicit fallback_whole_link=false must NOT write fallback sentinel"
        );
        server_dist.join().unwrap();
        let _ = std::fs::remove_file(&sock_dist);

        // 3. Disallowed flags: --thinlto-*, -plugin-opt=thinlto-*, --plugin-opt=thinlto-*,
        //    and two-token -plugin-opt / --plugin-opt thinlto-* (single, -Wl,, -Xlinker).
        let sandbox_dir = dir.path().join("job_dtlto_flags");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let rustc_sysroot = dir.path().join("toolchain");
        let src_dir = sandbox_dir.join("src");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&src_dir).unwrap();
        let meta = sample_meta(true);
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        for disallowed in [
            vec!["-Wl,--thinlto-distributor=/bin/sh"],
            vec!["-Wl,--thinlto-remote-compiler=/bin/sh"],
            vec!["-Wl,--thinlto-index-only"],
            vec!["-Wl,--thinlto-emit-imports-files"],
            vec!["-Wl,--thinlto-emit-index-files"],
            vec!["-Wl,--thinlto-emit-index-files=foo"],
            vec!["--thinlto-emit-index-files"],
            vec!["-Wl,--thinlto-prefix-replace=a;b"],
            vec!["-Wl,--thinlto-object-suffix-replace=.a;.b"],
            vec!["-Wl,--thinlto-single-module=foo"],
            vec!["-Wl,-plugin-opt=thinlto-index-only"],
            vec!["-Wl,--plugin-opt=thinlto-index-only"],
            vec!["-plugin-opt", "thinlto-index-only"],
            vec!["--plugin-opt", "thinlto-emit-imports-files"],
            vec!["-Wl,-plugin-opt,thinlto-index-only"],
            vec!["-Wl,-plugin-opt", "-Wl,thinlto-index-only"],
            vec!["-Xlinker", "-plugin-opt", "-Wl,thinlto-index-only"],
            vec!["-Xlinker", "-plugin-opt", "-Xlinker", "thinlto-index-only"],
        ] {
            let owned: Vec<String> = disallowed.iter().map(|s| (*s).to_string()).collect();
            let res = translate_cc_args_to_lld_with_cwd(
                &owned,
                Path::new("/usr/bin/rust-lld"),
                &sysroot_dir,
                &rustc_sysroot,
                &meta,
                false,
                Some(&src_dir),
            );
            assert!(
                matches!(res, Err(LldDriverError::UnsupportedFlag(_))),
                "expected UnsupportedFlag for {disallowed:?}, got {res:?}"
            );
        }
        assert!(!is_disallowed_raw_ld_flag("--plugin-opt=thinlto"));
        assert!(!is_disallowed_raw_ld_flag("--thinlto-jobs=4"));

        // 4. run_lld_driver_inner DTLTO unpack + distributor sentinel Tier-2 fallback:
        //    verifies CleanupForFallback wait BEFORE Tier-2 rust-lld, boost re-query, and thread limit.
        let dtlto_dir = sandbox_dir.join("dtlto");
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        let mut bc_payload = crate::worker::bitcode::LLVM_BITCODE_MAGIC.to_vec();
        bc_payload.extend_from_slice(b"bitcode-body");
        let rlib_bytes = build_test_ar(&[("dep.rcgu.o/", &bc_payload)]);
        let rlib_path = sandbox_dir.join("libdep.rlib");
        std::fs::write(&rlib_path, &rlib_bytes).unwrap();
        let main_o = sandbox_dir.join("main.o");
        std::fs::write(&main_o, b"\x7fELF\x02\x01\x01\x00").unwrap();

        let fake_rust_lld = dir.path().join("rust-lld");
        let inv1_args_file = dir.path().join("inv1_args.txt");
        let inv2_args_file = dir.path().join("inv2_args.txt");
        let cleanup_marker = dir.path().join("cleanup_acked.marker");
        let driver_sentinel = dir.path().join("driver_dtlto.sentinel");
        let fake_helper = dir.path().join("shardc-helper");
        std::fs::write(&fake_helper, b"#!/bin/sh\nexit 0\n").unwrap();

        std::fs::write(
            &fake_rust_lld,
            format!(
                r#"#!/bin/sh
set -eu
is_dtlto=0
for a in "$@"; do
  case "$a" in
    --thinlto-distributor=*) is_dtlto=1 ;;
  esac
done
if [ "$is_dtlto" = "1" ]; then
  printf '%s\n' "$@" > '{inv1}'
  printf 'peer OOM fallback' > '{sentinel}'
  exit 1
fi
if [ ! -f '{cleanup_marker}' ]; then
  echo "CleanupForFallback was not awaited before Tier-2 spawn!" >&2
  exit 99
fi
printf '%s\n' "$@" > '{inv2}'
exit 0
"#,
                inv1 = inv1_args_file.display(),
                inv2 = inv2_args_file.display(),
                sentinel = driver_sentinel.display(),
                cleanup_marker = cleanup_marker.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rust_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        let ipc_sock = std::env::temp_dir().join(format!(
            "mr-test-dtlto-ipc-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let boost_sock = std::env::temp_dir().join(format!(
            "mr-test-dtlto-boost-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&ipc_sock);
        let _ = std::fs::remove_file(&boost_sock);
        let ipc_listener = UnixListener::bind(&ipc_sock).unwrap();
        let boost_listener = UnixListener::bind(&boost_sock).unwrap();

        let cleanup_marker_c = cleanup_marker.clone();
        let ipc_server = std::thread::spawn(move || {
            // Expect 2 CleanupForFallback requests: (a) distributor sentinel, (b) thin-archive unpack fallback.
            for _ in 0..2 {
                let (mut stream, _) = ipc_listener.accept().unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: LldDtltoIpcRequest = serde_json::from_str(line.trim()).unwrap();
                assert!(matches!(req, LldDtltoIpcRequest::CleanupForFallback { .. }));
                std::thread::sleep(Duration::from_millis(25));
                std::fs::write(&cleanup_marker_c, b"acked").unwrap();
                let mut resp = serde_json::to_string(&LldDtltoIpcResponse::ok_empty()).unwrap();
                resp.push('\n');
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });

        let boost_server = std::thread::spawn(move || {
            for threads in [6u32, 4u32, 5u32] {
                let (mut stream, _) = boost_listener.accept().unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut resp = serde_json::to_string(&LldLinkBoostResponse { threads }).unwrap();
                resp.push('\n');
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });

        let fallback_file = dir.path().join("fallback.txt");
        let code_a = run_lld_driver_inner(
            &[
                "-pie".to_string(),
                main_o.to_string_lossy().into_owned(),
                rlib_path.to_string_lossy().into_owned(),
            ],
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            Some(2),
            Some(&boost_sock),
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&driver_sentinel),
                transparent_dtlto: false,
                extract_embedded_llvmbc: false,
                host_stage: false,
                mold_bin: None,
            }),
        );
        assert_eq!(code_a, 0);
        assert!(!fallback_file.exists());
        assert!(!driver_sentinel.exists(), "sentinel must be removed after fallback");

        let inv1: Vec<String> = std::fs::read_to_string(&inv1_args_file)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(inv1.contains(&format!(
            "--thinlto-distributor={}",
            fake_helper.display()
        )));
        assert!(inv1.contains(&format!(
            "--thinlto-distributor-arg={}",
            crate::cli::INTERNAL_DTLTO_DISTRIBUTOR_SUBCOMMAND
        )));
        assert!(inv1.contains(&format!(
            "--thinlto-remote-compiler={DTLTO_REMOTE_COMPILER_MARKER}"
        )));
        assert!(inv1.contains(&"--threads=6".to_string()));
        assert!(inv1.contains(&"--start-lib".to_string()));
        assert!(inv1.contains(&"--end-lib".to_string()));
        assert!(inv1.iter().any(|a| a.starts_with("/__shardc__/dtlto/") && a.ends_with(".bc")));

        let inv2: Vec<String> = std::fs::read_to_string(&inv2_args_file)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(!inv2.iter().any(|a| a.starts_with("--thinlto-distributor")));
        assert!(inv2.contains(&rlib_path.to_string_lossy().into_owned()));
        assert!(inv2.contains(&"--threads=4".to_string()));

        // 5. Unpack failure (thin archive) -> waits for CleanupForFallback, falls back cleanly.
        let _ = std::fs::remove_file(&cleanup_marker);
        let thin_rlib = sandbox_dir.join("libthin.rlib");
        std::fs::write(&thin_rlib, b"!<thin>\n").unwrap();
        let code_b = run_lld_driver_inner(
            &[
                "-pie".to_string(),
                main_o.to_string_lossy().into_owned(),
                thin_rlib.to_string_lossy().into_owned(),
            ],
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            Some(2),
            Some(&boost_sock),
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&driver_sentinel),
                transparent_dtlto: false,
                extract_embedded_llvmbc: false,
                host_stage: false,
                mold_bin: None,
            }),
        );
        assert_eq!(code_b, 0);
        let inv2_b: Vec<String> = std::fs::read_to_string(&inv2_args_file)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(inv2_b.contains(&thin_rlib.to_string_lossy().into_owned()));
        assert!(inv2_b.contains(&"--threads=5".to_string()));

        ipc_server.join().unwrap();
        boost_server.join().unwrap();
        let _ = std::fs::remove_file(&ipc_sock);
        let _ = std::fs::remove_file(&boost_sock);
    }

    #[test]
    fn transparent_dtlto_fallback_preserves_sentinel_and_does_not_respawn_lld() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sysroot_dir = dir.path().join("sysroot");
        let rustc_sysroot = dir.path().join("rustc_sysroot");
        let dtlto_dir = dir.path().join("dtlto");
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        let meta = sample_meta(true);
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let mut bc_payload = crate::worker::bitcode::LLVM_BITCODE_MAGIC.to_vec();
        bc_payload.extend_from_slice(b"bitcode-body");
        let rlib_bytes = build_test_ar(&[("dep.rcgu.o/", &bc_payload)]);
        let rlib_path = dir.path().join("libdep.rlib");
        std::fs::write(&rlib_path, &rlib_bytes).unwrap();
        let main_o = dir.path().join("main.o");
        std::fs::write(&main_o, b"\x7fELF\x02\x01\x01\x00").unwrap();

        let lld_spawn_count_file = dir.path().join("lld_spawns.txt");
        let fake_rust_lld = dir.path().join("rust-lld");
        let driver_sentinel = dir.path().join("dtlto_fallback");
        let fallback_file = dir.path().join("lld_fallback.txt");
        let fake_helper = dir.path().join("shardc-helper");
        std::fs::write(&fake_helper, b"#!/bin/sh\nexit 0\n").unwrap();

        std::fs::write(
            &fake_rust_lld,
            format!(
                r#"#!/bin/sh
printf 'spawn\n' >> '{spawns}'
printf 'peer OOM transparent fallback' > '{sentinel}'
exit 1
"#,
                spawns = lld_spawn_count_file.display(),
                sentinel = driver_sentinel.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rust_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        let ipc_sock = std::env::temp_dir().join(format!(
            "mr-test-tdtlto-ipc-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&ipc_sock);
        let ipc_listener = UnixListener::bind(&ipc_sock).unwrap();

        let reasons = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let reasons_c = std::sync::Arc::clone(&reasons);
        let ipc_server = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = ipc_listener.accept().unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: LldDtltoIpcRequest = serde_json::from_str(line.trim()).unwrap();
                match req {
                    LldDtltoIpcRequest::CleanupForFallback { reason } => {
                        reasons_c.lock().unwrap().push(reason);
                    }
                    other => panic!("expected CleanupForFallback, got {other:?}"),
                }
                let mut resp = serde_json::to_string(&LldDtltoIpcResponse::ok_empty()).unwrap();
                resp.push('\n');
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });

        let base_args = vec![
            "-pie".to_string(),
            main_o.to_string_lossy().into_owned(),
            rlib_path.to_string_lossy().into_owned(),
        ];

        // 1. Distributor sentinel fallback in transparent mode: exits 1, preserves sentinel,
        //    does NOT write lld_fallback.txt, and spawns rust-lld only ONCE (no Tier-2 respawn).
        let code1 = run_lld_driver_inner(
            &base_args,
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            None,
            None,
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&driver_sentinel),
                transparent_dtlto: true,
                extract_embedded_llvmbc: true,
                host_stage: false,
                mold_bin: None,
            }),
        );
        assert_eq!(code1, 1);
        assert!(driver_sentinel.exists(), "fallback_sentinel must be preserved");
        assert_eq!(
            std::fs::read_to_string(&driver_sentinel).unwrap(),
            "peer OOM transparent fallback"
        );
        assert!(!fallback_file.exists(), "lld_fallback.txt must NOT be written");
        assert_eq!(
            std::fs::read_to_string(&lld_spawn_count_file).unwrap().lines().count(),
            1,
            "single-worker rust-lld must NOT be re-spawned in transparent mode"
        );

        // 2. Unpack failure (0 staged bitcode) in transparent mode: exits 1, writes sentinel, no respawn.
        let _ = std::fs::remove_file(&driver_sentinel);
        let code2 = run_lld_driver_inner(
            &["-pie".to_string(), main_o.to_string_lossy().into_owned()],
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            None,
            None,
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&driver_sentinel),
                transparent_dtlto: true,
                extract_embedded_llvmbc: true,
                host_stage: false,
                mold_bin: None,
            }),
        );
        assert_eq!(code2, 1);
        assert!(driver_sentinel.exists());
        assert!(!fallback_file.exists());
        assert_eq!(
            std::fs::read_to_string(&lld_spawn_count_file).unwrap().lines().count(),
            1
        );

        // 3. dtlto_armed.is_none() (e.g., bitcode_ipc_sock present) while transparent_dtlto == true:
        //    fails closed with CleanupForFallback + sentinel + exit 1 without spawning rust-lld.
        let _ = std::fs::remove_file(&driver_sentinel);
        let fake_bc_sock = dir.path().join("bc.sock");
        let code3 = run_lld_driver_inner(
            &base_args,
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            Some(&fake_bc_sock),
            None,
            None,
            None,
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&driver_sentinel),
                transparent_dtlto: true,
                extract_embedded_llvmbc: true,
                host_stage: false,
                mold_bin: None,
            }),
        );
        assert_eq!(code3, 1);
        assert!(driver_sentinel.exists());
        assert!(!fallback_file.exists());
        assert_eq!(
            std::fs::read_to_string(&lld_spawn_count_file).unwrap().lines().count(),
            1
        );

        ipc_server.join().unwrap();
        assert_eq!(reasons.lock().unwrap().len(), 3);
        let _ = std::fs::remove_file(&ipc_sock);
    }

    #[test]
    fn lld_driver_host_stage_sends_stage_inputs_ipc_and_runs_dtlto() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sysroot_dir = dir.path().join("sysroot");
        let rustc_sysroot = dir.path().join("rustc_sysroot");
        let dtlto_dir = dir.path().join("dtlto");
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        // Make dtlto_dir read-only to prove host_stage never writes into dtlto_dir directly.
        std::fs::set_permissions(&dtlto_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        let meta = sample_meta(true);
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let main_o = dir.path().join("main.o");
        let dep_rlib = dir.path().join("libdep.rlib");
        std::fs::write(&main_o, b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::write(&dep_rlib, b"not-even-ar-because-host-handles-it").unwrap();

        let ipc_sock = std::env::temp_dir().join(format!(
            "mr-test-host-stage-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&ipc_sock);
        let listener = UnixListener::bind(&ipc_sock).unwrap();

        let lld_args_out = dir.path().join("lld_args.txt");
        let fake_rust_lld = dir.path().join("rust-lld");
        let fake_helper = dir.path().join("shardc-helper");
        std::fs::write(&fake_helper, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(
            &fake_rust_lld,
            format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$@" > '{out}'
/usr/bin/python3 -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall((json.dumps({{"kind": "distribute", "dist_file_path": "/__shardc__/emit/out.dist-file.json"}}) + "\n").encode())
resp = json.loads(s.recv(4096).decode().strip())
assert resp["ok"], resp
' '{sock}'
exit 0
"#,
                out = lld_args_out.display(),
                sock = ipc_sock.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rust_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        let expected_cwd = std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let dep_rlib_str = dep_rlib.to_string_lossy().into_owned();
        let server = std::thread::spawn(move || {
            // 1. StageInputs
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: LldDtltoIpcRequest = serde_json::from_str(line.trim()).unwrap();
            let resp = match req {
                LldDtltoIpcRequest::StageInputs {
                    lld_args,
                    cwd,
                    extract_embedded_llvmbc,
                    mold_handoff_capable: _,
                } => {
                    assert_eq!(cwd, expected_cwd);
                    assert!(extract_embedded_llvmbc);
                    assert!(lld_args.contains(&dep_rlib_str));
                    let rewritten: Vec<String> = lld_args
                        .into_iter()
                        .map(|a| {
                            if a == dep_rlib_str {
                                "/__shardc__/dtlto/deadbeef.bc".to_string()
                            } else {
                                a
                            }
                        })
                        .collect();
                    LldDtltoIpcResponse {
                        ok: true,
                        fallback_whole_link: false,
                        error: String::new(),
                        rewritten_args: rewritten,
                        staged_bitcode_count: 1,
                        staged_native_count: 0,
                        staged_total_bytes: 64,
                        prelink_cache_hit: false,
                        handoff_to_mold: false,
                        resumed_threads: 0,
                        dist_file_path: String::new(),
                    }
                }
                other => panic!("expected StageInputs, got {other:?}"),
            };
            let mut payload = serde_json::to_string(&resp).unwrap();
            payload.push('\n');
            stream.write_all(payload.as_bytes()).unwrap();
            stream.flush().unwrap();

            // 2. ThinLink (ineligible -> fall back to rust-lld)
            let (mut stream_tl, _) = listener.accept().unwrap();
            let mut reader_tl = BufReader::new(&mut stream_tl);
            let mut line_tl = String::new();
            reader_tl.read_line(&mut line_tl).unwrap();
            let req_tl: LldDtltoIpcRequest = serde_json::from_str(line_tl.trim()).unwrap();
            assert!(
                matches!(req_tl, LldDtltoIpcRequest::ThinLink { .. }),
                "expected ThinLink, got {req_tl:?}"
            );
            let mut payload_tl =
                serde_json::to_string(&LldDtltoIpcResponse::err(false, "thin-link disabled in test"))
                    .unwrap();
            payload_tl.push('\n');
            stream_tl.write_all(payload_tl.as_bytes()).unwrap();
            stream_tl.flush().unwrap();

            // 3. Distribute
            let (mut stream2, _) = listener.accept().unwrap();
            let mut reader2 = BufReader::new(&mut stream2);
            let mut line2 = String::new();
            reader2.read_line(&mut line2).unwrap();
            let req2: LldDtltoIpcRequest = serde_json::from_str(line2.trim()).unwrap();
            assert!(
                matches!(req2, LldDtltoIpcRequest::Distribute { ref dist_file_path } if dist_file_path == "/__shardc__/emit/out.dist-file.json"),
                "expected Distribute, got {req2:?}"
            );
            let mut payload2 = serde_json::to_string(&LldDtltoIpcResponse::ok_empty()).unwrap();
            payload2.push('\n');
            stream2.write_all(payload2.as_bytes()).unwrap();
            stream2.flush().unwrap();
        });

        let sentinel = dir.path().join("dtlto_fallback");
        let fallback_file = dir.path().join("lld_fallback.txt");
        let code = run_lld_driver_inner(
            &[
                "-pie".to_string(),
                main_o.to_string_lossy().into_owned(),
                dep_rlib.to_string_lossy().into_owned(),
            ],
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            None,
            None,
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&sentinel),
                transparent_dtlto: true,
                extract_embedded_llvmbc: true,
                host_stage: true,
                mold_bin: None,
            }),
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&ipc_sock);
        std::fs::set_permissions(&dtlto_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(code, 0);
        assert!(std::fs::read_dir(&dtlto_dir).unwrap().next().is_none());
        let lld_args: Vec<String> = std::fs::read_to_string(&lld_args_out)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(lld_args.contains(&"/__shardc__/dtlto/deadbeef.bc".to_string()));
        assert!(!lld_args.contains(&dep_rlib.to_string_lossy().into_owned()));
        assert!(lld_args.iter().any(|a| a.starts_with("--thinlto-distributor=")));
    }

    #[test]
    fn prepare_mold_args_handles_boolean_and_counted_threads_flags() {
        let args = vec![
            "--threads".to_string(),
            "main.o".to_string(),
            "--threads".to_string(),
            "8".to_string(),
            "--thread-count".to_string(),
            "16".to_string(),
            "--no-threads".to_string(),
            "-lc".to_string(),
        ];
        let prepared = prepare_mold_args_for_native_link(&args, Some(12)).unwrap();
        assert_eq!(
            prepared,
            vec![
                "main.o".to_string(),
                "-lc".to_string(),
                "--no-fork".to_string(),
                "--threads=12".to_string(),
            ]
        );
    }

    #[test]
    fn translate_cc_args_strips_all_linux_dwo_dir_flag_forms() {
        let dir = TempDir::new().unwrap();
        let sandbox_dir = dir.path().join("job_1");
        let sysroot_dir = sandbox_dir.join("sysroot");
        let rustc_sysroot = dir.path().join("toolchain");
        let rustlib_target = rustc_sysroot
            .join("lib")
            .join("rustlib")
            .join("x86_64-unknown-linux-gnu")
            .join("lib");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        std::fs::create_dir_all(&rustlib_target).unwrap();

        let rust_lld = PathBuf::from("/opt/rust/bin/rust-lld");
        let meta = sample_meta(true);

        let args: Vec<String> = vec![
            "-pie",
            "-Wl,-plugin-opt=dwo_dir=/__shardc__/emit",
            "-Wl,-plugin-opt,dwo_dir=/__shardc__/emit",
            "-Xlinker",
            "-plugin-opt=dwo_dir=/__shardc__/emit",
            "-Xlinker",
            "-plugin-opt",
            "-Xlinker",
            "dwo_dir=/__shardc__/emit",
            "-plugin-opt=dwo_dir=/__shardc__/emit",
            "--plugin-opt=dwo_dir=/__shardc__/emit",
            "-lto-dwo-dir=/__shardc__/emit",
            "--lto-dwo-dir=/__shardc__/emit",
            "-lto-dwo-dir",
            "/__shardc__/emit",
            "--lto-dwo-dir",
            "/__shardc__/emit",
            "-Wl,-plugin-opt=mcpu=x86-64-v3",
            "-Wl,-plugin-opt=O2",
            "main.o",
            "-o",
            "app",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let (prefix, lld_args) =
            translate_cc_args_to_lld(&args, &rust_lld, &sysroot_dir, &rustc_sysroot, &meta)
                .unwrap();
        assert_eq!(prefix, vec!["-flavor", "gnu"]);
        assert!(
            !lld_args
                .iter()
                .any(|a| a.contains("dwo_dir") || a.contains("lto-dwo-dir")),
            "expected all dwo_dir forms stripped, got {lld_args:?}"
        );
        assert!(
            !lld_args.iter().any(|a| a == "/__shardc__/emit"),
            "expected dangling dwo_dir value stripped, got {lld_args:?}"
        );
        assert!(
            lld_args.contains(&"-plugin-opt=mcpu=x86-64-v3".to_string()),
            "expected unrelated -plugin-opt=mcpu=... preserved: {lld_args:?}"
        );
        assert!(
            lld_args.contains(&"-plugin-opt=O2".to_string()),
            "expected unrelated -plugin-opt=O2 preserved: {lld_args:?}"
        );
    }

    fn make_elf64_le_with_llvmbc(llvmbc_payload: &[u8]) -> Vec<u8> {
        let shstrtab: &[u8] = b"\0.shstrtab\0.llvmbc\0";
        let sec_off = 64usize;
        let shstrtab_off = sec_off + llvmbc_payload.len();
        let shdr_off = (shstrtab_off + shstrtab.len() + 7) & !7;
        let shnum = 3usize;
        let mut buf = vec![0u8; shdr_off + shnum * 64];

        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
        buf[62..64].copy_from_slice(&2u16.to_le_bytes());

        buf[sec_off..sec_off + llvmbc_payload.len()].copy_from_slice(llvmbc_payload);
        buf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(shstrtab);

        let s1 = shdr_off + 64;
        buf[s1..s1 + 4].copy_from_slice(&11u32.to_le_bytes()); // ".llvmbc"
        buf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        buf[s1 + 8..s1 + 16].copy_from_slice(&0x8000_0000u64.to_le_bytes()); // SHF_EXCLUDE
        buf[s1 + 24..s1 + 32].copy_from_slice(&(sec_off as u64).to_le_bytes());
        buf[s1 + 32..s1 + 40].copy_from_slice(&(llvmbc_payload.len() as u64).to_le_bytes());

        let s2 = shdr_off + 128;
        buf[s2..s2 + 4].copy_from_slice(&1u32.to_le_bytes()); // ".shstrtab"
        buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        buf[s2 + 24..s2 + 32].copy_from_slice(&(shstrtab_off as u64).to_le_bytes());
        buf[s2 + 32..s2 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

        buf
    }

    #[test]
    fn scoped_rlib_extract_embedded_llvmbc_unpacks_and_allows_local_fallback() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = TempDir::new().unwrap();
        let sysroot_dir = dir.path().join("sysroot");
        let rustc_sysroot = dir.path().join("rustc_sysroot");
        let dtlto_dir = dir.path().join("dtlto");
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        let meta = sample_meta(true);
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let mut bc_payload = crate::worker::bitcode::LLVM_BITCODE_MAGIC.to_vec();
        bc_payload.extend_from_slice(b"embedded-bitcode-body");
        let elf_bytes = make_elf64_le_with_llvmbc(&bc_payload);
        let rlib_bytes = build_test_ar(&[("dep.rcgu.o/", &elf_bytes)]);
        let rlib_path = dir.path().join("libdep.rlib");
        std::fs::write(&rlib_path, &rlib_bytes).unwrap();
        let main_o = dir.path().join("main.o");
        std::fs::write(&main_o, b"\x7fELF\x02\x01\x01\x00").unwrap();

        let fake_rust_lld = dir.path().join("rust-lld");
        let inv1_args_file = dir.path().join("inv1_args.txt");
        let inv2_args_file = dir.path().join("inv2_args.txt");
        let driver_sentinel = dir.path().join("dtlto_fallback");
        let fallback_file = dir.path().join("lld_fallback.txt");
        let fake_helper = dir.path().join("shardc-helper");
        std::fs::write(&fake_helper, b"#!/bin/sh\nexit 0\n").unwrap();

        std::fs::write(
            &fake_rust_lld,
            format!(
                r#"#!/bin/sh
set -eu
is_dtlto=0
for a in "$@"; do
  case "$a" in
    --thinlto-distributor=*) is_dtlto=1 ;;
  esac
done
if [ "$is_dtlto" = "1" ]; then
  printf '%s\n' "$@" > '{inv1}'
  printf 'scoped rlib DTLTO fallback' > '{sentinel}'
  exit 1
fi
printf '%s\n' "$@" > '{inv2}'
exit 0
"#,
                inv1 = inv1_args_file.display(),
                inv2 = inv2_args_file.display(),
                sentinel = driver_sentinel.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rust_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        let ipc_sock = std::env::temp_dir().join(format!(
            "mr-test-scoped-emb-ipc-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&ipc_sock);
        let ipc_listener = UnixListener::bind(&ipc_sock).unwrap();
        let ipc_server = std::thread::spawn(move || {
            let (mut stream, _) = ipc_listener.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: LldDtltoIpcRequest = serde_json::from_str(line.trim()).unwrap();
            assert!(
                matches!(req, LldDtltoIpcRequest::CleanupForFallback { .. }),
                "expected CleanupForFallback, got {req:?}"
            );
            let mut resp = serde_json::to_string(&LldDtltoIpcResponse::ok_empty()).unwrap();
            resp.push('\n');
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        });

        let code = run_lld_driver_inner(
            &[
                "-pie".to_string(),
                main_o.to_string_lossy().into_owned(),
                rlib_path.to_string_lossy().into_owned(),
            ],
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            None,
            None,
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&driver_sentinel),
                transparent_dtlto: false,
                extract_embedded_llvmbc: true,
                host_stage: false,
                mold_bin: None,
            }),
        );
        ipc_server.join().unwrap();
        let _ = std::fs::remove_file(&ipc_sock);

        assert_eq!(code, 0);
        assert!(!fallback_file.exists());
        assert!(
            !driver_sentinel.exists(),
            "sentinel must be removed after non-transparent fallback"
        );

        let inv1: Vec<String> = std::fs::read_to_string(&inv1_args_file)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(
            inv1.iter()
                .any(|a| a.starts_with("/__shardc__/dtlto/") && a.ends_with(".bc")),
            "expected extracted .llvmbc staged under /__shardc__/dtlto/: {inv1:?}"
        );
        assert!(!inv1.contains(&rlib_path.to_string_lossy().into_owned()));

        let inv2: Vec<String> = std::fs::read_to_string(&inv2_args_file)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(!inv2.iter().any(|a| a.starts_with("--thinlto-distributor")));
        assert!(inv2.contains(&rlib_path.to_string_lossy().into_owned()));
    }

    #[test]
    fn dtlto_mold_handoff_writes_payload_suppresses_lld_stderr_and_invokes_mold() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sysroot_dir = dir.path().join("sysroot");
        let rustc_sysroot = dir.path().join("rustc_sysroot");
        let dtlto_dir = dir.path().join("dtlto");
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        let meta = sample_meta(true);
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let main_o = dir.path().join("main.o");
        let dep_rlib = dir.path().join("libdep.rlib");
        std::fs::write(&main_o, b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::write(&dep_rlib, b"rlib").unwrap();

        // 1. Direct distributor unit test: handoff_to_mold writes atomic payload, exits 42, no sentinel.
        let dist_sock = std::env::temp_dir().join(format!(
            "mr-test-mold-dist-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&dist_sock);
        let dist_listener = UnixListener::bind(&dist_sock).unwrap();
        let dist_srv = std::thread::spawn(move || {
            let (mut s, _) = dist_listener.accept().unwrap();
            let mut r = BufReader::new(&mut s);
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let req: LldDtltoIpcRequest = serde_json::from_str(line.trim()).unwrap();
            assert!(matches!(req, LldDtltoIpcRequest::Distribute { .. }));
            let resp = LldDtltoIpcResponse {
                ok: true,
                fallback_whole_link: false,
                error: String::new(),
                rewritten_args: vec![
                    "-pie".to_string(),
                    "/__shardc__/dtlto/prelink/00000_abc.o".to_string(),
                    "-o".to_string(),
                    "app".to_string(),
                ],
                staged_bitcode_count: 0,
                staged_native_count: 0,
                staged_total_bytes: 0,
                prelink_cache_hit: false,
                handoff_to_mold: true,
                resumed_threads: 16,
                dist_file_path: String::new(),
            };
            let mut payload = serde_json::to_string(&resp).unwrap();
            payload.push('\n');
            s.write_all(payload.as_bytes()).unwrap();
            s.flush().unwrap();
        });
        let dist_sentinel = dir.path().join("dist_sentinel");
        let dist_handoff = dir.path().join("dist_handoff.json");
        assert_eq!(
            run_dtlto_distributor_inner(
                &["/abs/out.dist-file.json".to_string()],
                Some(&dist_sock),
                Some(&dist_sentinel),
                Some(&dist_handoff),
            ),
            DTLTO_MOLD_HANDOFF_EXIT_CODE
        );
        dist_srv.join().unwrap();
        let _ = std::fs::remove_file(&dist_sock);
        assert!(
            !dist_sentinel.exists(),
            "mold handoff must NOT write fallback sentinel"
        );
        let parsed_payload: DtltoMoldHandoffPayload =
            serde_json::from_slice(&std::fs::read(&dist_handoff).unwrap()).unwrap();
        assert_eq!(parsed_payload.resumed_threads, 16);
        assert!(
            parsed_payload
                .rewritten_args
                .contains(&"/__shardc__/dtlto/prelink/00000_abc.o".to_string())
        );

        // 2. Verify stderr capture drains > MAX_CAPTURED_LLD_STDERR_BYTES without pipe deadlock.
        let big_stderr_bin = dir.path().join("big_stderr.sh");
        std::fs::write(
            &big_stderr_bin,
            "#!/bin/sh\n/usr/bin/python3 -c 'import sys; sys.stderr.write(\"X\" * (300 * 1024)); sys.stderr.flush()'\nexit 7\n",
        )
        .unwrap();
        std::fs::set_permissions(&big_stderr_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (cap_code, cap_bytes) = spawn_lld_with_optional_rsp_with_opts(
            &big_stderr_bin,
            &[],
            &[],
            dir.path(),
            meta.flavor,
            None,
            None,
            true,
        );
        assert_eq!(cap_code, 7);
        assert_eq!(cap_bytes.len(), MAX_CAPTURED_LLD_STDERR_BYTES);

        // 3. Full run_lld_driver_inner handoff: rust-lld emits >64 KiB stderr (suppressed!),
        //    writes handoff payload, exits non-zero, and driver invokes mold with resumed_threads.
        let ipc_sock = std::env::temp_dir().join(format!(
            "mr-test-mold-e2e-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&ipc_sock);
        let listener = UnixListener::bind(&ipc_sock).unwrap();

        let dep_rlib_str = dep_rlib.to_string_lossy().into_owned();
        let main_o_srv = main_o.clone();
        let lld_seen_handoff_env = dir.path().join("lld_handoff_env.txt");
        let lld_invocations = dir.path().join("lld_invocations.txt");
        let mold_args_out = dir.path().join("mold_args.txt");
        let fake_rust_lld = dir.path().join("rust-lld");
        let fake_mold = dir.path().join("mold");
        let fake_helper = dir.path().join("shardc-helper");
        std::fs::write(&fake_helper, b"#!/bin/sh\nexit 0\n").unwrap();

        std::fs::write(
            &fake_rust_lld,
            format!(
                r#"#!/bin/sh
set -eu
printf 'lld\n' >> '{inv}'
printf '%s\n' "${{SHARDC_LLD_DTLTO_MOLD_HANDOFF_FILE:-}}" > '{env_out}'
/usr/bin/python3 -c '
import json, os, socket, sys
sock = sys.argv[1]
handoff = os.environ["SHARDC_LLD_DTLTO_MOLD_HANDOFF_FILE"]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock)
s.sendall((json.dumps({{"kind": "distribute", "dist_file_path": "/__shardc__/emit/out.dist-file.json"}}) + "\n").encode())
resp = json.loads(s.recv(65536).decode().strip())
assert resp["ok"] and resp["handoff_to_mold"], resp
with open(handoff, "w") as f:
    json.dump({{"rewritten_args": resp["rewritten_args"], "resumed_threads": resp["resumed_threads"]}}, f)
sys.stderr.write("SUPPRESSED_LLD_ERR " * 6000)
sys.stderr.flush()
' '{sock}'
exit 1
"#,
                inv = lld_invocations.display(),
                env_out = lld_seen_handoff_env.display(),
                sock = ipc_sock.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rust_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::write(
            &fake_mold,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                mold_args_out.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_mold, std::fs::Permissions::from_mode(0o755)).unwrap();

        let server = std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(&mut s1);
            let mut l1 = String::new();
            r1.read_line(&mut l1).unwrap();
            let req1: LldDtltoIpcRequest = serde_json::from_str(l1.trim()).unwrap();
            let rewritten = match req1 {
                LldDtltoIpcRequest::StageInputs {
                    lld_args,
                    mold_handoff_capable,
                    ..
                } => {
                    assert!(mold_handoff_capable);
                    lld_args
                        .into_iter()
                        .map(|a| {
                            if a == dep_rlib_str {
                                "/__shardc__/dtlto/deadbeef.bc".to_string()
                            } else {
                                a
                            }
                        })
                        .collect()
                }
                other => panic!("expected StageInputs, got {other:?}"),
            };
            let resp1 = LldDtltoIpcResponse {
                ok: true,
                fallback_whole_link: false,
                error: String::new(),
                rewritten_args: rewritten,
                staged_bitcode_count: 1,
                staged_native_count: 0,
                staged_total_bytes: 64,
                prelink_cache_hit: false,
                handoff_to_mold: false,
                resumed_threads: 0,
                dist_file_path: String::new(),
            };
            let mut p1 = serde_json::to_string(&resp1).unwrap();
            p1.push('\n');
            s1.write_all(p1.as_bytes()).unwrap();
            s1.flush().unwrap();

            let (mut s_tl, _) = listener.accept().unwrap();
            let mut r_tl = BufReader::new(&mut s_tl);
            let mut l_tl = String::new();
            r_tl.read_line(&mut l_tl).unwrap();
            let req_tl: LldDtltoIpcRequest = serde_json::from_str(l_tl.trim()).unwrap();
            assert!(
                matches!(req_tl, LldDtltoIpcRequest::ThinLink { .. }),
                "expected ThinLink, got {req_tl:?}"
            );
            let mut p_tl =
                serde_json::to_string(&LldDtltoIpcResponse::err(false, "thin-link disabled in test"))
                    .unwrap();
            p_tl.push('\n');
            s_tl.write_all(p_tl.as_bytes()).unwrap();
            s_tl.flush().unwrap();

            let (mut s2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(&mut s2);
            let mut l2 = String::new();
            r2.read_line(&mut l2).unwrap();
            let req2: LldDtltoIpcRequest = serde_json::from_str(l2.trim()).unwrap();
            assert!(matches!(req2, LldDtltoIpcRequest::Distribute { .. }));
            let resp2 = LldDtltoIpcResponse {
                ok: true,
                fallback_whole_link: false,
                error: String::new(),
                rewritten_args: vec![
                    "-pie".to_string(),
                    main_o_srv.to_string_lossy().into_owned(),
                    "/__shardc__/dtlto/prelink/00000_obj.o".to_string(),
                    "--thinlto-jobs=4".to_string(),
                    "-o".to_string(),
                    "app".to_string(),
                ],
                staged_bitcode_count: 0,
                staged_native_count: 0,
                staged_total_bytes: 0,
                prelink_cache_hit: false,
                handoff_to_mold: true,
                resumed_threads: 12,
                dist_file_path: String::new(),
            };
            let mut p2 = serde_json::to_string(&resp2).unwrap();
            p2.push('\n');
            s2.write_all(p2.as_bytes()).unwrap();
            s2.flush().unwrap();
        });

        let sentinel = dir.path().join("dtlto_fallback");
        let fallback_file = dir.path().join("lld_fallback.txt");
        let code = run_lld_driver_inner(
            &[
                "-pie".to_string(),
                main_o.to_string_lossy().into_owned(),
                dep_rlib.to_string_lossy().into_owned(),
                "-o".to_string(),
                "app".to_string(),
            ],
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            Some(2),
            None,
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&sentinel),
                transparent_dtlto: true,
                extract_embedded_llvmbc: true,
                host_stage: true,
                mold_bin: Some(&fake_mold),
            }),
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&ipc_sock);

        assert_eq!(code, 0);
        assert!(!sentinel.exists());
        assert!(!fallback_file.exists());
        let seen_handoff = std::fs::read_to_string(&lld_seen_handoff_env).unwrap();
        let seen_handoff = seen_handoff.trim();
        assert!(
            !seen_handoff.is_empty(),
            "ENV_LLD_DTLTO_MOLD_HANDOFF_FILE must be passed to rust-lld"
        );
        assert!(
            !Path::new(seen_handoff).exists(),
            "handoff file/dir must be cleaned up after handoff"
        );
        assert_eq!(
            std::fs::read_to_string(&lld_invocations)
                .unwrap()
                .lines()
                .count(),
            1
        );
        let mold_args: Vec<String> = std::fs::read_to_string(&mold_args_out)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(mold_args.contains(&"/__shardc__/dtlto/prelink/00000_obj.o".to_string()));
        assert!(mold_args.contains(&"--no-fork".to_string()));
        assert!(mold_args.contains(&"--threads=12".to_string()));
        assert!(!mold_args.iter().any(|a| a.contains("thinlto")));
    }

    #[test]
    fn dtlto_mold_handoff_falls_back_to_lld_native_if_mold_fails() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sysroot_dir = dir.path().join("sysroot");
        let rustc_sysroot = dir.path().join("rustc_sysroot");
        let dtlto_dir = dir.path().join("dtlto");
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        let meta = sample_meta(true);
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let main_o = dir.path().join("main.o");
        let dep_rlib = dir.path().join("libdep.rlib");
        std::fs::write(&main_o, b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::write(&dep_rlib, b"rlib").unwrap();

        let ipc_sock = std::env::temp_dir().join(format!(
            "mr-test-mold-fb-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&ipc_sock);
        let listener = UnixListener::bind(&ipc_sock).unwrap();

        let lld_native_args_out = dir.path().join("lld_native_args.txt");
        let lld_count_out = dir.path().join("lld_count.txt");
        let mold_count_out = dir.path().join("mold_count.txt");
        let fake_rust_lld = dir.path().join("rust-lld");
        let fake_mold = dir.path().join("mold");
        let fake_helper = dir.path().join("shardc-helper");
        std::fs::write(&fake_helper, b"#!/bin/sh\nexit 0\n").unwrap();

        std::fs::write(
            &fake_rust_lld,
            format!(
                r#"#!/bin/sh
set -eu
printf 'lld\n' >> '{cnt}'
is_dtlto=0
for a in "$@"; do
  case "$a" in
    --thinlto-distributor=*) is_dtlto=1 ;;
  esac
done
if [ "$is_dtlto" = "1" ]; then
  /usr/bin/python3 -c '
import json, os, socket, sys
sock = sys.argv[1]
handoff = os.environ["SHARDC_LLD_DTLTO_MOLD_HANDOFF_FILE"]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock)
s.sendall((json.dumps({{"kind": "distribute", "dist_file_path": "/__shardc__/emit/out.dist-file.json"}}) + "\n").encode())
resp = json.loads(s.recv(65536).decode().strip())
with open(handoff, "w") as f:
    json.dump({{"rewritten_args": resp["rewritten_args"], "resumed_threads": resp["resumed_threads"]}}, f)
' '{sock}'
  exit 1
fi
printf '%s\n' "$@" > '{native_out}'
exit 0
"#,
                cnt = lld_count_out.display(),
                sock = ipc_sock.display(),
                native_out = lld_native_args_out.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rust_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::write(
            &fake_mold,
            format!(
                "#!/bin/sh\nprintf 'mold\\n' >> '{}'\nexit 2\n",
                mold_count_out.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_mold, std::fs::Permissions::from_mode(0o755)).unwrap();

        let dep_rlib_str = dep_rlib.to_string_lossy().into_owned();
        let main_o_str = main_o.to_string_lossy().into_owned();
        let server = std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(&mut s1);
            let mut l1 = String::new();
            r1.read_line(&mut l1).unwrap();
            let req1: LldDtltoIpcRequest = serde_json::from_str(l1.trim()).unwrap();
            let rewritten = match req1 {
                LldDtltoIpcRequest::StageInputs {
                    lld_args,
                    mold_handoff_capable,
                    ..
                } => {
                    assert!(mold_handoff_capable);
                    lld_args
                        .into_iter()
                        .map(|a| {
                            if a == dep_rlib_str {
                                "/__shardc__/dtlto/deadbeef.bc".to_string()
                            } else {
                                a
                            }
                        })
                        .collect()
                }
                other => panic!("expected StageInputs, got {other:?}"),
            };
            let resp1 = LldDtltoIpcResponse {
                ok: true,
                fallback_whole_link: false,
                error: String::new(),
                rewritten_args: rewritten,
                staged_bitcode_count: 1,
                staged_native_count: 0,
                staged_total_bytes: 64,
                prelink_cache_hit: false,
                handoff_to_mold: false,
                resumed_threads: 0,
                dist_file_path: String::new(),
            };
            let mut p1 = serde_json::to_string(&resp1).unwrap();
            p1.push('\n');
            s1.write_all(p1.as_bytes()).unwrap();
            s1.flush().unwrap();

            let (mut s_tl, _) = listener.accept().unwrap();
            let mut r_tl = BufReader::new(&mut s_tl);
            let mut l_tl = String::new();
            r_tl.read_line(&mut l_tl).unwrap();
            let req_tl: LldDtltoIpcRequest = serde_json::from_str(l_tl.trim()).unwrap();
            assert!(
                matches!(req_tl, LldDtltoIpcRequest::ThinLink { .. }),
                "expected ThinLink, got {req_tl:?}"
            );
            let mut p_tl =
                serde_json::to_string(&LldDtltoIpcResponse::err(false, "thin-link disabled in test"))
                    .unwrap();
            p_tl.push('\n');
            s_tl.write_all(p_tl.as_bytes()).unwrap();
            s_tl.flush().unwrap();

            let (mut s2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(&mut s2);
            let mut l2 = String::new();
            r2.read_line(&mut l2).unwrap();
            let _req2: LldDtltoIpcRequest = serde_json::from_str(l2.trim()).unwrap();
            let resp2 = LldDtltoIpcResponse {
                ok: true,
                fallback_whole_link: false,
                error: String::new(),
                rewritten_args: vec![
                    "-pie".to_string(),
                    main_o_str,
                    "/__shardc__/dtlto/prelink/00000_obj.o".to_string(),
                    "-o".to_string(),
                    "app".to_string(),
                ],
                staged_bitcode_count: 0,
                staged_native_count: 0,
                staged_total_bytes: 0,
                prelink_cache_hit: false,
                handoff_to_mold: true,
                resumed_threads: 8,
                dist_file_path: String::new(),
            };
            let mut p2 = serde_json::to_string(&resp2).unwrap();
            p2.push('\n');
            s2.write_all(p2.as_bytes()).unwrap();
            s2.flush().unwrap();
        });

        let sentinel = dir.path().join("dtlto_fallback");
        let fallback_file = dir.path().join("lld_fallback.txt");
        let code = run_lld_driver_inner(
            &[
                "-pie".to_string(),
                main_o.to_string_lossy().into_owned(),
                dep_rlib.to_string_lossy().into_owned(),
                "-o".to_string(),
                "app".to_string(),
            ],
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            Some(2),
            None,
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&sentinel),
                transparent_dtlto: true,
                extract_embedded_llvmbc: true,
                host_stage: true,
                mold_bin: Some(&fake_mold),
            }),
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&ipc_sock);

        assert_eq!(code, 0);
        assert!(!sentinel.exists());
        assert!(!fallback_file.exists());
        assert_eq!(
            std::fs::read_to_string(&mold_count_out).unwrap().lines().count(),
            1
        );
        assert_eq!(
            std::fs::read_to_string(&lld_count_out).unwrap().lines().count(),
            2
        );
        let native_args: Vec<String> = std::fs::read_to_string(&lld_native_args_out)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(native_args.contains(&"/__shardc__/dtlto/prelink/00000_obj.o".to_string()));
        assert!(native_args.contains(&"--threads=8".to_string()));
        assert!(!native_args.iter().any(|a| a.starts_with("--thinlto-distributor")));
    }

    #[test]
    fn rewrite_args_for_materialized_thin_link_substitutes_participating_drops_unused_and_unwraps_start_lib() {
        let dir = tempfile::tempdir().unwrap();
        let dist_file = dir.path().join("dist-file.json");
        let dist_json = serde_json::json!({
            "common": { "args": ["/__shardc__/dtlto-clang", "-c"], "inputs": [] },
            "jobs": [
                {
                    "args": [],
                    "inputs": ["/__shardc__/dtlto/main.bc", "/__shardc__/emit/tl/main.thinlto.bc"],
                    "outputs": ["/__shardc__/emit/tl/0.o"]
                },
                {
                    "args": [],
                    "inputs": ["/__shardc__/dtlto/used_lib.bc", "/__shardc__/emit/tl/used_lib.thinlto.bc"],
                    "outputs": ["/__shardc__/emit/tl/1.o"]
                }
            ]
        });
        std::fs::write(&dist_file, serde_json::to_vec(&dist_json).unwrap()).unwrap();

        let staged_args: Vec<String> = vec![
            "-pie",
            "/__shardc__/dtlto/main.bc",
            "--start-lib",
            "/__shardc__/dtlto/used_lib.bc",
            "/__shardc__/dtlto/unused_lib.bc",
            "/tmp/native_lazy.o",
            "--end-lib",
            "--start-lib",
            "/__shardc__/dtlto/only_unused.bc",
            "--end-lib",
            "-plugin-opt",
            "O2",
            "--plugin-opt=mcpu=native",
            "-thinlto-jobs",
            "8",
            "--thinlto-jobs=4",
            "-lto-O2",
            "--lto-emit-asm",
            "-flto=thin",
            "-mllvm",
            "-inline-threshold=100",
            "--mllvm",
            "-unroll-threshold=50",
            "-mllvm=-foo",
            "--mllvm=-bar",
            "-o",
            "app",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let rewritten = rewrite_args_for_materialized_thin_link(&staged_args, &dist_file).unwrap();
        assert_eq!(
            rewritten,
            vec![
                "-pie",
                "/__shardc__/emit/tl/0.o",
                "/__shardc__/emit/tl/1.o",
                "--start-lib",
                "/tmp/native_lazy.o",
                "--end-lib",
                "-o",
                "app",
            ]
        );

        let missing_args = vec![
            "/__shardc__/dtlto/missing_non_lazy.bc".to_string(),
            "-o".to_string(),
            "app".to_string(),
        ];
        let err = rewrite_args_for_materialized_thin_link(&missing_args, &dist_file).unwrap_err();
        assert!(err.contains("missing_non_lazy.bc"), "unexpected err: {err}");
    }

    #[test]
    fn dtlto_driver_uses_thin_link_ipc_and_skips_rust_lld_on_mold_handoff() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sysroot_dir = dir.path().join("sysroot");
        let rustc_sysroot = dir.path().join("rustc_sysroot");
        let dtlto_dir = dir.path().join("dtlto");
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        let meta = sample_meta(true);
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let main_o = dir.path().join("main.o");
        let dep_rlib = dir.path().join("libdep.rlib");
        std::fs::write(&main_o, b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::write(&dep_rlib, b"rlib").unwrap();

        let ipc_sock = std::env::temp_dir().join(format!(
            "mr-test-thinlink-mold-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&ipc_sock);
        let listener = UnixListener::bind(&ipc_sock).unwrap();

        let lld_called_marker = dir.path().join("lld_was_called");
        let mold_args_out = dir.path().join("mold_args.txt");
        let fake_rust_lld = dir.path().join("rust-lld");
        let fake_mold = dir.path().join("mold");
        let fake_helper = dir.path().join("shardc-helper");
        std::fs::write(&fake_helper, b"#!/bin/sh\nexit 0\n").unwrap();

        std::fs::write(
            &fake_rust_lld,
            format!(
                "#!/bin/sh\ntouch '{}'\nexit 99\n",
                lld_called_marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rust_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::write(
            &fake_mold,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                mold_args_out.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_mold, std::fs::Permissions::from_mode(0o755)).unwrap();

        let dep_rlib_str = dep_rlib.to_string_lossy().into_owned();
        let main_o_str = main_o.to_string_lossy().into_owned();
        let server = std::thread::spawn(move || {
            // 1. StageInputs
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(&mut s1);
            let mut l1 = String::new();
            r1.read_line(&mut l1).unwrap();
            let req1: LldDtltoIpcRequest = serde_json::from_str(l1.trim()).unwrap();
            let rewritten = match req1 {
                LldDtltoIpcRequest::StageInputs {
                    lld_args,
                    mold_handoff_capable,
                    ..
                } => {
                    assert!(mold_handoff_capable);
                    lld_args
                        .into_iter()
                        .map(|a| {
                            if a == dep_rlib_str {
                                "/__shardc__/dtlto/deadbeef.bc".to_string()
                            } else {
                                a
                            }
                        })
                        .collect()
                }
                other => panic!("expected StageInputs, got {other:?}"),
            };
            let resp1 = LldDtltoIpcResponse {
                ok: true,
                fallback_whole_link: false,
                error: String::new(),
                rewritten_args: rewritten,
                staged_bitcode_count: 1,
                staged_native_count: 0,
                staged_total_bytes: 64,
                prelink_cache_hit: false,
                handoff_to_mold: false,
                resumed_threads: 0,
                dist_file_path: String::new(),
            };
            let mut p1 = serde_json::to_string(&resp1).unwrap();
            p1.push('\n');
            s1.write_all(p1.as_bytes()).unwrap();
            s1.flush().unwrap();

            // 2. ThinLink
            let (mut s_tl, _) = listener.accept().unwrap();
            let mut r_tl = BufReader::new(&mut s_tl);
            let mut l_tl = String::new();
            r_tl.read_line(&mut l_tl).unwrap();
            let req_tl: LldDtltoIpcRequest = serde_json::from_str(l_tl.trim()).unwrap();
            assert!(
                matches!(req_tl, LldDtltoIpcRequest::ThinLink { .. }),
                "expected ThinLink, got {req_tl:?}"
            );
            let resp_tl = LldDtltoIpcResponse {
                dist_file_path: "/__shardc__/emit/tl/dist-file.json".to_string(),
                ..LldDtltoIpcResponse::ok_empty()
            };
            let mut p_tl = serde_json::to_string(&resp_tl).unwrap();
            p_tl.push('\n');
            s_tl.write_all(p_tl.as_bytes()).unwrap();
            s_tl.flush().unwrap();

            // 3. Distribute
            let (mut s2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(&mut s2);
            let mut l2 = String::new();
            r2.read_line(&mut l2).unwrap();
            let req2: LldDtltoIpcRequest = serde_json::from_str(l2.trim()).unwrap();
            assert!(
                matches!(req2, LldDtltoIpcRequest::Distribute { ref dist_file_path } if dist_file_path == "/__shardc__/emit/tl/dist-file.json"),
                "expected Distribute for tl/dist-file.json, got {req2:?}"
            );
            let resp2 = LldDtltoIpcResponse {
                ok: true,
                fallback_whole_link: false,
                error: String::new(),
                rewritten_args: vec![
                    "-pie".to_string(),
                    main_o_str,
                    "/__shardc__/dtlto/prelink/00000_obj.o".to_string(),
                    "-o".to_string(),
                    "app".to_string(),
                ],
                staged_bitcode_count: 0,
                staged_native_count: 0,
                staged_total_bytes: 0,
                prelink_cache_hit: false,
                handoff_to_mold: true,
                resumed_threads: 10,
                dist_file_path: String::new(),
            };
            let mut p2 = serde_json::to_string(&resp2).unwrap();
            p2.push('\n');
            s2.write_all(p2.as_bytes()).unwrap();
            s2.flush().unwrap();
        });

        let sentinel = dir.path().join("dtlto_fallback");
        std::fs::write(&sentinel, b"stale").unwrap();
        let fallback_file = dir.path().join("lld_fallback.txt");
        let code = run_lld_driver_inner(
            &[
                "-pie".to_string(),
                main_o.to_string_lossy().into_owned(),
                dep_rlib.to_string_lossy().into_owned(),
                "-o".to_string(),
                "app".to_string(),
            ],
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            Some(2),
            None,
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&sentinel),
                transparent_dtlto: true,
                extract_embedded_llvmbc: true,
                host_stage: true,
                mold_bin: Some(&fake_mold),
            }),
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&ipc_sock);

        assert_eq!(code, 0);
        assert!(!lld_called_marker.exists(), "rust-lld must NOT be invoked");
        assert!(!sentinel.exists(), "stale sentinel must be cleared");
        assert!(!fallback_file.exists());
        let mold_args: Vec<String> = std::fs::read_to_string(&mold_args_out)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(mold_args.contains(&"/__shardc__/dtlto/prelink/00000_obj.o".to_string()));
        assert!(mold_args.contains(&"--no-fork".to_string()));
        assert!(mold_args.contains(&"--threads=10".to_string()));
    }

    #[test]
    fn dtlto_driver_falls_back_to_rust_lld_when_thin_link_returns_ineligible() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sysroot_dir = dir.path().join("sysroot");
        let rustc_sysroot = dir.path().join("rustc_sysroot");
        let dtlto_dir = dir.path().join("dtlto");
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        let meta = sample_meta(true);
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let main_o = dir.path().join("main.o");
        let dep_rlib = dir.path().join("libdep.rlib");
        std::fs::write(&main_o, b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::write(&dep_rlib, b"rlib").unwrap();

        let ipc_sock = std::env::temp_dir().join(format!(
            "mr-test-thinlink-inelig-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&ipc_sock);
        let listener = UnixListener::bind(&ipc_sock).unwrap();

        let lld_args_out = dir.path().join("lld_args.txt");
        let fake_rust_lld = dir.path().join("rust-lld");
        let fake_helper = dir.path().join("shardc-helper");
        std::fs::write(&fake_helper, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(
            &fake_rust_lld,
            format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$@" > '{out}'
/usr/bin/python3 -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall((json.dumps({{"kind": "distribute", "dist_file_path": "/__shardc__/emit/out.dist-file.json"}}) + "\n").encode())
resp = json.loads(s.recv(4096).decode().strip())
assert resp["ok"], resp
' '{sock}'
exit 0
"#,
                out = lld_args_out.display(),
                sock = ipc_sock.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rust_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        let dep_rlib_str = dep_rlib.to_string_lossy().into_owned();
        let server = std::thread::spawn(move || {
            // 1. StageInputs
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(&mut s1);
            let mut l1 = String::new();
            r1.read_line(&mut l1).unwrap();
            let req1: LldDtltoIpcRequest = serde_json::from_str(l1.trim()).unwrap();
            let rewritten = match req1 {
                LldDtltoIpcRequest::StageInputs { lld_args, .. } => lld_args
                    .into_iter()
                    .map(|a| {
                        if a == dep_rlib_str {
                            "/__shardc__/dtlto/deadbeef.bc".to_string()
                        } else {
                            a
                        }
                    })
                    .collect(),
                other => panic!("expected StageInputs, got {other:?}"),
            };
            let resp1 = LldDtltoIpcResponse {
                ok: true,
                fallback_whole_link: false,
                error: String::new(),
                rewritten_args: rewritten,
                staged_bitcode_count: 1,
                staged_native_count: 0,
                staged_total_bytes: 64,
                prelink_cache_hit: false,
                handoff_to_mold: false,
                resumed_threads: 0,
                dist_file_path: String::new(),
            };
            let mut p1 = serde_json::to_string(&resp1).unwrap();
            p1.push('\n');
            s1.write_all(p1.as_bytes()).unwrap();
            s1.flush().unwrap();

            // 2. ThinLink -> ineligible (ok=false, fallback_whole_link=false)
            let (mut s_tl, _) = listener.accept().unwrap();
            let mut r_tl = BufReader::new(&mut s_tl);
            let mut l_tl = String::new();
            r_tl.read_line(&mut l_tl).unwrap();
            let req_tl: LldDtltoIpcRequest = serde_json::from_str(l_tl.trim()).unwrap();
            assert!(matches!(req_tl, LldDtltoIpcRequest::ThinLink { .. }));
            let mut p_tl = serde_json::to_string(&LldDtltoIpcResponse::err(
                false,
                "unsupported flag -T script.ld",
            ))
            .unwrap();
            p_tl.push('\n');
            s_tl.write_all(p_tl.as_bytes()).unwrap();
            s_tl.flush().unwrap();

            // 3. Distribute via rust-lld distributor
            let (mut s2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(&mut s2);
            let mut l2 = String::new();
            r2.read_line(&mut l2).unwrap();
            let req2: LldDtltoIpcRequest = serde_json::from_str(l2.trim()).unwrap();
            assert!(matches!(req2, LldDtltoIpcRequest::Distribute { .. }));
            let mut p2 = serde_json::to_string(&LldDtltoIpcResponse::ok_empty()).unwrap();
            p2.push('\n');
            s2.write_all(p2.as_bytes()).unwrap();
            s2.flush().unwrap();
        });

        let sentinel = dir.path().join("dtlto_fallback");
        let code = run_lld_driver_inner(
            &[
                "-pie".to_string(),
                main_o.to_string_lossy().into_owned(),
                dep_rlib.to_string_lossy().into_owned(),
            ],
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            None,
            None,
            None,
            None,
            None,
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&sentinel),
                transparent_dtlto: true,
                extract_embedded_llvmbc: true,
                host_stage: true,
                mold_bin: None,
            }),
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&ipc_sock);

        assert_eq!(code, 0);
        assert!(!sentinel.exists());
        let lld_args: Vec<String> = std::fs::read_to_string(&lld_args_out)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(lld_args.iter().any(|a| a.starts_with("--thinlto-distributor=")));
        assert!(lld_args.contains(&"/__shardc__/dtlto/deadbeef.bc".to_string()));
    }

    #[test]
    fn dtlto_driver_handles_thin_link_with_handoff_to_mold_false() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sysroot_dir = dir.path().join("sysroot");
        let rustc_sysroot = dir.path().join("rustc_sysroot");
        let dtlto_dir = dir.path().join("dtlto");
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        let meta = sample_meta(true);
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let main_o = dir.path().join("main.o");
        let used_rlib = dir.path().join("libused.rlib");
        let unused_rlib = dir.path().join("libunused.rlib");
        std::fs::write(&main_o, b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::write(&used_rlib, b"used-rlib").unwrap();
        std::fs::write(&unused_rlib, b"unused-rlib").unwrap();

        let dist_file_on_disk = dir.path().join("dist-file.json");
        std::fs::write(
            &dist_file_on_disk,
            serde_json::to_vec(&serde_json::json!({
                "common": { "args": ["/__shardc__/dtlto-clang", "-c"], "inputs": [] },
                "jobs": [
                    {
                        "args": [],
                        "inputs": ["/__shardc__/dtlto/used.bc", "/__shardc__/emit/tl/used.thinlto.bc"],
                        "outputs": ["/__shardc__/emit/tl/0.o"]
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let dist_file_str = dist_file_on_disk.to_string_lossy().into_owned();

        let ipc_sock = std::env::temp_dir().join(format!(
            "mr-test-thinlink-nomold-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&ipc_sock);
        let listener = UnixListener::bind(&ipc_sock).unwrap();

        let lld_args_out = dir.path().join("lld_args.txt");
        let fake_rust_lld = dir.path().join("rust-lld");
        let fake_helper = dir.path().join("shardc-helper");
        std::fs::write(&fake_helper, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(
            &fake_rust_lld,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                lld_args_out.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rust_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        let used_rlib_str = used_rlib.to_string_lossy().into_owned();
        let unused_rlib_str = unused_rlib.to_string_lossy().into_owned();
        let dist_file_srv = dist_file_str.clone();
        let server = std::thread::spawn(move || {
            // 1. StageInputs
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(&mut s1);
            let mut l1 = String::new();
            r1.read_line(&mut l1).unwrap();
            let req1: LldDtltoIpcRequest = serde_json::from_str(l1.trim()).unwrap();
            let rewritten = match req1 {
                LldDtltoIpcRequest::StageInputs { lld_args, .. } => lld_args
                    .into_iter()
                    .map(|a| {
                        if a == used_rlib_str {
                            "/__shardc__/dtlto/used.bc".to_string()
                        } else if a == unused_rlib_str {
                            "/__shardc__/dtlto/unused.bc".to_string()
                        } else {
                            a
                        }
                    })
                    .collect(),
                other => panic!("expected StageInputs, got {other:?}"),
            };
            let resp1 = LldDtltoIpcResponse {
                ok: true,
                fallback_whole_link: false,
                error: String::new(),
                rewritten_args: rewritten,
                staged_bitcode_count: 2,
                staged_native_count: 0,
                staged_total_bytes: 128,
                prelink_cache_hit: false,
                handoff_to_mold: false,
                resumed_threads: 0,
                dist_file_path: String::new(),
            };
            let mut p1 = serde_json::to_string(&resp1).unwrap();
            p1.push('\n');
            s1.write_all(p1.as_bytes()).unwrap();
            s1.flush().unwrap();

            // 2. ThinLink
            let (mut s_tl, _) = listener.accept().unwrap();
            let mut r_tl = BufReader::new(&mut s_tl);
            let mut l_tl = String::new();
            r_tl.read_line(&mut l_tl).unwrap();
            let req_tl: LldDtltoIpcRequest = serde_json::from_str(l_tl.trim()).unwrap();
            assert!(matches!(req_tl, LldDtltoIpcRequest::ThinLink { .. }));
            let resp_tl = LldDtltoIpcResponse {
                dist_file_path: dist_file_srv.clone(),
                ..LldDtltoIpcResponse::ok_empty()
            };
            let mut p_tl = serde_json::to_string(&resp_tl).unwrap();
            p_tl.push('\n');
            s_tl.write_all(p_tl.as_bytes()).unwrap();
            s_tl.flush().unwrap();

            // 3. Distribute -> handoff_to_mold=false
            let (mut s2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(&mut s2);
            let mut l2 = String::new();
            r2.read_line(&mut l2).unwrap();
            let req2: LldDtltoIpcRequest = serde_json::from_str(l2.trim()).unwrap();
            assert!(
                matches!(req2, LldDtltoIpcRequest::Distribute { ref dist_file_path } if dist_file_path == &dist_file_srv),
                "expected Distribute, got {req2:?}"
            );
            let resp2 = LldDtltoIpcResponse {
                resumed_threads: 6,
                ..LldDtltoIpcResponse::ok_empty()
            };
            let mut p2 = serde_json::to_string(&resp2).unwrap();
            p2.push('\n');
            s2.write_all(p2.as_bytes()).unwrap();
            s2.flush().unwrap();
        });

        let sentinel = dir.path().join("dtlto_fallback");
        let code = run_lld_driver_inner(
            &[
                "-pie".to_string(),
                main_o.to_string_lossy().into_owned(),
                "-Wl,--start-lib".to_string(),
                used_rlib.to_string_lossy().into_owned(),
                unused_rlib.to_string_lossy().into_owned(),
                "-Wl,--end-lib".to_string(),
                "-Wl,-plugin-opt=O2".to_string(),
                "-o".to_string(),
                "app".to_string(),
            ],
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            None,
            None,
            None,
            Some(2),
            None,
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&sentinel),
                transparent_dtlto: true,
                extract_embedded_llvmbc: true,
                host_stage: true,
                mold_bin: None,
            }),
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&ipc_sock);

        assert_eq!(code, 0);
        assert!(!sentinel.exists());
        let lld_args: Vec<String> = std::fs::read_to_string(&lld_args_out)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(lld_args.contains(&"/__shardc__/emit/tl/0.o".to_string()));
        assert!(!lld_args.contains(&"/__shardc__/dtlto/used.bc".to_string()));
        assert!(!lld_args.contains(&"/__shardc__/dtlto/unused.bc".to_string()));
        assert!(!lld_args.iter().any(|a| a.starts_with("--thinlto-distributor")));
        assert!(!lld_args.iter().any(|a| a.contains("plugin-opt")));
        assert!(lld_args.contains(&"--threads=6".to_string()));
    }

    #[test]
    fn dtlto_host_thin_link_final_native_link_error_falls_back_to_rust_lld_dtlto() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sysroot_dir = dir.path().join("sysroot");
        let rustc_sysroot = dir.path().join("rustc_sysroot");
        let dtlto_dir = dir.path().join("dtlto");
        std::fs::create_dir_all(sysroot_dir.join("crt")).unwrap();
        for crt in ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o"] {
            std::fs::write(sysroot_dir.join("crt").join(crt), b"\x7fELF\x02\x01\x01\x00").unwrap();
        }
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        let meta = sample_meta(true);
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let main_o = dir.path().join("main.o");
        let dep_rlib = dir.path().join("libdep.rlib");
        std::fs::write(&main_o, b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::write(&dep_rlib, b"rlib").unwrap();

        let dist_file_on_disk = dir.path().join("dist-file.json");
        std::fs::write(
            &dist_file_on_disk,
            serde_json::to_vec(&serde_json::json!({
                "common": { "args": ["/__shardc__/dtlto-clang", "-c"], "inputs": [] },
                "jobs": [
                    {
                        "args": [],
                        "inputs": ["/__shardc__/dtlto/deadbeef.bc", "/__shardc__/emit/tl/deadbeef.thinlto.bc"],
                        "outputs": ["/__shardc__/emit/tl/0.o"]
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let dist_file_str = dist_file_on_disk.to_string_lossy().into_owned();

        let ipc_sock = std::env::temp_dir().join(format!(
            "mr-test-tl-fb-{}.sock",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        let _ = std::fs::remove_file(&ipc_sock);
        let listener = UnixListener::bind(&ipc_sock).unwrap();

        let lld_calls_out = dir.path().join("lld_calls.txt");
        let lld_second_args_out = dir.path().join("lld_second_args.txt");
        let fake_rust_lld = dir.path().join("rust-lld");
        let fake_helper = dir.path().join("shardc-helper");
        std::fs::write(&fake_helper, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(
            &fake_rust_lld,
            format!(
                r#"#!/bin/sh
set -eu
is_dtlto=0
for arg in "$@"; do
  case "$arg" in
    --thinlto-distributor=*) is_dtlto=1 ;;
  esac
done
printf '%s\n' "$is_dtlto" >> '{calls}'
if [ "$is_dtlto" = "0" ]; then
  echo 'rust-lld: error: undefined hidden symbol: foo_bar_baz' >&2
  exit 1
fi
printf '%s\n' "$@" > '{second_args}'
/usr/bin/python3 -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall((json.dumps({{"kind": "distribute", "dist_file_path": "/__shardc__/emit/out.dist-file.json"}}) + "\n").encode())
resp = json.loads(s.recv(4096).decode().strip())
assert resp["ok"], resp
' '{sock}'
exit 0
"#,
                calls = lld_calls_out.display(),
                second_args = lld_second_args_out.display(),
                sock = ipc_sock.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rust_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        let dep_rlib_str = dep_rlib.to_string_lossy().into_owned();
        let dist_file_srv = dist_file_str.clone();
        let server = std::thread::spawn(move || {
            // 1. StageInputs
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(&mut s1);
            let mut l1 = String::new();
            r1.read_line(&mut l1).unwrap();
            let req1: LldDtltoIpcRequest = serde_json::from_str(l1.trim()).unwrap();
            let rewritten = match req1 {
                LldDtltoIpcRequest::StageInputs { lld_args, .. } => lld_args
                    .into_iter()
                    .map(|a| {
                        if a == dep_rlib_str {
                            "/__shardc__/dtlto/deadbeef.bc".to_string()
                        } else {
                            a
                        }
                    })
                    .collect(),
                other => panic!("expected StageInputs, got {other:?}"),
            };
            let resp1 = LldDtltoIpcResponse {
                ok: true,
                fallback_whole_link: false,
                error: String::new(),
                rewritten_args: rewritten,
                staged_bitcode_count: 1,
                staged_native_count: 0,
                staged_total_bytes: 64,
                prelink_cache_hit: false,
                handoff_to_mold: false,
                resumed_threads: 0,
                dist_file_path: String::new(),
            };
            let mut p1 = serde_json::to_string(&resp1).unwrap();
            p1.push('\n');
            s1.write_all(p1.as_bytes()).unwrap();
            s1.flush().unwrap();

            // 2. ThinLink -> ok
            let (mut s_tl, _) = listener.accept().unwrap();
            let mut r_tl = BufReader::new(&mut s_tl);
            let mut l_tl = String::new();
            r_tl.read_line(&mut l_tl).unwrap();
            let req_tl: LldDtltoIpcRequest = serde_json::from_str(l_tl.trim()).unwrap();
            assert!(matches!(req_tl, LldDtltoIpcRequest::ThinLink { .. }));
            let resp_tl = LldDtltoIpcResponse {
                dist_file_path: dist_file_srv.clone(),
                ..LldDtltoIpcResponse::ok_empty()
            };
            let mut p_tl = serde_json::to_string(&resp_tl).unwrap();
            p_tl.push('\n');
            s_tl.write_all(p_tl.as_bytes()).unwrap();
            s_tl.flush().unwrap();

            // 3. Distribute #1 -> ok (handoff_to_mold=false)
            let (mut s2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(&mut s2);
            let mut l2 = String::new();
            r2.read_line(&mut l2).unwrap();
            let req2: LldDtltoIpcRequest = serde_json::from_str(l2.trim()).unwrap();
            assert!(
                matches!(req2, LldDtltoIpcRequest::Distribute { ref dist_file_path } if dist_file_path == &dist_file_srv),
                "expected Distribute #1, got {req2:?}"
            );
            let mut p2 = serde_json::to_string(&LldDtltoIpcResponse::ok_empty()).unwrap();
            p2.push('\n');
            s2.write_all(p2.as_bytes()).unwrap();
            s2.flush().unwrap();

            // 4. ResetForLldDtltoFallback with prefix-stripped compact stderr
            let (mut s_rst, _) = listener.accept().unwrap();
            let mut r_rst = BufReader::new(&mut s_rst);
            let mut l_rst = String::new();
            r_rst.read_line(&mut l_rst).unwrap();
            let req_rst: LldDtltoIpcRequest = serde_json::from_str(l_rst.trim()).unwrap();
            match req_rst {
                LldDtltoIpcRequest::ResetForLldDtltoFallback { reason } => {
                    assert!(
                        reason.contains("undefined hidden symbol: foo_bar_baz"),
                        "unexpected ResetForLldDtltoFallback reason: {reason}"
                    );
                    assert!(
                        !reason.starts_with("rust-lld: error:"),
                        "expected prefix to be stripped, got: {reason}"
                    );
                }
                other => panic!("expected ResetForLldDtltoFallback, got {other:?}"),
            }
            let mut p_rst = serde_json::to_string(&LldDtltoIpcResponse::ok_empty()).unwrap();
            p_rst.push('\n');
            s_rst.write_all(p_rst.as_bytes()).unwrap();
            s_rst.flush().unwrap();

            // 5. Distribute #2 from rust-lld --thinlto-distributor=
            let (mut s3, _) = listener.accept().unwrap();
            let mut r3 = BufReader::new(&mut s3);
            let mut l3 = String::new();
            r3.read_line(&mut l3).unwrap();
            let req3: LldDtltoIpcRequest = serde_json::from_str(l3.trim()).unwrap();
            assert!(
                matches!(req3, LldDtltoIpcRequest::Distribute { .. }),
                "expected Distribute #2, got {req3:?}"
            );
            let mut p3 = serde_json::to_string(&LldDtltoIpcResponse::ok_empty()).unwrap();
            p3.push('\n');
            s3.write_all(p3.as_bytes()).unwrap();
            s3.flush().unwrap();
        });

        let sentinel = dir.path().join("dtlto_fallback");
        let fallback_file = dir.path().join("lld_fallback.txt");
        let code = run_lld_driver_inner(
            &[
                "-pie".to_string(),
                main_o.to_string_lossy().into_owned(),
                dep_rlib.to_string_lossy().into_owned(),
                "-o".to_string(),
                "app".to_string(),
            ],
            &fake_rust_lld,
            &sysroot_dir,
            &rustc_sysroot,
            Some(&fallback_file),
            None,
            None,
            Some(2),
            None,
            Some(DtltoDriverConfig {
                ipc_sock: &ipc_sock,
                dtlto_dir: &dtlto_dir,
                helper: &fake_helper,
                fallback_sentinel: Some(&sentinel),
                transparent_dtlto: true,
                extract_embedded_llvmbc: true,
                host_stage: true,
                mold_bin: None,
            }),
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(&ipc_sock);

        assert_eq!(code, 0);
        assert!(!sentinel.exists(), "must not trigger whole-link sentinel");
        assert!(!fallback_file.exists(), "must not trigger whole-link fallback");
        let calls: Vec<String> = std::fs::read_to_string(&lld_calls_out)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(calls, vec!["0".to_string(), "1".to_string()]);
        let second_args: Vec<String> = std::fs::read_to_string(&lld_second_args_out)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(second_args.iter().any(|a| a.starts_with("--thinlto-distributor=")));
        assert!(second_args.contains(&"/__shardc__/dtlto/deadbeef.bc".to_string()));
    }
}
