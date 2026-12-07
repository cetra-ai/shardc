use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::Context;

pub const ENV_LLD_BIN: &str = "MANY_RUSTS_LLD_BIN";
pub const ENV_SYSROOT_DIR: &str = "MANY_RUSTS_SYSROOT_DIR";
pub const ENV_RUSTC_SYSROOT: &str = "MANY_RUSTS_RUSTC_SYSROOT";
pub const ENV_LLD_FALLBACK_FILE: &str = "MANY_RUSTS_LLD_FALLBACK_FILE";
pub const LLD_DRIVER_BIN_NAME: &str = "many-rusts-lld-driver";

const MAX_RSP_DEPTH: usize = 8;
const MAX_RSP_EXPANDED_BYTES: usize = 16 * 1024 * 1024;
const DRIVER_RSP_THRESHOLD_BYTES: usize = 64 * 1024;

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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkFlavor {
    Pie,
    NonPie,
    Shared,
}

/// Atomically creates or updates `<canonical_bin_dir>/many-rusts-lld-driver` pointing to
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
    prev_is_xlinker: &mut bool,
    out: &mut Vec<String>,
) -> Result<(), LldDriverError> {
    for arg in args {
        if !*prev_is_xlinker
            && let Some(rsp_path_str) = arg.strip_prefix('@')
            && !rsp_path_str.is_empty()
        {
            if depth >= MAX_RSP_DEPTH {
                return Err(LldDriverError::ResponseFile {
                    path: rsp_path_str.to_string(),
                    reason: format!("nesting depth exceeded {MAX_RSP_DEPTH}"),
                });
            }
            let rsp_path = Path::new(rsp_path_str);
            let canon = std::fs::canonicalize(rsp_path).map_err(|e| LldDriverError::ResponseFile {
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
                let text = String::from_utf8(buf).map_err(|e| LldDriverError::ResponseFile {
                    path: rsp_path_str.to_string(),
                    reason: format!("invalid UTF-8: {e}"),
                })?;
                parse_gnu_response_file(&text, rsp_path_str)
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
                prev_is_xlinker,
                out,
            );
            active_files.remove(&canon);
            expand_res?;
        } else {
            *prev_is_xlinker = !*prev_is_xlinker && arg == "-Xlinker";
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

fn is_disallowed_raw_ld_flag(arg: &str) -> bool {
    arg.starts_with('@')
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

/// Expands `@<response_file>` arguments (GNU/LLVM quoting: whitespace split, `'...'`, `"..."`
/// with `\"`/`\\`, backslash escapes outside quotes, max nesting depth 8, max expanded total
/// bytes 16 MiB) and translates `rustc` cc-flavor arguments into raw `ld.lld` arguments
/// strictly rooted in `sysroot_dir` and `rustc_sysroot` (ZERO host `/usr/lib` paths!).
///
/// Returns `(prefix_args, lld_args)`:
/// - `prefix_args` is `vec!["-flavor", "gnu"]` when `lld_bin` basename is `"rust-lld"`, else `vec![]`.
///   `prefix_args` MUST ALWAYS be passed directly on `Command::args` (NEVER inside `@<rsp>`,
///   because LLVM `lld::lldMain` parses `-flavor` BEFORE expanding response files!).
/// - `lld_args` contains all remaining `ld.lld` flags (`--sysroot=...`, CRT prelude, translated
///   args, `-L <sysroot>/lib`, CRT epilogue), eligible for GNU-quoted `@<rsp>` batching.
pub fn translate_cc_args_to_lld(
    args: &[String],
    lld_bin: &Path,
    sysroot_dir: &Path,
    rustc_sysroot: &Path,
    meta: &crate::client::sysroot::SysrootMetadata,
) -> Result<(Vec<String>, Vec<String>), LldDriverError> {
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
    let mut prev_is_xlinker = false;
    expand_args_recursive(
        args,
        0,
        &mut total_bytes,
        &mut active_files,
        &mut prev_is_xlinker,
        &mut expanded,
    )?;

    let mut flavor = LinkFlavor::NonPie;
    let mut translated_args = Vec::with_capacity(expanded.len());

    let mut i = 0;
    while i < expanded.len() {
        let arg = &expanded[i];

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

        if is_disallowed_standalone_flag(arg) {
            return Err(LldDriverError::UnsupportedFlag(arg.clone()));
        }

        translated_args.push(arg.clone());
        i += 1;
    }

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
            lld_args.push(format!("--dynamic-linker={}", meta.pt_interp));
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
            lld_args.push(format!("--dynamic-linker={}", meta.pt_interp));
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

fn record_fallback_and_report(fallback_file: Option<&Path>, msg: &str, code: i32) -> i32 {
    if let Some(path) = fallback_file {
        let _ = std::fs::write(path, msg);
    }
    eprintln!("{LLD_DRIVER_BIN_NAME}: {msg}");
    code
}

fn read_required_path_env(name: &str) -> Result<PathBuf, LldDriverError> {
    let val = std::env::var_os(name).filter(|v| !v.is_empty()).ok_or_else(|| {
        LldDriverError::InvalidEnv(format!("missing required environment variable {name}"))
    })?;
    Ok(PathBuf::from(val))
}

/// Entry point invoked synchronously from `main.rs` when `argv[0]` is `many-rusts-lld-driver`.
/// - Reads `ENV_LLD_BIN`, `ENV_SYSROOT_DIR`, `ENV_RUSTC_SYSROOT`, optional `ENV_LLD_FALLBACK_FILE`.
/// - Loads & validates `SysrootMetadata` via `crate::client::sysroot::load_sysroot_metadata`.
/// - Calls `translate_cc_args_to_lld`. On **any** error (missing/invalid env vars,
///   `load_sysroot_metadata` failure, `translate_cc_args_to_lld` error, or `lld_bin` spawn
///   failure): writes the error message to `ENV_LLD_FALLBACK_FILE` (if set), writes diagnostic to
///   stderr, and returns exit code `2` (or `1` on spawn failure).
/// - Otherwise spawns `lld_bin` with `prefix_args` ALWAYS passed directly on `Command::args`.
///   If `lld_args` total bytes > 64 KiB, writes `format_gnu_response_file(&lld_args)` to a
///   `tempfile::NamedTempFile` in `TMPDIR` (or `std::env::temp_dir()`) and passes
///   `format!("@{}", rsp.path().display())` (kept alive until child exits); otherwise passes
///   `lld_args` directly. Inherits stdin/stdout/stderr and returns `status.code().unwrap_or(1)`.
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

    let meta = match crate::client::sysroot::load_sysroot_metadata(&sysroot_dir) {
        Ok(m) => m,
        Err(e) => {
            return record_fallback_and_report(
                fallback_ref,
                &format!("failed loading sysroot metadata: {e:#}"),
                2,
            );
        }
    };

    let (prefix_args, lld_args) =
        match translate_cc_args_to_lld(args, &lld_bin, &sysroot_dir, &rustc_sysroot, &meta) {
            Ok(res) => res,
            Err(e) => return record_fallback_and_report(fallback_ref, &e.to_string(), 2),
        };

    let total_bytes: usize = lld_args.iter().map(String::len).sum();
    let mut _rsp_guard: Option<tempfile::NamedTempFile> = None;

    let mut cmd = Command::new(&lld_bin);
    cmd.args(&prefix_args);
    if total_bytes > DRIVER_RSP_THRESHOLD_BYTES {
        use std::io::Write;
        let tmp_dir = std::env::var_os("TMPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let mut rsp = match tempfile::NamedTempFile::new_in(&tmp_dir) {
            Ok(f) => f,
            Err(e) => {
                return record_fallback_and_report(
                    fallback_ref,
                    &format!("failed creating lld response file in {}: {e}", tmp_dir.display()),
                    2,
                );
            }
        };
        let body = format_gnu_response_file(&lld_args);
        if let Err(e) = rsp.write_all(body.as_bytes()).and_then(|()| rsp.flush()) {
            return record_fallback_and_report(
                fallback_ref,
                &format!("failed writing lld response file: {e}"),
                2,
            );
        }
        cmd.arg(format!("@{}", rsp.path().display()));
        _rsp_guard = Some(rsp);
    } else {
        cmd.args(&lld_args);
    }

    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    match cmd.status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) => record_fallback_and_report(
            fallback_ref,
            &format!("failed spawning {}: {e}", lld_bin.display()),
            1,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::sysroot::{SYSROOT_METADATA_VERSION, SysrootMetadata};
    use tempfile::TempDir;

    fn sample_meta(has_non_pie_crt: bool) -> SysrootMetadata {
        SysrootMetadata {
            version: SYSROOT_METADATA_VERSION,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            client_glibc: (2, 31),
            pt_interp: "/lib64/ld-linux-x86-64.so.2".to_string(),
            has_pie_crt: true,
            has_non_pie_crt,
            ext_dirs: Vec::new(),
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
}
