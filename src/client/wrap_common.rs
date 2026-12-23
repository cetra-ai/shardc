use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

#[cfg(target_os = "macos")]
use anyhow::Context;

use crate::client::cache::NativeTargetCpuResolution;
use crate::client::classify::lexical_normalize;
use crate::client::daemon::{CrateSpanWire, DaemonClient};
use crate::client::dag::DagStore;
use crate::client::rewrite::EnvDepMismatch;
use crate::client::trace::TraceSession;
use crate::config::Config;
use crate::proto::{CrateKindProto, CrateOutcomeProto, GlibcVersion};
use crate::toolchain::parse_rustc_vv;

#[derive(Debug)]
pub struct WrapOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub(crate) fn error_wrap_output(msg: String, stream_stdio: bool) -> WrapOutput {
    let mut bytes = msg.into_bytes();
    if !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    if stream_stdio {
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(&bytes);
        let _ = stderr.flush();
        WrapOutput {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    } else {
        WrapOutput {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: bytes,
        }
    }
}

pub(crate) fn missing_stub_wrap_output(
    missing_stubs: &[(String, PathBuf)],
    dag_store: &DagStore,
    stream_stdio: bool,
) -> WrapOutput {
    let cleanup = crate::client::hydrate::cleanup_stale_stubs(missing_stubs, dag_store);
    error_wrap_output(
        crate::client::hydrate::format_evicted_stubs_error(missing_stubs, &cleanup),
        stream_stdio,
    )
}

pub(crate) enum MaterializeError {
    NotFound(String),
    EnvDepMismatch(EnvDepMismatch),
    ManifestEnvDep(&'static str),
    CanonicalOutPathLeak,
    CanonicalSrcPathLeak,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for MaterializeError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(err)
    }
}

pub(crate) fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    crate::platform::exit_code_from_status(&status)
}

pub(crate) fn stderr_indicates_crate_svh_mismatch(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr);
    text.contains("error[E0460]")
        || text.contains("found possibly newer version of crate")
        || text.contains("error[E0463]")
        || text.contains("can't find crate for")
        || text.contains("error[E0786]")
        || text.contains("found invalid metadata files for crate")
}

pub(crate) struct ProbedToolchain {
    pub(crate) release: String,
    pub(crate) commit_hash: String,
    pub(crate) commit_date: String,
    pub(crate) host_triple: String,
    pub(crate) llvm_version: String,
    pub(crate) sysroot_rustc: Option<PathBuf>,
}

fn has_path_separator(path: &Path) -> bool {
    let mut comps = path.components();
    !(comps.next().is_some_and(|c| matches!(c, Component::Normal(_))) && comps.next().is_none())
}

fn is_executable_file(path: &Path) -> bool {
    crate::platform::is_executable_file(path)
}

pub(crate) fn resolve_driver_path(
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> Option<PathBuf> {
    if !has_path_separator(rustc_path) {
        let path_var = if inherit_os_env {
            std::env::var_os("PATH")?
        } else {
            crate::client::env::get_env_case_insensitive(client_env, "PATH")
                .map(std::ffi::OsString::from)?
        };
        for dir in std::env::split_paths(&path_var) {
            let base = if dir.as_os_str().is_empty() {
                cwd.to_path_buf()
            } else if dir.is_relative() {
                cwd.join(&dir)
            } else {
                dir
            };
            let candidate = base.join(rustc_path);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
            if cfg!(windows)
                && candidate
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| crate::platform::strip_exe_suffix(n).len() == n.len())
            {
                let with_exe = crate::platform::append_os_suffix(&candidate, ".exe");
                if is_executable_file(&with_exe) {
                    return Some(with_exe);
                }
            }
        }
        None
    } else {
        let candidate = if rustc_path.is_relative() {
            cwd.join(rustc_path)
        } else {
            rustc_path.to_path_buf()
        };
        if cfg!(windows)
            && !is_executable_file(&candidate)
            && candidate
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| crate::platform::strip_exe_suffix(n).len() == n.len())
        {
            let with_exe = crate::platform::append_os_suffix(&candidate, ".exe");
            if is_executable_file(&with_exe) {
                return Some(with_exe);
            }
        }
        Some(candidate)
    }
}

pub(crate) struct LocalDriverArgsGuard {
    _rsp_files: Vec<tempfile::TempPath>,
}

const WINDOWS_LOCAL_DRIVER_RSP_THRESHOLD_BYTES: usize = 16 * 1024;
const MIN_RSP_CHUNK_BYTES: usize = 256;

fn is_clippy_driver_program(program: &Path) -> bool {
    let raw = program.to_string_lossy();
    let Some(name) = raw.rsplit(['/', '\\']).next().filter(|s| !s.is_empty()) else {
        return false;
    };
    let stem = crate::platform::strip_exe_suffix(name).to_ascii_lowercase();
    stem == "clippy-driver" || stem.starts_with("clippy-driver-")
}

/// Returns how many argv tokens starting at `arg` must stay inline (outside `@rsp`)
/// when invoking `clippy-driver`, because `clippy-driver` inspects raw `orig_args`
/// before `rustc_driver` expands `@response-file`s:
/// - `2` for two-argument value flags (`--cap-lints`, `--force-warn`, `--sysroot`,
///   `--crate-name`, `--print`, `--explain`) when passed without `=`;
/// - `1` for `--flag=val` forms of those flags and standalone flags (`--rustc`,
///   `--no-deps`, `--version`, `-V`, `-vV`, `--help`, `-h`);
/// - `0` for all other arguments (safe to spill into `@rsp`).
pub(crate) fn clippy_driver_inline_flag_arity(arg: &str) -> usize {
    if matches!(
        arg,
        "--cap-lints" | "--force-warn" | "--sysroot" | "--crate-name" | "--print" | "--explain"
    ) {
        2
    } else if matches!(
        arg,
        "--rustc" | "--no-deps" | "--version" | "-V" | "-vV" | "--help" | "-h"
    ) || arg.starts_with("--cap-lints=")
        || arg.starts_with("--force-warn=")
        || arg.starts_with("--sysroot=")
        || arg.starts_with("--crate-name=")
        || arg.starts_with("--print=")
        || arg.starts_with("--explain=")
    {
        1
    } else {
        0
    }
}

fn prepare_local_driver_args_with_threshold(
    program: &Path,
    args: &[String],
    threshold_bytes: usize,
) -> anyhow::Result<(Vec<std::ffi::OsString>, LocalDriverArgsGuard)> {
    let is_clippy = is_clippy_driver_program(program);
    let start_idx = if is_clippy
        && let Some(first) = args.first()
        && !first.starts_with('-')
        && !first.starts_with('@')
        && !first.ends_with(".rs")
    {
        1
    } else {
        0
    };

    let estimated_bytes: usize = args.iter().map(|a| a.len() + 3).sum();
    if estimated_bytes <= threshold_bytes || start_idx >= args.len() {
        return Ok((
            args.iter().map(std::ffi::OsString::from).collect(),
            LocalDriverArgsGuard {
                _rsp_files: Vec::new(),
            },
        ));
    }

    let mut out_args: Vec<std::ffi::OsString> = Vec::with_capacity(start_idx + 8);
    out_args.extend(args[..start_idx].iter().map(std::ffi::OsString::from));
    let mut rsp_files: Vec<tempfile::TempPath> = Vec::new();
    let mut chunk: Vec<&str> = Vec::new();
    let min_chunk_bytes = threshold_bytes.min(MIN_RSP_CHUNK_BYTES);

    let flush_chunk = |chunk: &mut Vec<&str>,
                       out_args: &mut Vec<std::ffi::OsString>,
                       rsp_files: &mut Vec<tempfile::TempPath>|
     -> anyhow::Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        let chunk_estimated: usize = chunk.iter().map(|s| s.len() + 3).sum();
        if chunk_estimated <= min_chunk_bytes {
            for item in chunk.drain(..) {
                out_args.push(std::ffi::OsString::from(item));
            }
            return Ok(());
        }
        let mut contents = String::with_capacity(
            chunk.iter().map(|s| s.len() + 1).sum::<usize>(),
        );
        for item in chunk.drain(..) {
            contents.push_str(item);
            contents.push('\n');
        }
        let mut tmp = tempfile::Builder::new()
            .prefix("shardc-driver-")
            .suffix(".rsp")
            .tempfile()?;
        tmp.write_all(contents.as_bytes())?;
        tmp.flush()?;
        // Close the file handle before spawning so Windows child processes can open it cleanly.
        let rsp_path = tmp.into_temp_path();
        let mut at_arg = std::ffi::OsString::from("@");
        at_arg.push(&rsp_path);
        out_args.push(at_arg);
        rsp_files.push(rsp_path);
        Ok(())
    };

    let mut i = start_idx;
    while i < args.len() {
        let arg = args[i].as_str();
        if is_clippy {
            let arity = clippy_driver_inline_flag_arity(arg);
            if arity > 0 {
                flush_chunk(&mut chunk, &mut out_args, &mut rsp_files)?;
                let take = arity.min(args.len() - i);
                for item in &args[i..i + take] {
                    out_args.push(std::ffi::OsString::from(item));
                }
                i += take;
                continue;
            }
        }
        // `rustc`/`rustdoc` do not recursively expand `@file` inside a response file,
        // and empty/multiline args cannot be represented verbatim as single lines.
        if arg.is_empty()
            || arg.starts_with('@')
            || arg.contains('\n')
            || arg.contains('\r')
        {
            flush_chunk(&mut chunk, &mut out_args, &mut rsp_files)?;
            out_args.push(std::ffi::OsString::from(arg));
            i += 1;
            continue;
        }
        chunk.push(arg);
        i += 1;
    }
    flush_chunk(&mut chunk, &mut out_args, &mut rsp_files)?;

    Ok((out_args, LocalDriverArgsGuard { _rsp_files: rsp_files }))
}

/// Applies `args` to a local `rustc`/`clippy-driver`/`rustdoc` `Command`, spilling
/// oversized argument lists into a temporary `@response-file` on Windows so Win32's
/// 32,767-char `CreateProcessW` limit (`ERROR_FILENAME_EXCED_RANGE`, os error 206)
/// is never hit on large dependency graphs.
///
/// The returned guard MUST be kept alive until the child process finishes.
pub(crate) fn apply_local_driver_args(
    cmd: &mut tokio::process::Command,
    program: &Path,
    args: &[String],
) -> anyhow::Result<LocalDriverArgsGuard> {
    if cfg!(windows) {
        let (effective, guard) = prepare_local_driver_args_with_threshold(
            program,
            args,
            WINDOWS_LOCAL_DRIVER_RSP_THRESHOLD_BYTES,
        )?;
        cmd.args(&effective);
        Ok(guard)
    } else {
        cmd.args(args);
        Ok(LocalDriverArgsGuard {
            _rsp_files: Vec::new(),
        })
    }
}

pub(crate) fn resolve_local_program(
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> PathBuf {
    if !inherit_os_env {
        resolve_driver_path(rustc_path, cwd, client_env, false).unwrap_or_else(|| {
            if has_path_separator(rustc_path) && rustc_path.is_relative() {
                cwd.join(rustc_path)
            } else {
                rustc_path.to_path_buf()
            }
        })
    } else if has_path_separator(rustc_path) && rustc_path.is_relative() {
        cwd.join(rustc_path)
    } else {
        rustc_path.to_path_buf()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VerifiedDriverKind {
    Rustc,
    Clippy,
    Rustdoc,
}

fn resolve_and_verify_driver_path(
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
    allow_rustdoc: bool,
) -> Option<(PathBuf, VerifiedDriverKind)> {
    let driver_basename = rustc_path.file_name().and_then(|n| n.to_str())?;
    let driver_stem = crate::platform::strip_exe_suffix(driver_basename).to_ascii_lowercase();
    let kind = match driver_stem.as_str() {
        "rustc" => VerifiedDriverKind::Rustc,
        "clippy-driver" => VerifiedDriverKind::Clippy,
        "rustdoc" if allow_rustdoc => VerifiedDriverKind::Rustdoc,
        _ => return None,
    };

    let driver_path = resolve_driver_path(rustc_path, cwd, client_env, inherit_os_env)?;
    let canonical_path = crate::platform::canonicalize_clean(&driver_path).ok()?;
    let canonical_name = canonical_path.file_name().and_then(|n| n.to_str())?;
    let canonical_stem = crate::platform::strip_exe_suffix(canonical_name).to_ascii_lowercase();
    let canonical_ok = match kind {
        VerifiedDriverKind::Clippy => {
            canonical_stem == "clippy-driver"
                || canonical_stem.starts_with("clippy-driver-")
                || canonical_stem.starts_with("rustup")
        }
        VerifiedDriverKind::Rustdoc => {
            canonical_stem == "rustdoc"
                || canonical_stem.starts_with("rustdoc-")
                || canonical_stem.starts_with("rustup")
        }
        VerifiedDriverKind::Rustc => {
            canonical_stem == "rustc"
                || canonical_stem.starts_with("rustc-")
                || canonical_stem.starts_with("rustup")
        }
    };
    if !canonical_ok {
        return None;
    }
    Some((driver_path, kind))
}

pub(crate) async fn verify_driver_and_probe(
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> Option<ProbedToolchain> {
    let (driver_path, kind) =
        resolve_and_verify_driver_path(rustc_path, cwd, client_env, inherit_os_env, true)?;
    let is_clippy = kind == VerifiedDriverKind::Clippy;
    let is_rustdoc = kind == VerifiedDriverKind::Rustdoc;

    // Run `driver_path` (NOT `canonical_path`!) so rustup proxy resolution respects `cwd`.
    let mut v_cmd = tokio::process::Command::new(&driver_path);
    v_cmd.arg("-V").current_dir(cwd).stdin(Stdio::null());
    if !inherit_os_env {
        v_cmd.env_clear().envs(client_env);
    }
    v_cmd.env_remove("SHARDC_AUTH_TOKEN");
    v_cmd.env_remove("CLIPPY_ARGS");
    v_cmd.env_remove("RUSTDOCFLAGS");
    let v_out = v_cmd.output().await.ok()?;
    if !v_out.status.success() {
        return None;
    }
    let v_str = String::from_utf8_lossy(&v_out.stdout);
    let clippy_short_hash = if is_clippy {
        Some(crate::client::cache::parse_clippy_short_commit_from_v(&v_str)?.to_string())
    } else if is_rustdoc {
        if !v_str.starts_with("rustdoc ") {
            return None;
        }
        None
    } else {
        if !v_str.starts_with("rustc ") {
            return None;
        }
        None
    };

    let mut vv_cmd = tokio::process::Command::new(&driver_path);
    vv_cmd.arg("-vV").current_dir(cwd).stdin(Stdio::null());
    if !inherit_os_env {
        vv_cmd.env_clear().envs(client_env);
    }
    vv_cmd.env_remove("SHARDC_AUTH_TOKEN");
    vv_cmd.env_remove("CLIPPY_ARGS");
    vv_cmd.env_remove("RUSTDOCFLAGS");
    let vv_out = vv_cmd.output().await.ok()?;
    if !vv_out.status.success() {
        return None;
    }
    let vv_str = String::from_utf8_lossy(&vv_out.stdout);
    let (release, commit_hash, commit_date, host_triple, llvm_version) =
        parse_rustc_vv(&vv_str)?;
    if let Some(short_hash) = clippy_short_hash.as_deref()
        && !commit_hash.starts_with(short_hash)
    {
        return None;
    }

    Some(ProbedToolchain {
        release,
        commit_hash,
        commit_date,
        host_triple,
        llvm_version,
        sysroot_rustc: None,
    })
}

/// Extracted verbatim from `wrap.rs:1802-1903`: probes `rustc_path` via `daemon` when connected
/// (returning `Some(glibc)` as the second tuple element on daemon probe hit, or falling back to
/// `verify_driver_and_probe` on daemon RPC error), or via `verify_driver_and_probe` when daemon is
/// `None`. On failure, returns `Err("probe_driver_unsupported")` (daemon returned `Ok((None, _))`)
/// or `Err("probe_driver_failed")` (local probe returned `None`).
pub(crate) async fn probe_driver_with_daemon_or_local(
    daemon: Option<&DaemonClient>,
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> Result<(ProbedToolchain, Option<Option<GlibcVersion>>), &'static str> {
    if let Some(dc) = daemon {
        match dc.probe_driver(rustc_path, cwd, client_env).await {
            Ok((Some(tc), glibc)) => Ok((
                ProbedToolchain {
                    release: tc.release,
                    commit_hash: tc.commit_hash,
                    commit_date: tc.commit_date,
                    host_triple: tc.host_triple,
                    llvm_version: tc.llvm_version,
                    sysroot_rustc: Some(tc.sysroot_rustc),
                },
                Some(glibc),
            )),
            Ok((None, _)) => Err("probe_driver_unsupported"),
            Err(err) => {
                tracing::debug!(error = %err, "daemon ProbeDriver failed; falling back to local probe");
                let Some(tc) =
                    verify_driver_and_probe(rustc_path, cwd, client_env, inherit_os_env).await
                else {
                    return Err("probe_driver_failed");
                };
                Ok((tc, None))
            }
        }
    } else {
        let Some(tc) = verify_driver_and_probe(rustc_path, cwd, client_env, inherit_os_env).await
        else {
            return Err("probe_driver_failed");
        };
        Ok((tc, None))
    }
}

/// Resolves `-C target-cpu=native` via `daemon` when connected (falling back to local probing on
/// daemon RPC error), or via local `probe_native_target_cpu_local` when `daemon` is `None`.
/// Only `"rustc"` and `"clippy-driver"` are allowed (never `"rustdoc"` or arbitrary symlinks).
pub(crate) async fn probe_native_target_cpu_with_daemon_or_local(
    daemon: Option<&DaemonClient>,
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> Option<NativeTargetCpuResolution> {
    if let Some(dc) = daemon {
        match dc.probe_native_target_cpu(rustc_path, cwd, client_env).await {
            Ok(res) => return res,
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "daemon ProbeNativeTargetCpu failed; falling back to local probe"
                );
            }
        }
    }
    let (driver_path, _) =
        resolve_and_verify_driver_path(rustc_path, cwd, client_env, inherit_os_env, false)?;
    crate::client::cache::probe_native_target_cpu_local(
        &driver_path,
        cwd,
        client_env,
        inherit_os_env,
    )
    .await
}

pub(crate) fn validate_output_rel_path(rel_path: &str) -> anyhow::Result<PathBuf> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        anyhow::bail!("invalid output rel_path: {rel_path:?}");
    }
    if rel_path.split('/').any(|seg| seg == "." || seg == "..") {
        anyhow::bail!("output rel_path contains '.' or '..': {rel_path:?}");
    }
    let path = Path::new(rel_path);
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            _ => anyhow::bail!("non-normal component in output rel_path: {rel_path:?}"),
        }
    }
    if !has_normal {
        anyhow::bail!("empty output rel_path: {rel_path:?}");
    }
    Ok(path.to_path_buf())
}

/// Platform-independent testable inner codesign helper (gated `#[cfg(any(target_os = "macos", test))]`
/// so Linux non-test `clippy --all-targets -- -D warnings` has zero `dead_code` warnings).
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn codesign_macho_file_with_runner<F>(
    path: &Path,
    is_executable: bool,
    run_codesign: F,
) -> anyhow::Result<bool>
where
    F: FnOnce(&Path) -> anyhow::Result<()>,
{
    use std::io::Read;

    if !is_executable {
        return Ok(false);
    }
    let mut file = fs::File::open(path)?;
    let mut header = [0u8; 16];
    let mut read = 0usize;
    while read < header.len() {
        match file.read(&mut header[read..]) {
            Ok(0) => return Ok(false),
            Ok(n) => read += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    const MH_MAGIC_64: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe];
    const MH_EXECUTE: u32 = 2;
    if header[0..4] != MH_MAGIC_64 {
        return Ok(false);
    }
    let filetype = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
    if filetype != MH_EXECUTE {
        return Ok(false);
    }
    run_codesign(path)?;
    Ok(true)
}

/// Runs `codesign --force --sign - <path>` on a staged executable file BEFORE atomic
/// `persist`/`rename` when `is_executable` is true and the file starts with a 16+ byte
/// Mach-O 64-bit header having `MH_MAGIC_64` (`[0xcf, 0xfa, 0xed, 0xfe]`) and
/// `filetype == MH_EXECUTE` (`2`), skipping `.dSYM` DWARF bundles (`MH_DSYM = 10`),
/// objects (`MH_OBJECT = 1`), and dylibs (`MH_DYLIB = 6`). Zero-cost no-op on non-macOS hosts.
///
/// Returns `Ok(true)` iff ad-hoc `codesign` ran and mutated `path` on macOS; `Ok(false)` otherwise.
pub(crate) fn maybe_codesign_staged_macho(path: &Path, is_executable: bool) -> anyhow::Result<bool> {
    #[cfg(target_os = "macos")]
    {
        codesign_macho_file_with_runner(path, is_executable, |p| {
            let run = |prog: &str| {
                std::process::Command::new(prog)
                    .args(["--force", "--sign", "-"])
                    .arg(p)
                    .stdin(Stdio::null())
                    .env_remove("SHARDC_AUTH_TOKEN")
                    .output()
            };
            let output = match run("/usr/bin/codesign") {
                Ok(out) => out,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => run("codesign")
                    .with_context(|| format!("failed to invoke codesign on {}", p.display()))?,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to invoke /usr/bin/codesign on {}", p.display())
                    });
                }
            };
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                anyhow::bail!(
                    "codesign --force --sign - {} failed ({}): {}",
                    p.display(),
                    output.status,
                    stderr.trim()
                );
            }
            Ok(())
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, is_executable);
        Ok(false)
    }
}

/// Atomically copies `staged_path` to `dest`, returning `Ok(mutated_by_postprocess)`.
pub(crate) fn copy_staged_to_dest_atomic(
    staged_path: &Path,
    dest: &Path,
    is_executable: bool,
    unlink_staged: bool,
) -> anyhow::Result<bool> {
    let mutated = crate::client::materialize::reflink_or_copy_to_dest_atomic(
        staged_path,
        dest,
        is_executable,
        None,
    )?;
    if unlink_staged {
        let _ = fs::remove_file(staged_path);
    }
    Ok(mutated)
}

/// Generalized from `wrap.rs:232-252` by taking `is_probe: bool`.
pub(crate) fn start_trace_session_for_invocation(
    config: &Config,
    args: &[String],
    daemon: Option<&DaemonClient>,
    is_probe: bool,
) -> Option<TraceSession> {
    let trace_path = config
        .client
        .trace_file
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
        .cloned();
    let want_telemetry = config.client.upload_build_telemetry
        && daemon.is_some()
        && !config.client.disable
        && !is_probe;
    if trace_path.is_some() || want_telemetry {
        Some(TraceSession::start(trace_path, args))
    } else {
        None
    }
}

pub(crate) fn build_crate_span_wire(
    trace: &TraceSession,
    out: &WrapOutput,
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> CrateSpanWire {
    let meta = trace.crate_meta();
    let kind = if trace.is_rustdoc_test() {
        CrateKindProto::CrateKindRustdocTest
    } else if trace.is_clippy() {
        CrateKindProto::CrateKindClippy
    } else if meta.is_proc_macro {
        CrateKindProto::CrateKindProcMacro
    } else if meta.is_test {
        CrateKindProto::CrateKindTest
    } else if meta.crate_type.as_deref() == Some("bin") {
        CrateKindProto::CrateKindBin
    } else {
        CrateKindProto::CrateKindLib
    } as i32;
    let outcome_enum = if out.exit_code != 0 {
        CrateOutcomeProto::CrateOutcomeCompileError
    } else {
        match trace.outcome() {
            "remote_hit" => CrateOutcomeProto::CrateOutcomeRemoteHit,
            "remote_miss" => CrateOutcomeProto::CrateOutcomeRemoteMiss,
            "sharded" => CrateOutcomeProto::CrateOutcomeSharded,
            _ => CrateOutcomeProto::CrateOutcomeLocalFallback,
        }
    };
    let outcome = outcome_enum as i32;
    let cwd_norm = lexical_normalize(cwd);
    let cwd_str = cwd_norm.to_string_lossy();
    let home_str = client_env.get("HOME").map(String::as_str).unwrap_or("");
    let prefixes = [(cwd_str.as_ref(), "<workspace>"), (home_str, "<home>")];
    let fallback_reason = trace
        .fallback_reason()
        .map(|r| {
            crate::telemetry::scrub_secrets_and_paths(
                r,
                &prefixes,
                crate::telemetry::MAX_REASON_STR_BYTES,
            )
        })
        .unwrap_or_default();
    let stderr_snippet = if out.exit_code != 0 {
        let raw = if !trace.telemetry_stderr().is_empty() {
            trace.telemetry_stderr()
        } else {
            &out.stderr
        };
        let diag = crate::telemetry::extract_diagnostic_stderr(raw);
        crate::telemetry::scrub_secrets_and_paths(
            &diag,
            &prefixes,
            crate::telemetry::MAX_STDERR_SNIPPET_BYTES,
        )
    } else {
        String::new()
    };
    let local_cores = u32::try_from(
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
    )
    .unwrap_or(u32::MAX);
    let target_triple = trace.target_triple().unwrap_or_default();
    let link_mode = trace.link_mode().unwrap_or_default();
    let shadow_proc_macro_count = trace.shadow_proc_macro_count();
    let is_remote_success = matches!(
        outcome_enum,
        CrateOutcomeProto::CrateOutcomeRemoteHit
            | CrateOutcomeProto::CrateOutcomeRemoteMiss
            | CrateOutcomeProto::CrateOutcomeSharded
    );
    let offload_category = if outcome_enum == CrateOutcomeProto::CrateOutcomeCompileError {
        ""
    } else if !is_remote_success {
        "local_fallback"
    } else if trace.is_rustdoc_test() {
        "remote_rustdoc_test"
    } else if link_mode == "client_virtual_sysroot"
        && crate::toolchain::is_darwin_target(target_triple)
    {
        if trace.debuginfo_enabled() {
            "remote_macho_link_dsym"
        } else {
            "remote_macho_link"
        }
    } else if link_mode == "client_virtual_sysroot"
        && crate::toolchain::is_windows_msvc_target(target_triple)
    {
        if trace.debuginfo_enabled() {
            "remote_pe_link_pdb"
        } else {
            "remote_pe_link"
        }
    } else if trace.is_clippy() {
        "remote_clippy"
    } else if shadow_proc_macro_count > 0 {
        "shadow_proc_macro"
    } else {
        "pure_rust"
    };

    let is_local_fallback = outcome_enum == CrateOutcomeProto::CrateOutcomeLocalFallback;
    let (upload_ms, queue_ms, compile_ms, download_ms, download_bytes) = if is_local_fallback {
        (0, 0, 0, 0, 0)
    } else {
        (
            trace.upload_ms(),
            trace.queue_wait_ms(),
            trace.remote_exec_ms(),
            trace.download_ms(),
            trace.bytes_downloaded(),
        )
    };

    let dtlto_telemetry = trace.dtlto_telemetry().and_then(|t| {
        let fallback_reason = if t.fallback_reason.is_empty() {
            String::new()
        } else {
            crate::telemetry::scrub_secrets_and_paths(
                &t.fallback_reason,
                &prefixes,
                crate::telemetry::MAX_REASON_STR_BYTES,
            )
        };
        let prelink_miss_reason = if t.prelink_miss_reason.is_empty() {
            String::new()
        } else {
            crate::telemetry::scrub_secrets_and_paths(&t.prelink_miss_reason, &prefixes, 128)
        };
        let slowest_bc_name = if t.slowest_bc_name.is_empty() {
            String::new()
        } else {
            crate::telemetry::scrub_secrets_and_paths(&t.slowest_bc_name, &prefixes, 128)
        };
        let out = crate::client::trace::DtltoTelemetry {
            jobs: t.jobs,
            hits: t.hits,
            misses: t.misses,
            wall_ms: t.wall_ms,
            local_fallback_jobs: t.local_fallback_jobs,
            fallback_reason,
            stage_ms: t.stage_ms,
            thin_link_ms: t.thin_link_ms,
            parse_dist_ms: t.parse_dist_ms,
            s3_upload_ms: t.s3_upload_ms,
            materialize_ms: t.materialize_ms,
            final_link_ms: t.final_link_ms,
            prelink_hit: t.prelink_hit,
            prelink_miss_reason,
            used_mold: t.used_mold,
            coord_head_ms: t.coord_head_ms,
            fleet_compute_ms: t.fleet_compute_ms,
            slowest_task_ms: t.slowest_task_ms,
            slowest_bc_name,
        };
        if out.is_empty() { None } else { Some(out) }
    });

    CrateSpanWire {
        crate_name: meta.crate_name.unwrap_or_else(|| "unknown".to_string()),
        kind,
        outcome,
        start_unix_ms: trace.start_unix_ms(),
        duration_ms: trace.elapsed_ms().max(1),
        orig_compile_ms: trace.orig_compile_ms(),
        orig_worker_speed_score: trace.orig_worker_speed_score(),
        thin_target_bytes_avoided: trace.thin_target_bytes_avoided(),
        fallback_reason,
        stderr_snippet,
        local_cores,
        target_triple: target_triple.to_string(),
        link_mode: link_mode.to_string(),
        shadow_proc_macro_count,
        offload_category: offload_category.to_string(),
        output_artifact_key: trace.output_artifact_key().unwrap_or_default().to_string(),
        extern_artifact_keys: trace.extern_artifact_keys().to_vec(),
        upload_ms,
        queue_ms,
        compile_ms,
        download_ms,
        download_bytes,
        dtlto_telemetry,
    }
}

/// Extracted verbatim from `wrap.rs:1414-1445`.
pub(crate) async fn finish_trace_and_upload_span(
    trace: Option<TraceSession>,
    out: &WrapOutput,
    config: &Config,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    daemon: Option<&DaemonClient>,
    is_probe: bool,
) {
    if let Some(t) = trace {
        if config.client.upload_build_telemetry
            && !config.client.disable
            && !is_probe
            && let Some(dc) = daemon
        {
            let span = build_crate_span_wire(&t, out, cwd, client_env);
            let build_id = client_env
                .get("SHARDC_BUILD_ID")
                .filter(|s| !s.is_empty())
                .cloned();
            let source = crate::telemetry::detect_build_source_from_env(|k| {
                client_env.get(k).map(String::as_str)
            });
            let _ = tokio::time::timeout(
                Duration::from_millis(100),
                dc.record_crate_span(
                    build_id,
                    config.client.coordinator_url.clone(),
                    lexical_normalize(cwd),
                    source,
                    span,
                ),
            )
            .await;
        }
        t.finish_and_write(out.exit_code);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn verify_driver_and_probe_accepts_rustdoc_and_rejects_bad_banner() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let project_dir = dir.path().join("project");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&project_dir).unwrap();

        let fake_rustdoc = bin_dir.join("rustdoc");
        let valid_script = r#"#!/bin/sh
if [ -n "${RUSTDOCFLAGS+x}" ]; then
  exit 98
fi
case "$*" in
  *--print*)
    exit 97
    ;;
  "-V")
    echo "rustdoc 1.99.1 (6b00bc388 2026-01-01)"
    ;;
  "-vV")
    echo "rustdoc 1.99.1 (6b00bc388 2026-01-01)"
    echo "binary: rustdoc"
    echo "commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc"
    echo "commit-date: 2026-01-01"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.99.1"
    echo "LLVM version: 20.1.5"
    ;;
  *)
    exit 1
    ;;
esac
"#;
        fs::write(&fake_rustdoc, valid_script).unwrap();
        fs::set_permissions(&fake_rustdoc, fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = HashMap::new();
        env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());
        env.insert("RUSTDOCFLAGS".to_string(), "-D warnings".to_string());

        let probed = verify_driver_and_probe(Path::new("rustdoc"), &project_dir, &env, false)
            .await
            .expect("valid rustdoc should probe cleanly");
        assert_eq!(probed.release, "1.99.1");
        assert_eq!(
            probed.commit_hash,
            "6b00bc3880198600130e1cf62b8f8a93494488cc"
        );
        assert_eq!(probed.host_triple, "x86_64-unknown-linux-gnu");
        assert_eq!(probed.llvm_version, "20.1.5");
        assert!(probed.sysroot_rustc.is_none());

        // Bad -V banner ("rustc ..." instead of "rustdoc ...") must be rejected.
        let bad_banner_script = r#"#!/bin/sh
case "$*" in
  "-V")
    echo "rustc 1.99.1 (6b00bc388 2026-01-01)"
    ;;
  "-vV")
    echo "rustc 1.99.1 (6b00bc388 2026-01-01)"
    echo "binary: rustc"
    echo "commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc"
    echo "commit-date: 2026-01-01"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.99.1"
    echo "LLVM version: 20.1.5"
    ;;
  *)
    exit 1
    ;;
esac
"#;
        fs::write(&fake_rustdoc, bad_banner_script).unwrap();
        fs::set_permissions(&fake_rustdoc, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            verify_driver_and_probe(Path::new("rustdoc"), &project_dir, &env, false)
                .await
                .is_none()
        );
    }

    #[test]
    fn build_crate_span_wire_classifies_rustdoc_test_linux_darwin_fallback_and_error() {
        let cwd = Path::new("/ws");
        let env = HashMap::new();
        let ok_out = WrapOutput {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        let err_out = WrapOutput {
            exit_code: 101,
            stdout: Vec::new(),
            stderr: b"error[E0425]: cannot find value `x` in this scope\n".to_vec(),
        };

        // 1. Remote success on Linux (even on a proc-macro --test crate).
        let mut linux_ok = TraceSession::start(
            None,
            &[
                "--crate-name".to_string(),
                "my_pm_doctests".to_string(),
                "--crate-type".to_string(),
                "proc-macro".to_string(),
                "--test".to_string(),
                "--target".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
            ],
        );
        linux_ok.set_is_rustdoc_test(true);
        linux_ok.set_outcome("remote_miss", None);
        let linux_span = build_crate_span_wire(&linux_ok, &ok_out, cwd, &env);
        assert_eq!(linux_span.kind, CrateKindProto::CrateKindRustdocTest as i32);
        assert_eq!(linux_span.offload_category, "remote_rustdoc_test");

        // 2. Remote success on Darwin client_virtual_sysroot with shadow proc-macro.
        let mut darwin_ok = TraceSession::start(
            None,
            &[
                "--crate-name".to_string(),
                "my_darwin_doctests".to_string(),
                "--test".to_string(),
                "--target".to_string(),
                "aarch64-apple-darwin".to_string(),
            ],
        );
        darwin_ok.set_is_rustdoc_test(true);
        darwin_ok.set_link_mode(Some("client_virtual_sysroot"));
        darwin_ok.set_shadow_proc_macro_count(1);
        darwin_ok.set_outcome("remote_hit", None);
        let darwin_span = build_crate_span_wire(&darwin_ok, &ok_out, cwd, &env);
        assert_eq!(
            darwin_span.kind,
            CrateKindProto::CrateKindRustdocTest as i32
        );
        assert_eq!(darwin_span.offload_category, "remote_rustdoc_test");
        assert_eq!(darwin_span.shadow_proc_macro_count, 1);

        // 3. Local fallback.
        let mut fb = TraceSession::start(
            None,
            &[
                "--crate-name".to_string(),
                "my_fb_doctests".to_string(),
                "--test".to_string(),
            ],
        );
        fb.set_is_rustdoc_test(true);
        fb.set_fallback("darwin_rustdoc_debuginfo_local");
        let fb_span = build_crate_span_wire(&fb, &ok_out, cwd, &env);
        assert_eq!(fb_span.kind, CrateKindProto::CrateKindRustdocTest as i32);
        assert_eq!(
            fb_span.outcome,
            CrateOutcomeProto::CrateOutcomeLocalFallback as i32
        );
        assert_eq!(fb_span.offload_category, "local_fallback");
        assert_eq!(fb_span.fallback_reason, "darwin_rustdoc_debuginfo_local");

        // 4. Compile error (exit_code = 101).
        let err_span = build_crate_span_wire(&linux_ok, &err_out, cwd, &env);
        assert_eq!(err_span.kind, CrateKindProto::CrateKindRustdocTest as i32);
        assert_eq!(
            err_span.outcome,
            CrateOutcomeProto::CrateOutcomeCompileError as i32
        );
        assert_eq!(err_span.offload_category, "");
    }

    #[test]
    fn build_crate_span_wire_populates_phases_for_remote_and_zeroes_local_fallback() {
        use crate::client::trace::RemoteTraceStats;

        let cwd = Path::new("/ws");
        let env = HashMap::new();
        let ok_out = WrapOutput {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        let args = vec!["--crate-name".to_string(), "phase_crate".to_string()];

        // 1. Remote miss populates all 5 phase fields from merged RemoteTraceStats.
        let mut miss = TraceSession::start(None, &args);
        miss.merge_remote_stats(&RemoteTraceStats {
            upload_ms: 120,
            queue_wait_ms: 45,
            remote_exec_ms: 3_400,
            download_ms: 890,
            bytes_downloaded: 12_345_678,
            ..Default::default()
        });
        miss.set_outcome("remote_miss", None);
        let miss_span = build_crate_span_wire(&miss, &ok_out, cwd, &env);
        assert_eq!(miss_span.upload_ms, 120);
        assert_eq!(miss_span.queue_ms, 45);
        assert_eq!(miss_span.compile_ms, 3_400);
        assert_eq!(miss_span.download_ms, 890);
        assert_eq!(miss_span.download_bytes, 12_345_678);

        // 2. Remote hit populates download_ms and download_bytes.
        let mut hit = TraceSession::start(None, &args);
        hit.merge_remote_stats(&RemoteTraceStats {
            download_ms: 210,
            bytes_downloaded: 4_194_304,
            from_action_cache: true,
            ..Default::default()
        });
        hit.set_outcome("remote_hit", None);
        let hit_span = build_crate_span_wire(&hit, &ok_out, cwd, &env);
        assert_eq!(hit_span.upload_ms, 0);
        assert_eq!(hit_span.queue_ms, 0);
        assert_eq!(hit_span.compile_ms, 0);
        assert_eq!(hit_span.download_ms, 210);
        assert_eq!(hit_span.download_bytes, 4_194_304);

        // 3. Local fallback zeroes all 5 fields even if partial remote stats were merged prior to fallback.
        let mut fb = TraceSession::start(None, &args);
        fb.merge_remote_stats(&RemoteTraceStats {
            upload_ms: 80,
            queue_wait_ms: 15,
            remote_exec_ms: 500,
            download_ms: 30,
            bytes_downloaded: 1_024,
            ..Default::default()
        });
        fb.set_fallback("worker_rpc_timeout");
        let fb_span = build_crate_span_wire(&fb, &ok_out, cwd, &env);
        assert_eq!(
            fb_span.outcome,
            CrateOutcomeProto::CrateOutcomeLocalFallback as i32
        );
        assert_eq!(fb_span.upload_ms, 0);
        assert_eq!(fb_span.queue_ms, 0);
        assert_eq!(fb_span.compile_ms, 0);
        assert_eq!(fb_span.download_ms, 0);
        assert_eq!(fb_span.download_bytes, 0);
    }
}

#[cfg(test)]
mod driver_args_tests {
    use super::*;

    #[test]
    fn prepare_local_driver_args_spills_oversized_and_preserves_clippy_and_nested_rsp() {
        let rustc = Path::new("rustc.exe");
        let short = vec!["--crate-name".to_string(), "demo".to_string()];
        let (eff_short, guard_short) =
            prepare_local_driver_args_with_threshold(rustc, &short, 1024).unwrap();
        assert_eq!(
            eff_short,
            short
                .iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>()
        );
        assert!(guard_short._rsp_files.is_empty());

        // 1. clippy-driver keeps argv[0] (`rustc.exe`), clippy-inspected flags (`--crate-name`,
        //    `--cap-lints`, `--sysroot`, `--force-warn`, `--print`, `--rustc`), `@existing.rsp`,
        //    and tiny trailing chunks inline while spilling bulky `-L`/`--extern` chunks.
        let clippy = Path::new(r"C:\rustup\bin\clippy-driver.exe");
        let big_dep = format!("dependency={}", "a".repeat(260));
        let long_args = vec![
            r"C:\rustup\bin\rustc.exe".to_string(),
            "--crate-name".to_string(),
            "big".to_string(),
            "--cap-lints".to_string(),
            "allow".to_string(),
            "--sysroot=C:\\sys".to_string(),
            "--force-warn".to_string(),
            "clippy::all".to_string(),
            "--print=cfg".to_string(),
            "--rustc".to_string(),
            "-L".to_string(),
            big_dep.clone(),
            "@existing.rsp".to_string(),
            "src/main.rs".to_string(),
        ];
        let (eff_long, guard_long) =
            prepare_local_driver_args_with_threshold(clippy, &long_args, 64).unwrap();
        let eff_strs: Vec<String> = eff_long
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(eff_strs[0], r"C:\rustup\bin\rustc.exe");
        assert_eq!(eff_strs[1], "--crate-name");
        assert_eq!(eff_strs[2], "big");
        assert_eq!(eff_strs[3], "--cap-lints");
        assert_eq!(eff_strs[4], "allow");
        assert_eq!(eff_strs[5], "--sysroot=C:\\sys");
        assert_eq!(eff_strs[6], "--force-warn");
        assert_eq!(eff_strs[7], "clippy::all");
        assert_eq!(eff_strs[8], "--print=cfg");
        assert_eq!(eff_strs[9], "--rustc");
        assert!(eff_strs[10].starts_with('@'));
        assert_eq!(eff_strs[11], "@existing.rsp");
        // Tiny trailing chunk ("src/main.rs") stays inline below `min_chunk_bytes` (64).
        assert_eq!(eff_strs[12], "src/main.rs");
        assert_eq!(eff_strs.len(), 13);
        assert_eq!(guard_long._rsp_files.len(), 1);

        let rsp1_path = PathBuf::from(&eff_strs[10][1..]);
        let rsp1 = std::fs::read_to_string(&rsp1_path).unwrap();
        assert_eq!(rsp1, format!("-L\n{big_dep}\n"));
        drop(guard_long);
        assert!(!rsp1_path.exists());

        // 2. Empty and multiline args stay inline in exact order between spilled chunks,
        //    and `rustc` does NOT skip `args[0]` even when `args[0]` is a non-flag path.
        let big_ext1 = format!("foo={}", "x".repeat(120));
        let big_ext2 = format!("bar={}", "y".repeat(120));
        let edge_args = vec![
            "src/lib.rs".to_string(),
            "--extern".to_string(),
            big_ext1.clone(),
            "".to_string(),
            "line1\nline2".to_string(),
            "cr\rval".to_string(),
            "--extern".to_string(),
            big_ext2.clone(),
        ];
        let (eff_edge, guard_edge) =
            prepare_local_driver_args_with_threshold(rustc, &edge_args, 64).unwrap();
        let edge_strs: Vec<String> = eff_edge
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(edge_strs.len(), 5);
        assert!(edge_strs[0].starts_with('@'));
        assert_eq!(edge_strs[1], "");
        assert_eq!(edge_strs[2], "line1\nline2");
        assert_eq!(edge_strs[3], "cr\rval");
        assert!(edge_strs[4].starts_with('@'));
        assert_eq!(guard_edge._rsp_files.len(), 2);
        let er1 = std::fs::read_to_string(&edge_strs[0][1..]).unwrap();
        let er2 = std::fs::read_to_string(&edge_strs[4][1..]).unwrap();
        assert_eq!(er1, format!("src/lib.rs\n--extern\n{big_ext1}\n"));
        assert_eq!(er2, format!("--extern\n{big_ext2}\n"));
        drop(guard_edge);

        // 3. clippy-driver does NOT skip args[0] when args[0] starts with `-`/`@` or ends with `.rs`.
        for first in ["-L", "@foo.rsp", "src/lib.rs"] {
            let args_vec = vec![first.to_string(), big_ext1.clone()];
            let (eff, _g) =
                prepare_local_driver_args_with_threshold(clippy, &args_vec, 64).unwrap();
            let first_out = eff[0].to_string_lossy();
            if first == "@foo.rsp" {
                assert_eq!(first_out, "@foo.rsp");
            } else {
                assert!(
                    first_out.starts_with('@'),
                    "expected {first} to be spilled into @rsp, got {first_out}"
                );
            }
        }
    }
}
