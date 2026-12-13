use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::Context;

use crate::coordinator::validate::{
    SUPPORTED_REMOTE_C_LANGUAGES, SUPPORTED_REMOTE_C_TARGETS, clang_cpp_output_language,
};
use crate::path_leak::{PathLeakNeedles, scan_bytes_for_canonical_path_leaks};
use crate::proto::{CANONICAL_PREFIX, ClangToolchainInfo, ExecuteCRequest};
use crate::worker::bwrap::ClangCompileOutcome;
use crate::worker::safe_fs;
use crate::worker::toolchain::is_darwin_target;

pub const MIN_REMOTE_CLANG_MAJOR: u32 = 19;
pub const MAX_C_OBJECT_STDIO_BYTES: usize = 64 * 1024;

const PROBE_C_SOURCE: &[u8] = b"int shardc_probe(void) { return 0; }\n";
pub(crate) const DEFAULT_CLANG_NAMES: &[&str] = &["clang-21", "clang-20", "clang-19", "clang"];
pub(crate) const DEFAULT_CLANG_DIRS: &[&str] = &["/usr/bin", "/usr/local/bin"];

#[derive(Debug, Clone)]
pub struct DiscoveredClang {
    pub clang_bin: PathBuf,
    pub info: ClangToolchainInfo,
}

/// Parses major version and normalized first-line banner from `clang --version` output.
/// Rejects `"Apple clang"` / `"Apple LLVM"` banners and `major < MIN_REMOTE_CLANG_MAJOR` (returns `None`).
pub fn parse_clang_version(stdout: &str) -> Option<(u32, String, String)> {
    let first_line = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    let banner = first_line.split_whitespace().collect::<Vec<_>>().join(" ");
    let lower = banner.to_ascii_lowercase();
    if lower.contains("apple clang") || lower.contains("apple llvm") {
        return None;
    }

    let marker = "clang version ";
    let idx = lower.find(marker)?;
    let after = banner.get(idx + marker.len()..)?.trim_start();
    let token = after.split_whitespace().next()?;

    let mut end = 0usize;
    let bytes = token.as_bytes();
    while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
        end += 1;
    }
    let version_str = token[..end].trim_end_matches('.');
    if version_str.is_empty() || version_str.starts_with('.') || version_str.contains("..") {
        return None;
    }
    let major: u32 = version_str.split('.').next()?.parse().ok()?;
    if major < MIN_REMOTE_CLANG_MAJOR {
        return None;
    }

    Some((major, version_str.to_string(), banner))
}

/// Validates that `bytes` is a valid relocatable object file for `target_triple`:
/// - `aarch64-apple-darwin`: 64-bit LE Mach-O (`[0xcf, 0xfa, 0xed, 0xfe]`), `cputype == 0x0100_000c` (`CPU_TYPE_ARM64`), `filetype == 1` (`MH_OBJECT`).
/// - `x86_64-unknown-linux-gnu`: ELF64 LE (`bytes.len() >= 64`, `\x7fELF`, `EI_CLASS == 2`, `EI_DATA == 1`), `e_type == 1` (`ET_REL`), `e_machine == 62` (`EM_X86_64`).
/// - `aarch64-unknown-linux-gnu`: ELF64 LE (`bytes.len() >= 64`, `\x7fELF`, `EI_CLASS == 2`, `EI_DATA == 1`), `e_type == 1` (`ET_REL`), `e_machine == 183` (`EM_AARCH64`).
pub fn is_valid_object_for_target(bytes: &[u8], target_triple: &str) -> bool {
    match target_triple {
        "aarch64-apple-darwin" => {
            if bytes.len() < 32 || bytes[0..4] != [0xcf, 0xfa, 0xed, 0xfe] {
                return false;
            }
            let cputype = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
            let filetype = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
            cputype == 0x0100_000c && filetype == 1
        }
        "x86_64-unknown-linux-gnu" => is_valid_elf64_le_rel(bytes, 62),
        "aarch64-unknown-linux-gnu" => is_valid_elf64_le_rel(bytes, 183),
        _ => false,
    }
}

fn is_valid_elf64_le_rel(bytes: &[u8], expected_machine: u16) -> bool {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
        return false;
    }
    let e_type = u16::from_le_bytes(bytes[16..18].try_into().unwrap());
    let e_machine = u16::from_le_bytes(bytes[18..20].try_into().unwrap());
    e_type == 1 && e_machine == expected_machine
}

pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_executable_in_path(name: &Path) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn probe_clang_target_lang(
    clang_bin: &Path,
    probe_dir: &Path,
    target_triple: &str,
    language: &str,
) -> bool {
    let Some((cpp_lang, input_filename)) = clang_cpp_output_language(language) else {
        return false;
    };
    let in_path = probe_dir.join(input_filename);
    let out_path = probe_dir.join("probe.o");
    let _ = std::fs::remove_file(&out_path);
    if std::fs::write(&in_path, PROBE_C_SOURCE).is_err() {
        return false;
    }

    let status = std::process::Command::new(clang_bin)
        .args(["-x", cpp_lang])
        .arg(format!("--target={target_triple}"))
        .arg("-c")
        .arg(&in_path)
        .arg("-o")
        .arg(&out_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let Ok(status) = status else {
        return false;
    };
    if !status.success() {
        return false;
    }
    let Ok(bytes) = std::fs::read(&out_path) else {
        return false;
    };
    is_valid_object_for_target(&bytes, target_triple)
}

fn probe_clang_candidate(candidate: PathBuf) -> Option<DiscoveredClang> {
    if !is_executable_file(&candidate) {
        return None;
    }

    let ver_out = std::process::Command::new(&candidate)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !ver_out.status.success() {
        return None;
    }

    let stdout_str = String::from_utf8_lossy(&ver_out.stdout);
    let (_major, clang_version, version_banner) = parse_clang_version(&stdout_str)?;

    let probe_tmp = tempfile::Builder::new()
        .prefix("shardc-clang-probe-")
        .tempdir()
        .ok()?;

    let mut supported_targets = Vec::new();
    for &target in SUPPORTED_REMOTE_C_TARGETS {
        if probe_clang_target_lang(&candidate, probe_tmp.path(), target, "c") {
            supported_targets.push(target.to_string());
        }
    }
    if supported_targets.is_empty() {
        return None;
    }

    let mut supported_languages = Vec::new();
    for &lang in SUPPORTED_REMOTE_C_LANGUAGES {
        if lang == "c" {
            supported_languages.push(lang.to_string());
            continue;
        }
        let all_targets_ok = supported_targets
            .iter()
            .all(|target| probe_clang_target_lang(&candidate, probe_tmp.path(), target, lang));
        if all_targets_ok {
            supported_languages.push(lang.to_string());
        }
    }
    if supported_languages.is_empty() {
        return None;
    }

    Some(DiscoveredClang {
        clang_bin: candidate,
        info: ClangToolchainInfo {
            clang_version,
            version_banner,
            supported_targets,
            supported_languages,
        },
    })
}

/// Probes `explicit_path` (if `Some`) or candidate binaries (`clang-21`, `clang-20`,
/// `clang-19`, `clang` on `/usr/bin` & `/usr/local/bin`), verifies upstream LLVM major >= 19
/// (rejecting Apple clang banners), and verifies the full `supported_targets x supported_languages`
/// Cartesian product: first probes `(target, "c")` for each candidate in `SUPPORTED_REMOTE_C_TARGETS`
/// by compiling `"int shardc_probe(void) { return 0; }\n"` with `-c` to a temp file and checking
/// `is_valid_object_for_target`, then includes each `lang` in `SUPPORTED_REMOTE_C_LANGUAGES` into
/// `supported_languages` only if it succeeds for **all** discovered `supported_targets`
/// (returning `None` if either list is empty).
pub fn discover_clang(explicit_path: Option<&Path>) -> Option<DiscoveredClang> {
    if let Some(path) = explicit_path {
        if path.as_os_str().is_empty() {
            return None;
        }
        let resolved = if path.components().count() == 1 && !path.is_absolute() {
            find_executable_in_path(path)?
        } else {
            path.to_path_buf()
        };
        let resolved = if resolved.is_absolute() {
            crate::client::classify::lexical_normalize(&resolved)
        } else {
            let cwd = std::env::current_dir().ok()?;
            crate::client::classify::lexical_normalize(&cwd.join(&resolved))
        };
        return probe_clang_candidate(resolved);
    }

    let mut seen_canonical = HashSet::new();
    for &name in DEFAULT_CLANG_NAMES {
        for &dir in DEFAULT_CLANG_DIRS {
            let candidate = Path::new(dir).join(name);
            if !is_executable_file(&candidate) {
                continue;
            }
            let canon = std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
            if !seen_canonical.insert(canon) {
                continue;
            }
            if let Some(discovered) = probe_clang_candidate(candidate) {
                return Some(discovered);
            }
        }
    }

    None
}

/// Builds the exact `clang` argv for compiling `input_path` to `output_path`.
pub fn build_remote_clang_args(
    req: &ExecuteCRequest,
    input_path: &Path,
    output_path: &Path,
) -> anyhow::Result<Vec<String>> {
    let (cpp_output_lang, _default_input_name) = clang_cpp_output_language(&req.language)
        .ok_or_else(|| anyhow::anyhow!("unsupported remote C language: {:?}", req.language))?;

    let mut args = Vec::with_capacity(9 + req.compile_flags.len());
    args.push("-x".to_string());
    args.push(cpp_output_lang.to_string());
    args.push(format!("--target={}", req.target_triple));

    if is_darwin_target(&req.target_triple) && !req.deployment_target.is_empty() {
        args.push(format!("-mmacosx-version-min={}", req.deployment_target));
    }

    if let Some(input_dir) = input_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        args.push(format!("-ffile-prefix-map={}=.", input_dir.display()));
    }

    args.push("-fdebug-compilation-dir=.".to_string());
    args.extend(req.compile_flags.iter().cloned());
    args.push("-c".to_string());
    args.push(input_path.display().to_string());
    args.push("-o".to_string());
    args.push(output_path.display().to_string());

    Ok(args)
}

async fn recv_cancel(rx: &mut Option<tokio::sync::oneshot::Receiver<()>>) {
    let Some(inner) = rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    if inner.await.is_err() {
        *rx = None;
        std::future::pending::<()>().await;
    }
}

pub(crate) fn spawn_bounded_pipe_reader<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    pipe: Option<R>,
    cap: usize,
) -> tokio::task::JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt as _;
        let Some(mut reader) = pipe else {
            return Vec::new();
        };
        let mut kept = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let rem = cap.saturating_sub(kept.len());
                    if rem > 0 {
                        kept.extend_from_slice(&buf[..n.min(rem)]);
                    }
                }
            }
        }
        kept
    })
}

struct DirectProcessGroupGuard {
    pgid: Option<i32>,
    stdout_abort: Option<tokio::task::AbortHandle>,
    stderr_abort: Option<tokio::task::AbortHandle>,
}

impl DirectProcessGroupGuard {
    fn disarm(&mut self) {
        self.pgid = None;
    }
}

impl Drop for DirectProcessGroupGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take()
            && pgid > 0
        {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        if let Some(abort) = self.stdout_abort.take() {
            abort.abort();
        }
        if let Some(abort) = self.stderr_abort.take() {
            abort.abort();
        }
    }
}

async fn kill_direct_child_and_reap(
    child: &mut tokio::process::Child,
    pgid: Option<i32>,
    guard: &mut DirectProcessGroupGuard,
) {
    #[cfg(unix)]
    if let Some(pgid) = pgid
        && pgid > 0
    {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = pgid;

    let _ = child.start_kill();
    if tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .is_ok_and(|r| r.is_ok())
    {
        guard.disarm();
    }
    if let Some(abort) = guard.stdout_abort.take() {
        abort.abort();
    }
    if let Some(abort) = guard.stderr_abort.take() {
        abort.abort();
    }
}

fn cleanup_temp_dir(dir: tempfile::TempDir) {
    let path = dir.keep();
    crate::worker::sandbox::make_dirs_writable(&path);
    for attempt in 0..5 {
        match std::fs::remove_dir_all(&path) {
            Ok(()) => return,
            Err(e) if e.kind() == ErrorKind::NotFound => return,
            Err(e)
                if (e.raw_os_error() == Some(libc::ENOTEMPTY)
                    || e.kind() == ErrorKind::DirectoryNotEmpty)
                    && attempt < 4 =>
            {
                crate::worker::sandbox::make_dirs_writable(&path);
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return,
        }
    }
}

struct DirectTempDirGuard(Option<tempfile::TempDir>);

impl Drop for DirectTempDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || cleanup_temp_dir(dir));
            } else {
                cleanup_temp_dir(dir);
            }
        }
    }
}

pub(crate) fn path_leak_needles_for_direct(root: &Path) -> PathLeakNeedles {
    let mut src_needles = vec![CANONICAL_PREFIX.as_bytes().to_vec()];
    let mut push_root = |p: &Path| {
        let s = p.to_string_lossy();
        let trimmed = s.trim_end_matches('/');
        if !trimmed.is_empty() {
            let bytes = trimmed.as_bytes().to_vec();
            if !src_needles.contains(&bytes) {
                src_needles.push(bytes);
            }
        }
    };
    push_root(root);
    if let Ok(canon) = std::fs::canonicalize(root) {
        push_root(&canon);
    }
    PathLeakNeedles {
        src_needles,
        out_needles: Vec::new(),
    }
}

/// Non-namespaced `clang` compilation for `WorkerSandboxMode::None` (tests / legacy LAN).
pub async fn run_direct_clang_compile(
    clang_bin: &Path,
    req: &ExecuteCRequest,
    preprocessed_bytes: &[u8],
    timeout: Duration,
    max_object_bytes: u64,
    mut cancel_rx: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<ClangCompileOutcome> {
    anyhow::ensure!(
        !preprocessed_bytes.is_empty(),
        "preprocessed C input is empty"
    );
    let (_cpp_lang, input_filename) = clang_cpp_output_language(&req.language)
        .ok_or_else(|| anyhow::anyhow!("unsupported remote C language: {:?}", req.language))?;

    let bytes_owned = preprocessed_bytes.to_vec();
    let input_filename_owned = input_filename.to_string();
    let (dir_guard, root_dir, in_path, out_dir, out_path) =
        tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let work_dir = tempfile::Builder::new()
                .prefix("shardc-c-direct-")
                .tempdir()
                .context("failed creating ephemeral direct clang tempdir")?;
            let guard = DirectTempDirGuard(Some(work_dir));
            let root = guard
                .0
                .as_ref()
                .expect("guard holds TempDir")
                .path()
                .to_path_buf();
            let in_dir = root.join("in");
            let out_dir = root.join("out");
            std::fs::create_dir_all(&in_dir)
                .with_context(|| format!("failed creating {}", in_dir.display()))?;
            std::fs::create_dir_all(&out_dir)
                .with_context(|| format!("failed creating {}", out_dir.display()))?;
            let in_path = in_dir.join(&input_filename_owned);
            std::fs::write(&in_path, &bytes_owned)
                .with_context(|| format!("failed writing {}", in_path.display()))?;
            let out_path = out_dir.join("output.o");
            Ok((guard, root, in_path, out_dir, out_path))
        })
        .await
        .context("direct clang setup task panicked")??;

    let args = build_remote_clang_args(req, &in_path, &out_path)?;

    let mut cmd = tokio::process::Command::new(clang_bin);
    cmd.args(&args)
        .current_dir(&out_dir)
        .env_clear()
        .env("TMPDIR", &root_dir)
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);

    let mut cancel_rx = match cancel_rx.try_recv() {
        Ok(()) => anyhow::bail!("remote clang compile cancelled"),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty) => Some(cancel_rx),
        Err(tokio::sync::oneshot::error::TryRecvError::Closed) => None,
    };

    let started = Instant::now();
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn clang at {}", clang_bin.display()))?;
    let pgid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .filter(|&id| id > 0);
    let mut kill_guard = DirectProcessGroupGuard {
        pgid,
        stdout_abort: None,
        stderr_abort: None,
    };

    let stdout_task = spawn_bounded_pipe_reader(child.stdout.take(), MAX_C_OBJECT_STDIO_BYTES);
    let stderr_task = spawn_bounded_pipe_reader(child.stderr.take(), MAX_C_OBJECT_STDIO_BYTES);
    kill_guard.stdout_abort = Some(stdout_task.abort_handle());
    kill_guard.stderr_abort = Some(stderr_task.abort_handle());

    let status = tokio::select! {
        biased;
        _ = recv_cancel(&mut cancel_rx) => {
            kill_direct_child_and_reap(&mut child, pgid, &mut kill_guard).await;
            anyhow::bail!("direct clang compile cancelled");
        }
        wait_res = tokio::time::timeout(timeout, child.wait()) => {
            match wait_res {
                Ok(Ok(status)) => {
                    kill_guard.disarm();
                    status
                }
                Ok(Err(err)) => {
                    return Err(err).context("failed waiting for direct clang compile");
                }
                Err(_elapsed) => {
                    kill_direct_child_and_reap(&mut child, pgid, &mut kill_guard).await;
                    anyhow::bail!("direct clang compile timed out after {timeout:?}");
                }
            }
        }
    };

    let stdout_bytes = stdout_task.await.unwrap_or_default();
    let stderr_bytes = stderr_task.await.unwrap_or_default();
    kill_guard.stdout_abort = None;
    kill_guard.stderr_abort = None;

    if status.code().is_none() {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            let detail = match status.signal() {
                Some(sig) => format!("signal {sig}"),
                None => format!("status {status}"),
            };
            anyhow::bail!(
                "direct clang compile terminated by {detail}: {}",
                String::from_utf8_lossy(&stderr_bytes).trim()
            );
        }
        #[cfg(not(unix))]
        anyhow::bail!(
            "direct clang compile terminated without exit code ({status}): {}",
            String::from_utf8_lossy(&stderr_bytes).trim()
        );
    }

    let exit_code = status.code().unwrap_or(-1);
    let duration_ms = started.elapsed().as_millis() as u64;
    if exit_code != 0 {
        return Ok(ClangCompileOutcome {
            exit_code,
            stdout: stdout_bytes,
            stderr: stderr_bytes,
            object_bytes: None,
            embeds_canonical_path: false,
            duration_ms,
        });
    }

    let target_triple = req.target_triple.clone();
    let (obj_bytes, embeds_canonical_path) =
        tokio::task::spawn_blocking(move || -> anyhow::Result<(Vec<u8>, bool)> {
            let _keep_dir_alive = dir_guard;
            let mut file = safe_fs::open_confined_regular_file(&out_dir, Path::new("output.o"))
                .with_context(|| {
                    format!(
                        "direct clang did not produce confined regular output.o in {}",
                        out_dir.display()
                    )
                })?;
            let max_len = usize::try_from(max_object_bytes).unwrap_or(usize::MAX);
            let obj_bytes = safe_fs::read_opened_file_bounded(&mut file, max_len)
                .context("failed reading bounded direct clang output.o")?;
            anyhow::ensure!(
                is_valid_object_for_target(&obj_bytes, &target_triple),
                "direct clang output.o is not a valid object file for target {target_triple} ({} bytes)",
                obj_bytes.len()
            );
            let needles = path_leak_needles_for_direct(&root_dir);
            let leaks = scan_bytes_for_canonical_path_leaks(&obj_bytes, &needles);
            Ok((obj_bytes, leaks.any()))
        })
        .await
        .context("direct clang output read task panicked")??;

    Ok(ClangCompileOutcome {
        exit_code: 0,
        stdout: stdout_bytes,
        stderr: stderr_bytes,
        object_bytes: Some(obj_bytes),
        embeds_canonical_path,
        duration_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES;
    use crate::proto::PROTOCOL_VERSION;

    #[test]
    fn parse_clang_version_handles_ubuntu_debian_and_apple_banners_and_enforces_min_19() {
        assert_eq!(
            parse_clang_version(
                "Debian clang version 19.1.7 (1)\nTarget: x86_64-pc-linux-gnu\nThread model: posix\n"
            ),
            Some((
                19,
                "19.1.7".to_string(),
                "Debian clang version 19.1.7 (1)".to_string(),
            ))
        );
        assert_eq!(
            parse_clang_version(
                "  Ubuntu   clang version 20.1.2-0ubuntu1~24.04.1 (tags/RELEASE_201/final)\n"
            ),
            Some((
                20,
                "20.1.2".to_string(),
                "Ubuntu clang version 20.1.2-0ubuntu1~24.04.1 (tags/RELEASE_201/final)".to_string(),
            ))
        );
        assert_eq!(
            parse_clang_version("clang version 21.1.8\n"),
            Some((21, "21.1.8".to_string(), "clang version 21.1.8".to_string()))
        );
        assert_eq!(
            parse_clang_version("clang version 18.1.8 (https://github.com/llvm/llvm-project)"),
            None
        );
        assert_eq!(
            parse_clang_version("Apple clang version 16.0.0 (clang-1600.0.26.4)\n"),
            None
        );
        assert_eq!(
            parse_clang_version("Apple clang version 19.0.0 (clang-1900.0.0.1)\n"),
            None
        );
        assert_eq!(
            parse_clang_version("Apple LLVM version 19.0.0 (clang-1900.0.0.1)\n"),
            None
        );
        assert_eq!(parse_clang_version("gcc (Debian 12.2.0-14) 12.2.0\n"), None);
    }

    #[test]
    fn is_valid_object_for_target_verifies_macho64_arm64_and_elf_et_rel_and_rejects_fat_or_wrong_arch() {
        // Valid arm64 Mach-O MH_OBJECT
        let mut macho_arm64 = vec![0u8; 32];
        macho_arm64[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        macho_arm64[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        macho_arm64[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert!(is_valid_object_for_target(
            &macho_arm64,
            "aarch64-apple-darwin"
        ));
        assert!(!is_valid_object_for_target(
            &macho_arm64,
            "x86_64-unknown-linux-gnu"
        ));

        // Fat Mach-O rejected
        let mut fat = vec![0u8; 64];
        fat[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        assert!(!is_valid_object_for_target(&fat, "aarch64-apple-darwin"));

        // x86_64 Mach-O rejected for aarch64-apple-darwin
        let mut macho_x86 = macho_arm64.clone();
        macho_x86[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
        assert!(!is_valid_object_for_target(
            &macho_x86,
            "aarch64-apple-darwin"
        ));

        // MH_EXECUTE rejected
        let mut macho_exe = macho_arm64.clone();
        macho_exe[12..16].copy_from_slice(&2u32.to_le_bytes());
        assert!(!is_valid_object_for_target(
            &macho_exe,
            "aarch64-apple-darwin"
        ));

        // Valid ELF64 LE ET_REL x86_64
        let mut elf_x86 = vec![0u8; 64];
        elf_x86[0..4].copy_from_slice(b"\x7fELF");
        elf_x86[4] = 2;
        elf_x86[5] = 1;
        elf_x86[16..18].copy_from_slice(&1u16.to_le_bytes());
        elf_x86[18..20].copy_from_slice(&62u16.to_le_bytes());
        assert!(is_valid_object_for_target(
            &elf_x86,
            "x86_64-unknown-linux-gnu"
        ));
        assert!(!is_valid_object_for_target(
            &elf_x86,
            "aarch64-unknown-linux-gnu"
        ));
        assert!(!is_valid_object_for_target(
            &elf_x86,
            "aarch64-apple-darwin"
        ));

        // Valid ELF64 LE ET_REL aarch64
        let mut elf_arm64 = elf_x86.clone();
        elf_arm64[18..20].copy_from_slice(&183u16.to_le_bytes());
        assert!(is_valid_object_for_target(
            &elf_arm64,
            "aarch64-unknown-linux-gnu"
        ));
        assert!(!is_valid_object_for_target(
            &elf_arm64,
            "x86_64-unknown-linux-gnu"
        ));

        // ELF ET_EXEC rejected
        let mut elf_exec = elf_x86.clone();
        elf_exec[16..18].copy_from_slice(&2u16.to_le_bytes());
        assert!(!is_valid_object_for_target(
            &elf_exec,
            "x86_64-unknown-linux-gnu"
        ));
    }

    #[test]
    fn build_remote_clang_args_uses_cpp_output_for_c_and_deployment_target_for_darwin() {
        let darwin_req = ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: "aarch64-apple-darwin".to_string(),
            deployment_target: "14.0".to_string(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string(), "-fPIC".to_string()],
            preprocessed_digest: "a".repeat(64),
            preprocessed_size_bytes: 16,
            inline_preprocessed: None,
            output_rel_path: "sqlite3.o".to_string(),
            no_cache: false,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
        };
        let args = build_remote_clang_args(
            &darwin_req,
            Path::new("/__shardc__/in/input.i"),
            Path::new("/__shardc__/emit/output.o"),
        )
        .unwrap();
        assert_eq!(
            args,
            vec![
                "-x",
                "cpp-output",
                "--target=aarch64-apple-darwin",
                "-mmacosx-version-min=14.0",
                "-ffile-prefix-map=/__shardc__/in=.",
                "-fdebug-compilation-dir=.",
                "-O2",
                "-fPIC",
                "-c",
                "/__shardc__/in/input.i",
                "-o",
                "/__shardc__/emit/output.o",
            ]
        );

        let linux_req = ExecuteCRequest {
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            deployment_target: String::new(),
            language: "objective-c++".to_string(),
            ..darwin_req
        };
        let linux_args = build_remote_clang_args(
            &linux_req,
            Path::new("/tmp/work/in/input.mii"),
            Path::new("/tmp/work/out/output.o"),
        )
        .unwrap();
        assert_eq!(
            linux_args,
            vec![
                "-x",
                "objective-c++-cpp-output",
                "--target=x86_64-unknown-linux-gnu",
                "-ffile-prefix-map=/tmp/work/in=.",
                "-fdebug-compilation-dir=.",
                "-O2",
                "-fPIC",
                "-c",
                "/tmp/work/in/input.mii",
                "-o",
                "/tmp/work/out/output.o",
            ]
        );
    }

    #[tokio::test]
    async fn direct_clang_compile_produces_valid_arm64_macho_and_detects_canonical_path_leak() {
        let clang = match discover_clang(None) {
            Some(c) => c,
            None if !cfg!(target_os = "linux") => {
                eprintln!(
                    "skipping direct_clang_compile_produces_valid_arm64_macho_and_detects_canonical_path_leak: no LLVM 19+ clang on non-Linux host"
                );
                return;
            }
            None => panic!("host must have LLVM 19+ clang installed for worker::clang tests"),
        };
        assert!(
            clang
                .info
                .supported_targets
                .iter()
                .any(|t| t == "aarch64-apple-darwin"),
            "discovered clang must support aarch64-apple-darwin: {:?}",
            clang.info
        );

        // 1. Clean arm64 Mach-O C compile without path leaks.
        let clean_src = b"# 1 \"src/demo.c\"\nint add_vals(int a, int b) { return a + b; }\n";
        let clean_req = ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: "aarch64-apple-darwin".to_string(),
            deployment_target: "14.0".to_string(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: blake3::hash(clean_src).to_hex().to_string(),
            preprocessed_size_bytes: clean_src.len() as u64,
            inline_preprocessed: None,
            output_rel_path: "demo.o".to_string(),
            no_cache: false,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
        };
        let (_tx1, rx1) = tokio::sync::oneshot::channel();
        let clean_outcome = run_direct_clang_compile(
            &clang.clang_bin,
            &clean_req,
            clean_src,
            Duration::from_secs(30),
            MAX_REMOTE_C_OBJECT_BYTES,
            rx1,
        )
        .await
        .expect("clean direct clang compile should succeed");
        assert_eq!(clean_outcome.exit_code, 0);
        assert!(!clean_outcome.embeds_canonical_path);
        let clean_obj = clean_outcome
            .object_bytes
            .expect("clean compile must produce object bytes");
        assert!(is_valid_object_for_target(
            &clean_obj,
            "aarch64-apple-darwin"
        ));

        // 2. Canonical path leak inside Mach-O __TEXT,__cstring is detected.
        let leak_src =
            b"const char *leaked_path(void) { return \"/__shardc__/src/secret.c\"; }\n";
        let leak_req = ExecuteCRequest {
            preprocessed_digest: blake3::hash(leak_src).to_hex().to_string(),
            preprocessed_size_bytes: leak_src.len() as u64,
            ..clean_req
        };
        let (_tx2, rx2) = tokio::sync::oneshot::channel();
        let leak_outcome = run_direct_clang_compile(
            &clang.clang_bin,
            &leak_req,
            leak_src,
            Duration::from_secs(30),
            MAX_REMOTE_C_OBJECT_BYTES,
            rx2,
        )
        .await
        .expect("leak direct clang compile should succeed");
        assert_eq!(leak_outcome.exit_code, 0);
        assert!(
            leak_outcome.embeds_canonical_path,
            "expected Mach-O canonical path leak to be flagged"
        );
        let leak_obj = leak_outcome
            .object_bytes
            .expect("leak compile must produce object bytes");
        assert!(is_valid_object_for_target(
            &leak_obj,
            "aarch64-apple-darwin"
        ));
    }
}
