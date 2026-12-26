use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::Context;

use crate::proto::{GlibcVersion, ToolchainInfo};

pub fn is_nightly_release(rustc_release: &str) -> bool {
    rustc_release.contains("-nightly")
}

pub fn is_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.bytes().any(|b| b < 0x20)
}

pub(crate) fn build_scalar_probe_table() -> Vec<u32> {
    const LEN: usize = 65_536;
    let mut table: Vec<u32> = (0..LEN as u32).collect();
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    for i in (1..LEN).rev() {
        rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let j = (z as usize) % i;
        table.swap(i, j);
    }
    table
}

#[inline(never)]
pub(crate) fn run_scalar_compiler_probe(table: &[u32]) -> u64 {
    const STEPS: usize = 200_000;
    let table: &[u32; 65_536] = table.try_into().expect("probe table must be 65536 entries");

    let mut regs: [u64; 16] = [
        0x9E37_79B9_7F4A_7C15,
        0xBF58_476D_1CE4_E5B9,
        0x94D0_49BB_1331_11EB,
        0x243F_6A88_85A3_08D3,
        0x1319_8A2E_0370_7344,
        0xA409_3822_299F_31D0,
        0x082E_FA98_EC4E_6C89,
        0x4528_21E6_38D0_1377,
        0xBE54_66CF_34E9_0C6C,
        0xC0AC_29B7_C97C_50DD,
        0x3F84_D5B5_B547_0917,
        0x9216_D5D9_8979_FB1B,
        0xD131_0BA6_98DF_B5AC,
        0x2FFD_72DB_D01A_DFB7,
        0xB8E1_AFED_6A26_7E96,
        0xBA7C_9045_F12C_7F99,
    ];
    let mut state: u64 = 0x517C_C1B7_2722_0A95;
    let mut idx: u32 = 0;

    for _ in 0..STEPS {
        idx = table[(idx as usize) & 0xFFFF];
        let x = u64::from(idx);
        let r_dst = (idx & 15) as usize;
        let r_src = ((state >> 4) & 15) as usize;
        let src = regs[r_src];
        let mut dst = regs[r_dst];
        match (state ^ x) & 7 {
            0 => {
                state = state.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(src);
                dst = dst.wrapping_add(state);
            }
            1 => {
                state = state.rotate_left(((x & 31) as u32) | 1) ^ src;
                dst ^= state.rotate_right(7);
            }
            2 => {
                if (state & 1) == 0 {
                    state = state.wrapping_add(x ^ src);
                } else {
                    state = state.wrapping_sub(x.wrapping_add(dst));
                }
            }
            3 => {
                let tmp = dst;
                dst = src.wrapping_mul(x | 1);
                state ^= tmp;
            }
            4 => {
                dst = dst.wrapping_add(x ^ src).rotate_left(13);
                state = state.wrapping_add(dst);
            }
            5 => {
                if ((src ^ x) & 0x3F) > 24 {
                    state = state.wrapping_mul(3).wrapping_add(src);
                } else {
                    state = (state >> 1) ^ dst;
                }
            }
            6 => {
                dst = (dst ^ src).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                state ^= dst >> 17;
            }
            _ => {
                dst = src.rotate_left(19).wrapping_sub(x);
                state = state.wrapping_add(dst);
            }
        }
        regs[r_dst] = dst;
    }

    state ^ regs[(idx & 15) as usize] ^ u64::from(idx)
}

fn measure_single_thread_cpu_speed_score(table: &[u32], iterations: usize) -> f64 {
    std::hint::black_box(run_scalar_compiler_probe(std::hint::black_box(table)));

    let mut min_elapsed = Duration::MAX;
    for _ in 0..iterations.max(1) {
        let start = Instant::now();
        let out = run_scalar_compiler_probe(std::hint::black_box(table));
        std::hint::black_box(out);
        let elapsed = start.elapsed();
        if elapsed < min_elapsed {
            min_elapsed = elapsed;
        }
    }

    let elapsed_secs = min_elapsed.as_secs_f64();
    if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
        return 1.0;
    }
    let score = 0.010 / elapsed_secs;
    if !score.is_finite() {
        return 1.0;
    }
    score.clamp(0.2, 20.0)
}

#[cfg(target_os = "linux")]
fn allowed_cpus() -> Vec<usize> {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) != 0 {
            return Vec::new();
        }
        let mut cpus = Vec::new();
        for cpu in 0..libc::CPU_SETSIZE as usize {
            if libc::CPU_ISSET(cpu, &set) {
                cpus.push(cpu);
            }
        }
        cpus
    }
}

pub fn measure_cpu_speed_score() -> f64 {
    const PROBE_ITERATIONS: usize = 3;

    let table = Arc::new(build_scalar_probe_table());

    #[cfg(target_os = "linux")]
    {
        const MAX_CPU_PROBES: usize = 10;
        static PROBE_CPU_OFFSET: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        let cpus = allowed_cpus();
        if cpus.len() > 1 {
            let probe_count = cpus.len().min(MAX_CPU_PROBES);
            let start_offset = PROBE_CPU_OFFSET
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(std::process::id() as usize);
            let mut best: Option<f64> = None;
            for step in 0..probe_count {
                let i = (step + start_offset) % probe_count;
                let cpu = cpus[i * cpus.len() / probe_count];
                let table_c = Arc::clone(&table);
                if let Ok(handle) = std::thread::Builder::new()
                    .name("cpu-speed-probe".to_string())
                    .spawn(move || {
                        unsafe {
                            let mut set: libc::cpu_set_t = std::mem::zeroed();
                            libc::CPU_ZERO(&mut set);
                            libc::CPU_SET(cpu, &mut set);
                            let _ = libc::sched_setaffinity(
                                0,
                                std::mem::size_of::<libc::cpu_set_t>(),
                                &set,
                            );
                        }
                        measure_single_thread_cpu_speed_score(&table_c, PROBE_ITERATIONS)
                    })
                    && let Ok(score) = handle.join()
                    && score.is_finite()
                {
                    best = Some(best.map_or(score, |prev| prev.max(score)));
                }
            }
            if let Some(score) = best {
                return score;
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let ncpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        if ncpus > 1 {
            let probe_count = ncpus.min(4);
            let mut best: Option<f64> = None;
            for _ in 0..probe_count {
                let table_c = Arc::clone(&table);
                if let Ok(handle) = std::thread::Builder::new()
                    .name("cpu-speed-probe".to_string())
                    .spawn(move || measure_single_thread_cpu_speed_score(&table_c, PROBE_ITERATIONS))
                    && let Ok(score) = handle.join()
                    && score.is_finite()
                {
                    best = Some(best.map_or(score, |prev| prev.max(score)));
                }
            }
            if let Some(score) = best {
                return score;
            }
        }
    }

    measure_single_thread_cpu_speed_score(&table, 5)
}

/// Returns `true` iff `target_triple` targets Apple macOS Darwin (`*-apple-darwin`).
pub fn is_darwin_target(target_triple: &str) -> bool {
    target_triple.ends_with("-apple-darwin")
}

/// Returns `true` iff `target_triple` is a self-contained WebAssembly target (`wasm32-unknown-unknown`).
pub fn is_self_contained_wasm_target(target_triple: &str) -> bool {
    target_triple == "wasm32-unknown-unknown"
}

/// Returns `true` iff `target_triple` is a Windows MSVC target (e.g. `x86_64-pc-windows-msvc`).
pub fn is_windows_msvc_target(target_triple: &str) -> bool {
    target_triple.ends_with("-windows-msvc")
}

/// Returns the default target triple for native hosts where Cargo omits `--target` and
/// target-specific classification rules apply (macOS arm64, Windows x86_64 MSVC).
pub fn native_host_default_target_triple() -> Option<&'static str> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("aarch64-apple-darwin")
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("x86_64-pc-windows-msvc")
    } else {
        None
    }
}

/// Returns `true` iff `path`'s basename (after stripping `.exe` case-insensitively)
/// matches `expected` ASCII case-insensitively.
pub fn driver_basename_matches(path: &Path, expected: &str) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| crate::platform::strip_exe_suffix(n).eq_ignore_ascii_case(expected))
}

/// Returns the ordered expected candidate filenames for `-l static[+verbatim]=<name>` on `target_triple`.
/// Returns an empty Vec if `name` fails `is_safe_filename`.
pub fn static_lib_candidate_filenames(
    name: &str,
    is_verbatim: bool,
    target_triple: &str,
) -> Vec<String> {
    if !is_safe_filename(name) {
        return Vec::new();
    }
    if is_verbatim {
        return vec![name.to_string()];
    }
    if is_windows_msvc_target(target_triple) {
        let primary = if name.len() >= 4
            && name.as_bytes()[name.len() - 4..].eq_ignore_ascii_case(b".lib")
        {
            name.to_string()
        } else {
            format!("{name}.lib")
        };
        vec![primary, format!("lib{name}.a")]
    } else {
        vec![format!("lib{name}.a")]
    }
}

/// Resolves a `-l static[+verbatim]=<name>` library inside `dir` for `target_triple`.
/// Checks candidates in precedence order (`static_lib_candidate_filenames`):
/// - On Linux (case-sensitive): fast `dir.join(&cand).is_file()` returns `Some(cand)`, plus
///   deterministic ASCII case-insensitive `read_dir` scan when `windows-msvc`.
/// - On non-Linux (including case-insensitive Windows NTFS and macOS APFS): scans `read_dir(dir)`
///   once and matches exact-case first, then ASCII case-insensitive when `windows-msvc`, falling
///   back to `dir.join(&cand).is_file()` only when `read_dir` fails with `PermissionDenied`.
pub fn find_static_lib_in_dir(
    dir: &Path,
    name: &str,
    is_verbatim: bool,
    target_triple: &str,
) -> Option<String> {
    let candidates = static_lib_candidate_filenames(name, is_verbatim, target_triple);
    let allow_ci = is_windows_msvc_target(target_triple);
    #[cfg(not(target_os = "linux"))]
    {
        match std::fs::read_dir(dir) {
            Ok(rd) => {
                let mut entries: Vec<(String, std::path::PathBuf)> = rd
                    .flatten()
                    .filter_map(|e| {
                        let fname = e.file_name().to_str()?.to_string();
                        Some((fname, e.path()))
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for cand in &candidates {
                    if let Some((fname, _)) = entries
                        .iter()
                        .find(|(fname, path)| fname == cand && path.is_file())
                    {
                        return Some(fname.clone());
                    }
                    if allow_ci
                        && let Some((fname, _)) = entries
                            .iter()
                            .find(|(fname, path)| fname.eq_ignore_ascii_case(cand) && path.is_file())
                    {
                        return Some(fname.clone());
                    }
                }
                return None;
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(_) => return None,
        }
        for cand in candidates {
            if dir.join(&cand).is_file() {
                return Some(cand);
            }
        }
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        for cand in candidates {
            if dir.join(&cand).is_file() {
                return Some(cand);
            }
            if allow_ci && let Ok(rd) = std::fs::read_dir(dir) {
                let mut matches: Vec<String> = rd
                    .flatten()
                    .filter_map(|e| {
                        let fname = e.file_name().to_str()?.to_string();
                        (fname.eq_ignore_ascii_case(&cand) && e.path().is_file()).then_some(fname)
                    })
                    .collect();
                matches.sort();
                if let Some(first) = matches.into_iter().next() {
                    return Some(first);
                }
            }
        }
        None
    }
}

pub(crate) const DEFAULT_DARWIN_DSYMUTIL_NAMES: &[&str] = &[
    "dsymutil",
    "llvm-dsymutil",
    "dsymutil-23",
    "dsymutil-22",
    "dsymutil-21",
    "dsymutil-20",
    "dsymutil-19",
];
pub(crate) const DEFAULT_DARWIN_LLVM_AR_NAMES: &[&str] = &[
    "llvm-ar",
    "llvm-ar-23",
    "llvm-ar-22",
    "llvm-ar-21",
    "llvm-ar-20",
    "llvm-ar-19",
];
pub(crate) const DEFAULT_LLVM_TOOL_DIRS: &[&str] = &["/usr/bin", "/usr/local/bin"];

pub(crate) fn is_executable_tool_file(path: &Path) -> bool {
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

fn find_tool_in_path(name: &Path) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(name);
        if is_executable_tool_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn verify_tool_version_within_5s(bin: &Path) -> bool {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let Ok(mut child) = Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn spawn_bounded_pipe_reader<R: std::io::Read + Send + 'static>(
    mut reader: R,
) -> std::thread::JoinHandle<Vec<u8>> {
    const MAX_CAPTURE_BYTES: usize = 256 * 1024;
    std::thread::spawn(move || {
        let mut captured = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if captured.len() < MAX_CAPTURE_BYTES {
                        let take = n.min(MAX_CAPTURE_BYTES - captured.len());
                        captured.extend_from_slice(&buf[..take]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        captured
    })
}

fn run_lld_help_probe_within_5s(
    bin: &Path,
    args: &[&str],
    predicate: impl Fn(&[u8]) -> bool,
) -> bool {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    if !is_executable_tool_file(bin) {
        return false;
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut child = loop {
        match Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => break child,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return false,
        }
    };

    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    };
    let stdout_handle = spawn_bounded_pipe_reader(stdout);
    let stderr_handle = spawn_bounded_pipe_reader(stderr);

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return false;
                }
                let stdout_bytes = stdout_handle.join().unwrap_or_default();
                let stderr_bytes = stderr_handle.join().unwrap_or_default();
                return predicate(&stdout_bytes) || predicate(&stderr_bytes);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// Probes `bin` (`rust-lld -flavor link /help` or `lld-link /help`) within 5 seconds
/// to verify `/vfsoverlay` support.
pub fn verify_lld_link_supports_vfsoverlay_within_5s(bin: &Path) -> bool {
    let args: &[&str] = if driver_basename_matches(bin, "rust-lld") {
        &["-flavor", "link", "/help"]
    } else {
        &["/help"]
    };
    run_lld_help_probe_within_5s(bin, args, |bytes| {
        let lower = String::from_utf8_lossy(bytes).to_ascii_lowercase();
        lower.contains("/vfsoverlay") || lower.contains("-vfsoverlay")
    })
}

/// Returns `true` iff both `lld_bin` and `rustc_sysroot` canonicalize cleanly,
/// the canonical `lld_bin` resides inside the canonical `rustc_sysroot`, and it is a file.
pub fn is_lld_bin_inside_sysroot(lld_bin: &Path, rustc_sysroot: &Path) -> bool {
    let (Ok(canon_lld), Ok(canon_sysroot)) = (
        std::fs::canonicalize(lld_bin),
        std::fs::canonicalize(rustc_sysroot),
    ) else {
        return false;
    };
    canon_lld.starts_with(&canon_sysroot) && canon_lld.is_file()
}

/// Probes `bin` (`rust-lld -flavor gnu --help` or `ld.lld --help`) within 5 seconds
/// to verify `--thinlto-distributor` support.
pub fn verify_gnu_lld_supports_dtlto_within_5s(bin: &Path) -> bool {
    let args: &[&str] = if driver_basename_matches(bin, "rust-lld") {
        &["-flavor", "gnu", "--help"]
    } else {
        &["--help"]
    };
    run_lld_help_probe_within_5s(bin, args, |bytes| {
        String::from_utf8_lossy(bytes).contains("--thinlto-distributor")
    })
}

fn discover_llvm_tool(configured: Option<&Path>, candidate_names: &[&str]) -> Option<PathBuf> {
    if let Some(path) = configured {
        if path.as_os_str().is_empty() {
            return None;
        }
        let resolved = if path.components().count() == 1 && !path.is_absolute() {
            find_tool_in_path(path)?
        } else {
            path.to_path_buf()
        };
        if !is_executable_tool_file(&resolved) || !verify_tool_version_within_5s(&resolved) {
            return None;
        }
        return std::fs::canonicalize(&resolved).ok();
    }

    let mut seen_canonical = std::collections::HashSet::new();
    let path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();

    for &name in candidate_names {
        for dir in path_dirs
            .iter()
            .map(PathBuf::as_path)
            .chain(DEFAULT_LLVM_TOOL_DIRS.iter().map(Path::new))
        {
            let candidate = dir.join(name);
            if !is_executable_tool_file(&candidate) {
                continue;
            }
            let Ok(canon) = std::fs::canonicalize(&candidate) else {
                continue;
            };
            if !seen_canonical.insert(canon.clone()) {
                continue;
            }
            if verify_tool_version_within_5s(&canon) {
                return Some(canon);
            }
        }
    }

    None
}

/// Discovers a working `dsymutil` executable for Darwin `-C split-debuginfo=packed`.
/// Explicit-path fail-closed semantics (mirroring `discover_clang`):
/// - When `configured` is `Some(path)`, ONLY `path` is probed (no fallback to `PATH`/`/usr/bin`);
///   returns `None` if `path` does not exist or `<path> --version` fails.
/// - When `configured` is `None`, probes in order: `"dsymutil"`, `"llvm-dsymutil"`,
///   `"dsymutil-23"`, `"dsymutil-22"`, `"dsymutil-21"`, `"dsymutil-20"`, `"dsymutil-19"`
///   via `PATH`, `/usr/bin`, and `/usr/local/bin`.
///
/// Verifies `<bin> --version` exits 0 within 5s. Returns canonicalized `PathBuf`.
pub fn discover_darwin_dsymutil(configured: Option<&Path>) -> Option<PathBuf> {
    discover_llvm_tool(configured, DEFAULT_DARWIN_DSYMUTIL_NAMES)
}

/// Discovers a working `llvm-ar` executable supporting `--format=darwin` for Mach-O `.rlib` repacking.
/// Same explicit-path fail-closed semantics as `discover_darwin_dsymutil`:
/// - When `configured` is `Some(path)`, ONLY `path` is probed (no fallback).
/// - When `configured` is `None`, probes in order: `"llvm-ar"`, `"llvm-ar-23"`, `"llvm-ar-22"`,
///   `"llvm-ar-21"`, `"llvm-ar-20"`, `"llvm-ar-19"` via `PATH`, `/usr/bin`, and `/usr/local/bin`.
///
/// Verifies `<bin> --version` exits 0 within 5s. Returns canonicalized `PathBuf`.
pub fn discover_darwin_llvm_ar(configured: Option<&Path>) -> Option<PathBuf> {
    discover_llvm_tool(configured, DEFAULT_DARWIN_LLVM_AR_NAMES)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProbedLldBins {
    /// GNU/ELF-capable lld (`rust-lld`, `gcc-ld/ld.lld`, or `/usr/bin/ld.lld`).
    pub gnu_lld_bin: Option<PathBuf>,
    /// Darwin/Mach-O-capable lld (`rust-lld` or `/usr/bin/ld64.lld` / `/bin/ld64.lld`).
    pub darwin_lld_bin: Option<PathBuf>,
    /// MSVC/PE-COFF-capable lld (`rust-lld` or `/usr/bin/lld-link` / `/bin/lld-link`)
    /// verified to support `/vfsoverlay`.
    pub msvc_lld_bin: Option<PathBuf>,
    /// True iff `gnu_lld_bin` is bundled inside `<sysroot>/lib/rustlib/<host>/bin/` (never `/usr/bin/ld.lld`).
    pub supports_bundled_rust_lld: bool,
    /// True iff `supports_bundled_rust_lld` and the bundled GNU lld reports `--thinlto-distributor` in `--help`.
    pub supports_dtlto_distributor: bool,
}

#[derive(Debug, Clone)]
pub struct DiscoveredToolchain {
    pub info: ToolchainInfo,
    pub rustc_bin: PathBuf,
    pub clippy_bin: Option<PathBuf>,
    pub rustdoc_bin: Option<PathBuf>,
    pub cgu_plugin_path: Option<PathBuf>,
    pub lld_bin: Option<PathBuf>,
    pub darwin_lld_bin: Option<PathBuf>,
    pub msvc_lld_bin: Option<PathBuf>,
    pub llvm_lib_path: Option<PathBuf>,
    pub rustup_toolchain_name: Option<String>,
}

impl DiscoveredToolchain {
    /// Returns the toolchain sysroot directory derived from `rustc_bin` (`<sysroot>/bin/rustc`).
    pub fn sysroot(&self) -> Option<&Path> {
        self.rustc_bin.parent().and_then(Path::parent)
    }
}

fn rust_lld_bin_path(sysroot: &Path, host_triple: &str) -> PathBuf {
    sysroot
        .join("lib")
        .join("rustlib")
        .join(host_triple)
        .join("bin")
        .join("rust-lld")
}

fn probe_msvc_lld_candidate(rust_lld: &Path, msvc_system_candidates: &[&Path]) -> Option<PathBuf> {
    if rust_lld.is_file() && verify_lld_link_supports_vfsoverlay_within_5s(rust_lld) {
        return Some(rust_lld.to_path_buf());
    }
    msvc_system_candidates
        .iter()
        .find(|candidate| {
            candidate.is_file() && verify_lld_link_supports_vfsoverlay_within_5s(candidate)
        })
        .map(|candidate| candidate.to_path_buf())
}

fn probe_non_msvc_lld_bins_with_system_candidates(
    sysroot: &Path,
    host_triple: &str,
    gnu_system_candidates: &[&Path],
    darwin_system_candidates: &[&Path],
) -> (Option<PathBuf>, Option<PathBuf>, bool) {
    let rust_lld = rust_lld_bin_path(sysroot, host_triple);
    if rust_lld.is_file() {
        return (Some(rust_lld.clone()), Some(rust_lld), true);
    }

    let gcc_ld_lld = sysroot
        .join("lib")
        .join("rustlib")
        .join(host_triple)
        .join("bin")
        .join("gcc-ld")
        .join("ld.lld");
    let (gnu_lld_bin, gnu_from_sysroot) = if gcc_ld_lld.is_file() {
        (Some(gcc_ld_lld), true)
    } else {
        (
            gnu_system_candidates
                .iter()
                .find(|candidate| candidate.is_file())
                .map(|candidate| candidate.to_path_buf()),
            false,
        )
    };

    let darwin_lld_bin = darwin_system_candidates
        .iter()
        .find(|candidate| candidate.is_file())
        .map(|candidate| candidate.to_path_buf());

    (gnu_lld_bin, darwin_lld_bin, gnu_from_sysroot)
}

fn probe_lld_bins_with_system_candidates(
    sysroot: &Path,
    host_triple: &str,
    gnu_system_candidates: &[&Path],
    darwin_system_candidates: &[&Path],
    msvc_system_candidates: &[&Path],
) -> ProbedLldBins {
    let rust_lld = rust_lld_bin_path(sysroot, host_triple);
    let msvc_lld_bin = probe_msvc_lld_candidate(&rust_lld, msvc_system_candidates);
    let (gnu_lld_bin, darwin_lld_bin, gnu_from_sysroot) =
        probe_non_msvc_lld_bins_with_system_candidates(
            sysroot,
            host_triple,
            gnu_system_candidates,
            darwin_system_candidates,
        );
    let supports_bundled_rust_lld = gnu_from_sysroot
        && gnu_lld_bin
            .as_deref()
            .is_some_and(|p| is_lld_bin_inside_sysroot(p, sysroot));
    let supports_dtlto_distributor = supports_bundled_rust_lld
        && gnu_lld_bin
            .as_deref()
            .is_some_and(verify_gnu_lld_supports_dtlto_within_5s);
    ProbedLldBins {
        gnu_lld_bin,
        darwin_lld_bin,
        msvc_lld_bin,
        supports_bundled_rust_lld,
        supports_dtlto_distributor,
    }
}

/// Probes GNU/ELF-capable, Darwin/Mach-O-capable, and MSVC/PE-COFF-capable `lld` binaries
/// for the given toolchain sysroot and host triple.
pub fn probe_lld_bins_for_toolchain(sysroot: &Path, host_triple: &str) -> ProbedLldBins {
    probe_lld_bins_with_system_candidates(
        sysroot,
        host_triple,
        &[Path::new("/usr/bin/ld.lld"), Path::new("/bin/ld.lld")],
        &[Path::new("/usr/bin/ld64.lld"), Path::new("/bin/ld64.lld")],
        &[Path::new("/usr/bin/lld-link"), Path::new("/bin/lld-link")],
    )
}

/// Probes GNU/ELF-capable and Darwin/Mach-O-capable `lld` binaries without spawning any subprocesses.
pub fn probe_non_msvc_lld_bins_for_toolchain(
    sysroot: &Path,
    host_triple: &str,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let (gnu_lld_bin, darwin_lld_bin, _) = probe_non_msvc_lld_bins_with_system_candidates(
        sysroot,
        host_triple,
        &[Path::new("/usr/bin/ld.lld"), Path::new("/bin/ld.lld")],
        &[Path::new("/usr/bin/ld64.lld"), Path::new("/bin/ld64.lld")],
    );
    (gnu_lld_bin, darwin_lld_bin)
}

/// Probes an MSVC/PE-COFF-capable `lld` binary (`rust-lld` or system `lld-link`) verified
/// to support `/vfsoverlay`.
pub fn probe_msvc_lld_for_toolchain(sysroot: &Path, host_triple: &str) -> Option<PathBuf> {
    let rust_lld = rust_lld_bin_path(sysroot, host_triple);
    probe_msvc_lld_candidate(
        &rust_lld,
        &[Path::new("/usr/bin/lld-link"), Path::new("/bin/lld-link")],
    )
}

/// Probes for `rust-lld` or `ld.lld` for the given toolchain sysroot and host triple.
/// Search order:
/// 1. `<sysroot>/lib/rustlib/<host_triple>/bin/rust-lld`
/// 2. `<sysroot>/lib/rustlib/<host_triple>/bin/gcc-ld/ld.lld`
/// 3. `/usr/bin/ld.lld` or `/bin/ld.lld`
pub fn probe_lld_for_toolchain(sysroot: &Path, host_triple: &str) -> Option<PathBuf> {
    probe_non_msvc_lld_bins_for_toolchain(sysroot, host_triple).0
}

/// Returns `true` if `<sysroot>/lib/rustlib/<host_triple>/codegen-backends/` contains
/// a Cranelift codegen backend shared library (`librustc_codegen_cranelift*.so` or `.dylib`).
pub fn probe_cranelift_for_toolchain(sysroot: &Path, host_triple: &str) -> bool {
    let dir = sysroot
        .join("lib")
        .join("rustlib")
        .join(host_triple)
        .join("codegen-backends");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return false;
        };
        name_str.starts_with("librustc_codegen_cranelift")
            && (name_str.ends_with(".so") || name_str.ends_with(".dylib"))
            && entry.path().is_file()
    })
}

/// Probes `<sysroot>/bin/clippy-driver` and returns its path when it is an executable file.
pub fn probe_clippy_for_toolchain(sysroot: &Path) -> Option<PathBuf> {
    let candidate = sysroot.join("bin").join("clippy-driver");
    is_executable_tool_file(&candidate).then_some(candidate)
}

/// Probes `<sysroot>/bin/rustdoc` and returns its path when it is an executable file.
pub fn probe_rustdoc_for_toolchain(sysroot: &Path) -> Option<PathBuf> {
    let candidate = sysroot.join("bin").join("rustdoc");
    is_executable_tool_file(&candidate).then_some(candidate)
}

/// Parses `rustc -vV` output into
/// `(release, commit_hash, commit_date, host_triple, llvm_version)`.
/// Returns `None` if any required field is missing/empty or `commit_hash == "unknown"`.
pub fn parse_rustc_vv(output: &str) -> Option<(String, String, String, String, String)> {
    let mut release = None;
    let mut commit_hash = None;
    let mut commit_date = None;
    let mut host_triple = None;
    let mut llvm_version = None;

    for line in output.lines() {
        let Some((key, val)) = line.trim().split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "release" => release = Some(val.to_string()),
            "commit-hash" => commit_hash = Some(val.to_string()),
            "commit-date" => commit_date = Some(val.to_string()),
            "host" => host_triple = Some(val.to_string()),
            "LLVM version" => llvm_version = Some(val.to_string()),
            _ => {}
        }
    }

    let commit_hash = commit_hash?;
    if commit_hash == "unknown" {
        return None;
    }

    Some((
        release?,
        commit_hash,
        commit_date?,
        host_triple?,
        llvm_version?,
    ))
}

/// Returns true when the LLVM major version supports bitcode sharding (LLVM 18+).
#[cfg_attr(not(unix), allow(dead_code))]
fn llvm_version_supports_bitcode_sharding(llvm_version: &str) -> bool {
    llvm_version
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .is_some_and(|major| major >= 18)
}

/// Returns true when `rustc -Z help` stdout advertises `-Z threads`.
///
/// Real `rustc -Z help` right-aligns option names with spaces after `-Z` (for example,
/// `    -Z                                       threads=val -- ...`), so we strip `-Z`
/// and any intervening whitespace before matching `threads=` / `threads `. Lines without a
/// leading `-Z` must contain the `--` help separator so wrapped description lines starting
/// with `"threads "` cannot false-positive.
pub(crate) fn parse_z_help_supports_threads(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        let trimmed = line.trim_start();
        if let Some(after_z) = trimmed.strip_prefix("-Z") {
            if !after_z.starts_with(char::is_whitespace) {
                return false;
            }
            let rest = after_z.trim_start();
            rest.starts_with("threads=") || rest.starts_with("threads ")
        } else {
            trimmed.contains(" -- ")
                && (trimmed.starts_with("threads=") || trimmed.starts_with("threads "))
        }
    })
}

fn probe_parallel_frontend_support(rustc_bin: &Path, rustc_release: &str) -> bool {
    if !rustc_release.contains("-nightly") {
        return false;
    }
    let Ok(out) = Command::new(rustc_bin).args(["-Z", "help"]).output() else {
        return false;
    };
    out.status.success() && parse_z_help_supports_threads(&String::from_utf8_lossy(&out.stdout))
}

/// Probes a `rustc` binary with `-vV` and `--print sysroot` to resolve its direct
/// `<sysroot>/bin/rustc` binary, setting `target_triples = vec![host_triple]`.
pub fn probe_rustc_binary(rustc_bin: &Path) -> anyhow::Result<Option<DiscoveredToolchain>> {
    probe_rustc_binary_in_dir(rustc_bin, None)
}

/// Probes a `rustc` binary in an optional working directory (so `rustup` honors directory
/// `rust-toolchain.toml` overrides) with `-vV` and `--print sysroot`, resolving its direct
/// `<sysroot>/bin/rustc` binary and setting `target_triples = vec![host_triple]`.
pub fn probe_rustc_binary_in_dir(
    rustc_bin: &Path,
    dir: Option<&Path>,
) -> anyhow::Result<Option<DiscoveredToolchain>> {
    let mut vv_cmd = Command::new(rustc_bin);
    vv_cmd.env("RUSTUP_AUTO_INSTALL", "0").arg("-vV");
    if let Some(d) = dir {
        vv_cmd.current_dir(d);
    }
    let vv_out = vv_cmd
        .output()
        .with_context(|| format!("failed to execute {} -vV", rustc_bin.display()))?;
    if !vv_out.status.success() {
        return Ok(None);
    }
    let vv_str = String::from_utf8_lossy(&vv_out.stdout);
    let Some((rustc_release, commit_hash, commit_date, host_triple, llvm_version)) =
        parse_rustc_vv(&vv_str)
    else {
        return Ok(None);
    };

    let mut sysroot_cmd = Command::new(rustc_bin);
    sysroot_cmd
        .env("RUSTUP_AUTO_INSTALL", "0")
        .args(["--print", "sysroot"]);
    if let Some(d) = dir {
        sysroot_cmd.current_dir(d);
    }
    let sysroot_out = sysroot_cmd
        .output()
        .with_context(|| {
            format!(
                "failed to execute {} --print sysroot",
                rustc_bin.display()
            )
        })?;

    if !sysroot_out.status.success() {
        return Ok(None);
    }
    let sysroot = String::from_utf8_lossy(&sysroot_out.stdout)
        .trim()
        .to_string();
    if sysroot.is_empty() {
        return Ok(None);
    }
    let sysroot_path = PathBuf::from(&sysroot);
    let direct_bin = sysroot_path
        .join("bin")
        .join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
    if !direct_bin.is_file() {
        return Ok(None);
    }
    let probed_lld = probe_lld_bins_for_toolchain(&sysroot_path, &host_triple);
    let supports_sysroot_lld_linking = probed_lld.gnu_lld_bin.is_some();
    let supports_darwin_lld_linking = probed_lld.darwin_lld_bin.is_some();
    let supports_msvc_lld_linking = probed_lld.msvc_lld_bin.is_some();
    let supports_bundled_rust_lld = probed_lld.supports_bundled_rust_lld;
    let supports_dtlto_leader = probed_lld.supports_dtlto_distributor;
    #[cfg(unix)]
    let (bitcode_sharding_supported, llvm_lib_path, llvm_targets) = {
        let llvm_probe = if llvm_version_supports_bitcode_sharding(&llvm_version) {
            crate::worker::bitcode::probe_llvm_lib_for_toolchain(&sysroot_path)
        } else {
            None
        };
        let supported = llvm_probe.is_some();
        let (lib_path, targets) = match llvm_probe {
            Some(probe) => (Some(probe.llvm_lib_path), probe.llvm_targets),
            None => (None, Vec::new()),
        };
        (supported, lib_path, targets)
    };
    #[cfg(not(unix))]
    let (bitcode_sharding_supported, llvm_lib_path, llvm_targets): (
        bool,
        Option<PathBuf>,
        Vec<String>,
    ) = (false, None, Vec::new());
    let parallel_frontend_supported = probe_parallel_frontend_support(&direct_bin, &rustc_release);
    let cranelift_supported = probe_cranelift_for_toolchain(&sysroot_path, &host_triple);
    let clippy_bin = probe_clippy_for_toolchain(&sysroot_path);
    let clippy_supported = clippy_bin.is_some();
    let rustdoc_bin = probe_rustdoc_for_toolchain(&sysroot_path);
    let rustdoc_supported = rustdoc_bin.is_some();

    Ok(Some(DiscoveredToolchain {
        info: ToolchainInfo {
            rustc_release,
            commit_hash,
            commit_date,
            host_triple: host_triple.clone(),
            llvm_version,
            target_triples: vec![host_triple],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking,
            bitcode_sharding_supported,
            llvm_targets,
            parallel_frontend_supported,
            cranelift_supported,
            supports_darwin_lld_linking,
            supports_msvc_lld_linking,
            clippy_supported,
            rustdoc_supported,
            supports_bundled_rust_lld,
            supports_dtlto_leader,
            supports_fast_rmeta: false,
        },
        rustc_bin: direct_bin,
        clippy_bin,
        rustdoc_bin,
        cgu_plugin_path: None,
        lld_bin: probed_lld.gnu_lld_bin,
        darwin_lld_bin: probed_lld.darwin_lld_bin,
        msvc_lld_bin: probed_lld.msvc_lld_bin,
        llvm_lib_path,
        rustup_toolchain_name: None,
    }))
}

type ToolchainDedupKey = (String, String, String, String, PathBuf);

fn merge_into_existing(existing: &mut DiscoveredToolchain, tc: DiscoveredToolchain) {
    for triple in tc.info.target_triples {
        if !existing.info.target_triples.contains(&triple) {
            existing.info.target_triples.push(triple);
        }
    }
    for target in tc.info.llvm_targets {
        if !existing.info.llvm_targets.contains(&target) {
            existing.info.llvm_targets.push(target);
        }
    }
    existing.info.cgu_sharding_supported |= tc.info.cgu_sharding_supported;
    existing.info.supports_sysroot_lld_linking |= tc.info.supports_sysroot_lld_linking;
    existing.info.supports_darwin_lld_linking |= tc.info.supports_darwin_lld_linking;
    existing.info.supports_msvc_lld_linking |= tc.info.supports_msvc_lld_linking;
    existing.info.bitcode_sharding_supported |= tc.info.bitcode_sharding_supported;
    existing.info.parallel_frontend_supported |= tc.info.parallel_frontend_supported;
    existing.info.cranelift_supported |= tc.info.cranelift_supported;
    existing.info.clippy_supported |= tc.info.clippy_supported;
    existing.info.rustdoc_supported |= tc.info.rustdoc_supported;
    existing.info.supports_bundled_rust_lld |= tc.info.supports_bundled_rust_lld;
    existing.info.supports_dtlto_leader |= tc.info.supports_dtlto_leader;
    if existing.clippy_bin.is_none() && tc.clippy_bin.is_some() {
        existing.clippy_bin = tc.clippy_bin;
    }
    if existing.rustdoc_bin.is_none() && tc.rustdoc_bin.is_some() {
        existing.rustdoc_bin = tc.rustdoc_bin;
    }
    if existing.cgu_plugin_path.is_none() && tc.cgu_plugin_path.is_some() {
        existing.cgu_plugin_path = tc.cgu_plugin_path;
    }
    if existing.lld_bin.is_none() {
        existing.lld_bin = tc.lld_bin;
    }
    if existing.darwin_lld_bin.is_none() && tc.darwin_lld_bin.is_some() {
        existing.darwin_lld_bin = tc.darwin_lld_bin;
    }
    if existing.msvc_lld_bin.is_none() && tc.msvc_lld_bin.is_some() {
        existing.msvc_lld_bin = tc.msvc_lld_bin;
    }
    if existing.llvm_lib_path.is_none() {
        existing.llvm_lib_path = tc.llvm_lib_path;
    }
    if existing.rustup_toolchain_name.is_none() && tc.rustup_toolchain_name.is_some() {
        existing.rustup_toolchain_name = tc.rustup_toolchain_name;
    }
}

fn merge_discovered_toolchain(
    list: &mut Vec<DiscoveredToolchain>,
    index: &mut HashMap<ToolchainDedupKey, usize>,
    tc: DiscoveredToolchain,
) {
    let key = (
        tc.info.rustc_release.clone(),
        tc.info.commit_hash.clone(),
        tc.info.host_triple.clone(),
        tc.info.llvm_version.clone(),
        tc.rustc_bin.clone(),
    );
    if let Some(&idx) = index.get(&key) {
        merge_into_existing(&mut list[idx], tc);
    } else {
        let idx = list.len();
        index.insert(key, idx);
        list.push(tc);
    }
}

/// Spawns `rustup` with `RUSTUP_AUTO_INSTALL=0` so read-only queries (`which`, `target list`,
/// `toolchain list`) and targeted component/target operations never trigger rustup >= 1.28's
/// implicit auto-install (which would silently download a default-profile toolchain inside
/// `rustup which` and exit 0). Explicit `rustup toolchain install` still works normally.
fn rustup_command(rustup_bin: &Path) -> Command {
    let mut cmd = Command::new(rustup_bin);
    cmd.env("RUSTUP_AUTO_INSTALL", "0");
    cmd
}

fn populate_installed_targets(tc: &mut DiscoveredToolchain, tc_name: &str) {
    populate_installed_targets_with_bin(Path::new("rustup"), tc, tc_name);
}

fn populate_installed_targets_with_bin(
    rustup_bin: &Path,
    tc: &mut DiscoveredToolchain,
    tc_name: &str,
) {
    if let Ok(targets_out) = rustup_command(rustup_bin)
        .args(["target", "list", "--installed", "--toolchain", tc_name])
        .output()
        && targets_out.status.success()
    {
        let installed: Vec<String> = String::from_utf8_lossy(&targets_out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if !installed.is_empty() {
            tc.info.target_triples = installed;
            if !tc.info.target_triples.contains(&tc.info.host_triple) {
                tc.info.target_triples.push(tc.info.host_triple.clone());
            }
        }
    }
}

/// Discovers installed `rustup` toolchains (direct `<sysroot>/bin/rustc`, never the rustup proxy)
/// plus `rustc` on `PATH`, deduplicating by `(rustc_release, commit_hash, host_triple, llvm_version, rustc_bin)`.
pub fn discover_toolchains() -> Vec<DiscoveredToolchain> {
    let mut toolchains = Vec::new();
    let mut index = HashMap::new();

    if let Ok(list_out) = rustup_command(Path::new("rustup"))
        .args(["toolchain", "list"])
        .output()
        && list_out.status.success()
    {
        let stdout = String::from_utf8_lossy(&list_out.stdout);
        let tc_names: Vec<String> = stdout
            .lines()
            .filter(|line| !line.contains("no installed toolchains"))
            .filter_map(|line| line.split_whitespace().next())
            .map(ToString::to_string)
            .collect();
        if !tc_names.is_empty() {
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let slots: Vec<std::sync::Mutex<Option<DiscoveredToolchain>>> =
                (0..tc_names.len()).map(|_| std::sync::Mutex::new(None)).collect();
            let max_threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 8)
                .min(tc_names.len());
            std::thread::scope(|s| {
                for _ in 0..max_threads {
                    s.spawn(|| loop {
                        let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(tc_name) = tc_names.get(idx) else {
                            break;
                        };
                        let Ok(which_out) = rustup_command(Path::new("rustup"))
                            .args(["which", "--toolchain", tc_name, "rustc"])
                            .output()
                        else {
                            continue;
                        };
                        if !which_out.status.success() {
                            continue;
                        }
                        let bin_path_str =
                            String::from_utf8_lossy(&which_out.stdout).trim().to_string();
                        if bin_path_str.is_empty() {
                            continue;
                        }
                        let Ok(Some(mut tc)) = probe_rustc_binary(Path::new(&bin_path_str)) else {
                            continue;
                        };
                        populate_installed_targets(&mut tc, tc_name);
                        tc.rustup_toolchain_name = Some(tc_name.to_string());
                        if let Ok(mut guard) = slots[idx].lock() {
                            *guard = Some(tc);
                        }
                    });
                }
            });
            for slot in slots {
                if let Some(tc) = slot.into_inner().unwrap_or_else(|e| e.into_inner()) {
                    merge_discovered_toolchain(&mut toolchains, &mut index, tc);
                }
            }
        }
    }

    if let Ok(Some(tc)) = probe_rustc_binary(Path::new("rustc")) {
        merge_discovered_toolchain(&mut toolchains, &mut index, tc);
    }

    toolchains
}

/// Strict allowlist for untrusted rustup toolchain specs / hints / target triples:
/// 1..=128 ASCII chars, `[A-Za-z0-9._-]`, must not start with `-`, must not contain `..`.
pub fn validate_toolchain_spec(spec: &str) -> bool {
    !spec.is_empty()
        && spec.len() <= 128
        && !spec.starts_with('-')
        && !spec.contains("..")
        && spec
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Pure calendar increment of an ISO date `YYYY-MM-DD` by +1 day (handling month lengths and leap years).
pub fn next_day_iso(date: &str) -> Option<String> {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    if !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }

    let year: u32 = date[0..4].parse().ok()?;
    let month: u32 = date[5..7].parse().ok()?;
    let day: u32 = date[8..10].parse().ok()?;

    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let is_leap =
                (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
            if is_leap { 29 } else { 28 }
        }
        _ => return None,
    };

    if day == 0 || day > days_in_month {
        return None;
    }

    let (new_year, new_month, new_day) = if day < days_in_month {
        (year, month, day + 1)
    } else if month < 12 {
        (year, month + 1, 1)
    } else {
        (year + 1, 1, 1)
    };

    Some(format!("{new_year:04}-{new_month:02}-{new_day:02}"))
}

/// Builds deduplicated ordered candidate `rustup` toolchain specs for background auto-install:
/// 1. Validated `rustup_toolchain_hint` (if provided and passes `validate_toolchain_spec`)
/// 2. For `rustc_release.contains("-nightly")`: only when `next_day_iso(commit_date)` succeeds (confirming a valid `YYYY-MM-DD`),
///    emit `nightly-<next_day>` then `nightly-<commit_date>`
/// 3. For `rustc_release.contains("-beta")`: only when `next_day_iso(commit_date)` succeeds, emit `beta-<next_day>` then
///    `beta-<commit_date>`; also emit `rustc_release` if it passes `validate_toolchain_spec`
/// 4. Otherwise (stable): emit `rustc_release` if it passes `validate_toolchain_spec`
///
/// Every emitted candidate is filtered through `validate_toolchain_spec` and deduplicated preserving order.
pub fn candidate_toolchain_specs(
    rustc_release: &str,
    commit_date: &str,
    hint: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_valid = |spec: String| {
        if validate_toolchain_spec(&spec) && !out.contains(&spec) {
            out.push(spec);
        }
    };

    if let Some(h) = hint {
        push_valid(h.to_string());
    }

    if rustc_release.contains("-nightly") {
        if let Some(next_day) = next_day_iso(commit_date) {
            push_valid(format!("nightly-{next_day}"));
            push_valid(format!("nightly-{commit_date}"));
        }
    } else if rustc_release.contains("-beta") {
        if let Some(next_day) = next_day_iso(commit_date) {
            push_valid(format!("beta-{next_day}"));
            push_valid(format!("beta-{commit_date}"));
        }
        push_valid(rustc_release.to_string());
    } else {
        push_valid(rustc_release.to_string());
    }

    out
}

/// Parses `rustup toolchain list` stdout into the set of canonical toolchain names,
/// skipping empty lines and `"no installed toolchains"` and stripping `(default)`/`(override)` suffixes.
pub(crate) fn parse_rustup_toolchain_list_output(stdout: &str) -> HashSet<String> {
    stdout
        .lines()
        .filter(|line| !line.contains("no installed toolchains"))
        .filter_map(|line| line.split_whitespace().next())
        .map(ToString::to_string)
        .collect()
}

/// Lists installed `rustup` toolchain names. Returns `None` if `rustup` fails to execute
/// or exits non-zero (fail-safe: callers must never treat failure as an empty set).
pub fn list_installed_rustup_toolchain_names() -> Option<HashSet<String>> {
    list_installed_rustup_toolchain_names_with_bin(Path::new("rustup"))
}

fn list_installed_rustup_toolchain_names_with_bin(rustup_bin: &Path) -> Option<HashSet<String>> {
    let out = rustup_command(rustup_bin)
        .args(["toolchain", "list"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_rustup_toolchain_list_output(
        &String::from_utf8_lossy(&out.stdout),
    ))
}

/// Validates `spec` and runs `rustup toolchain uninstall <spec>`.
pub fn uninstall_toolchain_blocking(spec: &str) -> anyhow::Result<()> {
    uninstall_toolchain_blocking_with_bin(Path::new("rustup"), spec)
}

fn uninstall_toolchain_blocking_with_bin(rustup_bin: &Path, spec: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        validate_toolchain_spec(spec),
        "invalid rustup toolchain spec for uninstall: {spec:?}"
    );
    let out = rustup_command(rustup_bin)
        .args(["toolchain", "uninstall", spec])
        .output()
        .with_context(|| format!("failed to execute rustup toolchain uninstall {spec}"))?;
    anyhow::ensure!(
        out.status.success(),
        "rustup toolchain uninstall {spec} failed (status {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// Returns `true` for floating rustup channel specs that `rustup toolchain install`
/// would overwrite in place (`stable`, `beta`, `nightly`, `stable-*`, or `beta-*`/`nightly-*`
/// where the suffix does not start with an ASCII digit).
pub(crate) fn is_floating_channel_spec(spec: &str) -> bool {
    if matches!(spec, "stable" | "beta" | "nightly") || spec.starts_with("stable-") {
        return true;
    }
    if let Some(rest) = spec
        .strip_prefix("beta-")
        .or_else(|| spec.strip_prefix("nightly-"))
    {
        return !rest.bytes().next().is_some_and(|b| b.is_ascii_digit());
    }
    false
}

fn install_candidate_specs(req: &crate::proto::InstallToolchain) -> Vec<String> {
    let hint = if req.requires_host_abi {
        req.rustup_toolchain_hint.as_deref()
    } else {
        req.rustup_toolchain_hint
            .as_deref()
            .map(|h| strip_host_triple_suffix(h, &req.host_triple))
    };
    candidate_toolchain_specs(&req.rustc_release, &req.commit_date, hint)
}

/// Validates whether an `InstallToolchain` request has safe inputs and (when installing a new
/// dynamic toolchain rather than reusing an existing one) at least one non-floating candidate spec.
pub fn validate_install_toolchain_request(
    req: &crate::proto::InstallToolchain,
    has_preferred_existing: bool,
) -> bool {
    if req.commit_hash.is_empty()
        || req.commit_hash == "unknown"
        || !validate_toolchain_spec(&req.host_triple)
        || !validate_toolchain_spec(&req.target_triple)
    {
        return false;
    }
    if !has_preferred_existing {
        let candidates = install_candidate_specs(req);
        if !candidates.iter().any(|spec| !is_floating_channel_spec(spec)) {
            return false;
        }
    }
    true
}

/// Merges `tc` into `list` in place, deduplicating by `(rustc_release, commit_hash, host_triple, llvm_version, rustc_bin)`
/// and unioning `target_triples`, returning the resulting entry's `rustup_toolchain_name`.
pub fn merge_toolchain_into(
    list: &mut Vec<DiscoveredToolchain>,
    tc: DiscoveredToolchain,
) -> Option<String> {
    if let Some(existing) = list.iter_mut().find(|item| {
        item.info.rustc_release == tc.info.rustc_release
            && item.info.commit_hash == tc.info.commit_hash
            && item.info.host_triple == tc.info.host_triple
            && item.info.llvm_version == tc.info.llvm_version
            && item.rustc_bin == tc.rustc_bin
    }) {
        merge_into_existing(existing, tc);
        existing.rustup_toolchain_name.clone()
    } else {
        let name = tc.rustup_toolchain_name.clone();
        list.push(tc);
        name
    }
}

fn strip_host_triple_suffix<'a>(hint: &'a str, host_triple: &str) -> &'a str {
    if host_triple.is_empty() {
        return hint;
    }
    if let Some(prefix) = hint
        .strip_suffix(host_triple)
        .and_then(|s| s.strip_suffix('-'))
        && !prefix.is_empty()
    {
        return prefix;
    }
    hint
}

struct ProbeInstallGuard {
    rustup_bin: PathBuf,
    newly_installed: Vec<String>,
    armed: bool,
}

impl Drop for ProbeInstallGuard {
    fn drop(&mut self) {
        if self.armed {
            for name in &self.newly_installed {
                let _ = uninstall_toolchain_blocking_with_bin(&self.rustup_bin, name);
            }
        }
    }
}

fn probe_rustup_toolchain_matching(
    rustup_bin: &Path,
    spec: &str,
    req: &crate::proto::InstallToolchain,
) -> anyhow::Result<Option<DiscoveredToolchain>> {
    let which_out = rustup_command(rustup_bin)
        .args(["which", "--toolchain", spec, "rustc"])
        .output()
        .with_context(|| format!("failed to execute rustup which --toolchain {spec} rustc"))?;
    if !which_out.status.success() {
        return Ok(None);
    }
    let bin_path_str = String::from_utf8_lossy(&which_out.stdout)
        .trim()
        .to_string();
    if bin_path_str.is_empty() {
        return Ok(None);
    }

    let Ok(Some(tc)) = probe_rustc_binary(Path::new(&bin_path_str)) else {
        return Ok(None);
    };
    if tc.info.commit_hash != req.commit_hash
        || (req.requires_host_abi && tc.info.host_triple != req.host_triple)
    {
        return Ok(None);
    }
    Ok(Some(tc))
}

fn ensure_target_and_cranelift(
    rustup_bin: &Path,
    tc: &mut DiscoveredToolchain,
    spec: &str,
    req: &crate::proto::InstallToolchain,
) -> anyhow::Result<bool> {
    if req.target_triple != tc.info.host_triple {
        let target_out = rustup_command(rustup_bin)
            .args([
                "target",
                "add",
                "--toolchain",
                spec,
                &req.target_triple,
            ])
            .output()
            .with_context(|| {
                format!(
                    "failed to execute rustup target add --toolchain {spec} {}",
                    req.target_triple
                )
            })?;
        if !target_out.status.success() {
            return Ok(false);
        }
    }

    populate_installed_targets_with_bin(rustup_bin, tc, spec);
    if !tc.info.target_triples.contains(&req.target_triple) {
        return Ok(false);
    }
    if req.require_cranelift && !tc.info.cranelift_supported {
        let _ = try_install_cranelift_component_with_bin(rustup_bin, spec);
        let sysroot_path = tc.rustc_bin.parent().and_then(Path::parent);
        tc.info.cranelift_supported = sysroot_path
            .is_some_and(|s| probe_cranelift_for_toolchain(s, &tc.info.host_triple));
    }
    if req.require_clippy && !tc.info.clippy_supported {
        let _ = try_install_clippy_component_with_bin(rustup_bin, spec);
        let sysroot_path = tc.rustc_bin.parent().and_then(Path::parent);
        tc.clippy_bin = sysroot_path.and_then(probe_clippy_for_toolchain);
        tc.info.clippy_supported = tc.clippy_bin.is_some();
    }
    Ok((!req.require_cranelift || tc.info.cranelift_supported)
        && (!req.require_clippy || tc.info.clippy_supported))
}

/// Blocking background installation via `rustup` (called from `spawn_blocking`).
/// - When `preferred_existing_name` is `Some(existing_name)`: adds the missing target/cranelift
///   component in place without running `rustup toolchain install` or falling through to a new install.
/// - When `preferred_existing_name` is `None`: skips floating channel aliases, reuses an already-installed
///   matching toolchain without overwriting it, installs a pinned candidate, cleans up any newly installed
///   unmatched probe candidates via `ProbeInstallGuard`, and returns the canonical rustup toolchain name.
pub fn install_toolchain_blocking(
    req: &crate::proto::InstallToolchain,
    preferred_existing_name: Option<&str>,
) -> anyhow::Result<Option<DiscoveredToolchain>> {
    install_toolchain_blocking_with_bin(Path::new("rustup"), req, preferred_existing_name)
}

fn install_toolchain_blocking_with_bin(
    rustup_bin: &Path,
    req: &crate::proto::InstallToolchain,
    preferred_existing_name: Option<&str>,
) -> anyhow::Result<Option<DiscoveredToolchain>> {
    if !validate_install_toolchain_request(req, preferred_existing_name.is_some()) {
        return Ok(None);
    }

    if let Some(existing_name) = preferred_existing_name {
        if !validate_toolchain_spec(existing_name) {
            return Ok(None);
        }
        let Some(mut tc) = probe_rustup_toolchain_matching(rustup_bin, existing_name, req)? else {
            return Ok(None);
        };
        if ensure_target_and_cranelift(rustup_bin, &mut tc, existing_name, req)? {
            tc.rustup_toolchain_name = Some(existing_name.to_string());
            return Ok(Some(tc));
        }
        return Ok(None);
    }

    let candidates = install_candidate_specs(req);

    for spec in candidates {
        if is_floating_channel_spec(&spec) {
            continue;
        }
        let which_out = rustup_command(rustup_bin)
            .args(["which", "--toolchain", &spec, "rustc"])
            .output()
            .with_context(|| format!("failed to execute rustup which --toolchain {spec} rustc"))?;
        if which_out.status.success() {
            let bin_path_str = String::from_utf8_lossy(&which_out.stdout)
                .trim()
                .to_string();
            if !bin_path_str.is_empty()
                && let Ok(Some(mut tc)) = probe_rustc_binary(Path::new(&bin_path_str))
                && tc.info.commit_hash == req.commit_hash
                && (!req.requires_host_abi || tc.info.host_triple == req.host_triple)
                && ensure_target_and_cranelift(rustup_bin, &mut tc, &spec, req)?
            {
                let installed = list_installed_rustup_toolchain_names_with_bin(rustup_bin);
                let canonical_name = tc
                    .rustc_bin
                    .parent()
                    .and_then(Path::parent)
                    .and_then(Path::file_name)
                    .and_then(|s| s.to_str())
                    .filter(|name| installed.as_ref().is_some_and(|names| names.contains(*name)))
                    .map(ToString::to_string)
                    .unwrap_or_else(|| spec.clone());
                tc.rustup_toolchain_name = Some(canonical_name);
                return Ok(Some(tc));
            }
            continue;
        }

        tracing::info!(
            spec = %spec,
            rustc_release = %req.rustc_release,
            commit_hash = %req.commit_hash,
            target = %req.target_triple,
            "auto-installing rustup toolchain candidate"
        );
        let before = list_installed_rustup_toolchain_names_with_bin(rustup_bin);
        let install_out = rustup_command(rustup_bin)
            .args([
                "toolchain",
                "install",
                &spec,
                "--profile",
                "minimal",
                "--no-self-update",
            ])
            .output()
            .with_context(|| format!("failed to execute rustup toolchain install {spec}"))?;
        let after = list_installed_rustup_toolchain_names_with_bin(rustup_bin);
        let newly_installed = match (&before, &after) {
            (Some(b), Some(a)) => a.difference(b).cloned().collect(),
            _ => Vec::new(),
        };
        let mut probe_guard = ProbeInstallGuard {
            rustup_bin: rustup_bin.to_path_buf(),
            newly_installed,
            armed: true,
        };

        if !install_out.status.success() {
            tracing::warn!(
                spec = %spec,
                status = ?install_out.status.code(),
                stderr = %String::from_utf8_lossy(&install_out.stderr).trim(),
                "rustup toolchain install candidate failed"
            );
            continue;
        }

        let Some(mut tc) = probe_rustup_toolchain_matching(rustup_bin, &spec, req)? else {
            continue;
        };
        if ensure_target_and_cranelift(rustup_bin, &mut tc, &spec, req)? {
            let canonical_name = tc
                .rustc_bin
                .parent()
                .and_then(Path::parent)
                .and_then(Path::file_name)
                .and_then(|s| s.to_str())
                .filter(|name| after.as_ref().is_some_and(|names| names.contains(*name)))
                .map(ToString::to_string)
                .unwrap_or_else(|| spec.clone());
            probe_guard.armed = false;
            tc.rustup_toolchain_name = Some(canonical_name);
            return Ok(Some(tc));
        }
    }

    Ok(None)
}

/// Best-effort installation of `rustc-dev` for a rustup nightly toolchain.
/// Returns `true` if `rustup component add rustc-dev --toolchain <tc_name>` exits 0.
pub fn try_install_rustc_dev_component(tc_name: &str) -> bool {
    if !validate_toolchain_spec(tc_name) {
        return false;
    }
    rustup_command(Path::new("rustup"))
        .args(["component", "add", "rustc-dev", "--toolchain", tc_name])
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

/// Best-effort installation of the Cranelift codegen backend component for a rustup nightly toolchain.
/// Tries `rustc-codegen-cranelift` first, then falls back to `rustc-codegen-cranelift-preview`.
pub fn try_install_cranelift_component(tc_name: &str) -> bool {
    try_install_cranelift_component_with_bin(Path::new("rustup"), tc_name)
}

fn try_install_cranelift_component_with_bin(rustup_bin: &Path, tc_name: &str) -> bool {
    if !validate_toolchain_spec(tc_name) {
        return false;
    }
    for component in ["rustc-codegen-cranelift", "rustc-codegen-cranelift-preview"] {
        let ok = rustup_command(rustup_bin)
            .args(["component", "add", component, "--toolchain", tc_name])
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false);
        if ok {
            return true;
        }
    }
    false
}

/// Best-effort installation of the `clippy` component for a rustup toolchain.
/// Returns `true` if `rustup component add clippy --toolchain <tc_name>` exits 0.
pub fn try_install_clippy_component(tc_name: &str) -> bool {
    try_install_clippy_component_with_bin(Path::new("rustup"), tc_name)
}

fn try_install_clippy_component_with_bin(rustup_bin: &Path, tc_name: &str) -> bool {
    if !validate_toolchain_spec(tc_name) {
        return false;
    }
    rustup_command(rustup_bin)
        .args(["component", "add", "clippy", "--toolchain", tc_name])
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

#[cfg(any(target_os = "linux", test))]
fn parse_major_minor(token: &str) -> Option<GlibcVersion> {
    let (maj_str, rest) = token.split_once('.')?;
    if maj_str.is_empty() || !maj_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let min_str = rest.split('.').next()?;
    if min_str.is_empty() || !min_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let major = maj_str.parse::<u32>().ok()?;
    let minor = min_str.parse::<u32>().ok()?;
    Some(GlibcVersion { major, minor })
}

#[cfg(any(target_os = "linux", test))]
fn parse_getconf_glibc(output: &str) -> Option<GlibcVersion> {
    let mut parts = output.split_whitespace();
    let label = parts.next()?;
    if !label.eq_ignore_ascii_case("glibc") {
        return None;
    }
    let version = parts.next()?;
    parse_major_minor(version)
}

#[cfg(any(target_os = "linux", test))]
fn parse_ldd_glibc(output: &str) -> Option<GlibcVersion> {
    let line1 = output.lines().next()?.trim();
    let lower = line1.to_ascii_lowercase();
    if !lower.contains("gnu libc") && !lower.contains("glibc") {
        return None;
    }
    line1.split_whitespace().rev().find_map(parse_major_minor)
}

/// Probes host runtime glibc version via `getconf GNU_LIBC_VERSION` with `ldd --version`
/// fallback (only when line 1 explicitly identifies GNU libc / glibc; returns `None` on musl
/// and on non-Linux operating systems).
#[cfg(not(target_os = "linux"))]
pub fn detect_glibc_version() -> Option<GlibcVersion> {
    None
}

/// Probes host runtime glibc version via `getconf GNU_LIBC_VERSION` with `ldd --version`
/// fallback (only when line 1 explicitly identifies GNU libc / glibc; returns `None` on musl
/// and on non-Linux operating systems).
#[cfg(target_os = "linux")]
pub fn detect_glibc_version() -> Option<GlibcVersion> {
    if let Ok(out) = Command::new("getconf").arg("GNU_LIBC_VERSION").output()
        && out.status.success()
        && let Some(v) = parse_getconf_glibc(&String::from_utf8_lossy(&out.stdout))
    {
        return Some(v);
    }

    if let Ok(out) = Command::new("ldd").arg("--version").output() {
        let combined = if out.stdout.is_empty() {
            String::from_utf8_lossy(&out.stderr)
        } else {
            String::from_utf8_lossy(&out.stdout)
        };
        if let Some(v) = parse_ldd_glibc(&combined) {
            return Some(v);
        }
    }

    None
}

/// Probes whether a usable system C linker (`cc`) exists under the worker's sanitized
/// execution PATH (`/usr/bin:/bin`) on a glibc Linux host. Returns `false` on non-Linux
/// or musl hosts.
#[cfg(not(target_os = "linux"))]
pub fn probe_native_linker_available() -> bool {
    false
}

/// Probes whether a usable system C linker (`cc`) exists under the worker's sanitized
/// execution PATH (`/usr/bin:/bin`) on a glibc Linux host. Returns `false` on non-Linux
/// or musl hosts.
#[cfg(target_os = "linux")]
pub fn probe_native_linker_available() -> bool {
    if detect_glibc_version().is_none() {
        return false;
    }
    matches!(
        Command::new("cc")
            .arg("--version")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status(),
        Ok(status) if status.success()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toolchain_parse_rustc_vv_stable_and_nightly() {
        let stable = "\
rustc 1.88.0 (6b00bc388 2025-06-23)
binary: rustc
commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc
commit-date: 2025-06-23
host: x86_64-unknown-linux-gnu
release: 1.88.0
LLVM version: 20.1.5
";
        let parsed_stable = parse_rustc_vv(stable).expect("stable should parse");
        assert_eq!(
            parsed_stable,
            (
                "1.88.0".to_string(),
                "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
                "2025-06-23".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
                "20.1.5".to_string(),
            )
        );

        let nightly = "\
rustc 1.101.0-nightly (1c3a65069 2026-11-02)
binary: rustc
commit-hash: 1c3a6506966e21845b31de0b075d2527660db132
commit-date: 2026-11-02
host: x86_64-unknown-linux-gnu
release: 1.101.0-nightly
LLVM version: 23.1.5
";
        let parsed_nightly = parse_rustc_vv(nightly).expect("nightly should parse");
        assert_eq!(parsed_nightly.0, "1.101.0-nightly");
        assert_eq!(parsed_nightly.4, "23.1.5");

        let unknown_commit = nightly.replace(
            "1c3a6506966e21845b31de0b075d2527660db132",
            "unknown",
        );
        assert!(parse_rustc_vv(&unknown_commit).is_none());

        let missing_llvm = "\
rustc 1.88.0 (6b00bc388 2025-06-23)
binary: rustc
commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc
commit-date: 2025-06-23
host: x86_64-unknown-linux-gnu
release: 1.88.0
";
        assert!(parse_rustc_vv(missing_llvm).is_none());

        // Verify glibc parsers including musl rejection.
        assert_eq!(
            parse_getconf_glibc("glibc 2.43\n"),
            Some(GlibcVersion {
                major: 2,
                minor: 43
            })
        );
        assert_eq!(
            parse_ldd_glibc("ldd (GNU libc) 2.43\nCopyright...\n"),
            Some(GlibcVersion {
                major: 2,
                minor: 43
            })
        );
        assert_eq!(
            parse_ldd_glibc("ldd (Ubuntu GLIBC 2.39-0ubuntu8.3) 2.39\n"),
            Some(GlibcVersion {
                major: 2,
                minor: 39
            })
        );
        assert_eq!(
            parse_ldd_glibc("musl libc (x86_64)\nVersion 1.2.5\n"),
            None
        );
    }

    #[test]
    fn toolchain_discover_finds_local_rustc() {
        let toolchains = discover_toolchains();
        assert!(
            !toolchains.is_empty(),
            "expected at least one local rustc toolchain"
        );
        for tc in &toolchains {
            assert!(
                tc.rustc_bin.is_file(),
                "rustc_bin {} must exist",
                tc.rustc_bin.display()
            );
            assert!(
                !tc.rustc_bin.to_string_lossy().contains(".cargo/bin/rustc"),
                "rustc_bin {} must be direct sysroot binary, not .cargo/bin/rustc",
                tc.rustc_bin.display()
            );
            assert_ne!(tc.info.commit_hash, "unknown");
            assert!(!tc.info.target_triples.is_empty());
            if tc.info.bitcode_sharding_supported {
                assert!(!tc.info.llvm_targets.is_empty());
                assert!(tc.llvm_lib_path.as_ref().is_some_and(|p| p.is_file()));
            } else {
                assert!(tc.info.llvm_targets.is_empty());
                assert!(tc.llvm_lib_path.is_none());
            }
        }

        #[cfg(target_os = "linux")]
        assert!(
            toolchains.iter().any(|tc| {
                tc.info.bitcode_sharding_supported
                    && !tc.info.llvm_targets.is_empty()
                    && tc.llvm_lib_path.is_some()
            }),
            "expected at least one Linux toolchain with bitcode_sharding_supported"
        );

        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            let glibc = detect_glibc_version();
            assert!(
                glibc.is_some(),
                "expected glibc detection on Linux glibc host"
            );
        }
        #[cfg(not(target_os = "linux"))]
        assert!(detect_glibc_version().is_none());
    }

    #[test]
    fn toolchain_validate_spec_allowlist() {
        assert!(validate_toolchain_spec("stable"));
        assert!(validate_toolchain_spec("1.88.0"));
        assert!(validate_toolchain_spec("nightly-2026-11-03"));
        assert!(validate_toolchain_spec("x86_64-unknown-linux-gnu"));
        assert!(validate_toolchain_spec(&"a".repeat(128)));

        assert!(!validate_toolchain_spec(""));
        assert!(!validate_toolchain_spec("-flag"));
        assert!(!validate_toolchain_spec("--foo"));
        assert!(!validate_toolchain_spec("a/b"));
        assert!(!validate_toolchain_spec("a..b"));
        assert!(!validate_toolchain_spec("foo bar"));
        assert!(!validate_toolchain_spec(&"a".repeat(129)));
    }

    #[test]
    fn toolchain_next_day_iso_handles_month_year_and_leap_year() {
        assert_eq!(next_day_iso("2025-02-28").as_deref(), Some("2025-03-01"));
        assert_eq!(next_day_iso("2024-02-28").as_deref(), Some("2024-02-29"));
        assert_eq!(next_day_iso("2024-02-29").as_deref(), Some("2024-03-01"));
        assert_eq!(next_day_iso("2025-12-31").as_deref(), Some("2026-01-01"));
        assert_eq!(next_day_iso("1900-02-28").as_deref(), Some("1900-03-01"));
        assert_eq!(next_day_iso("2000-02-28").as_deref(), Some("2000-02-29"));

        assert_eq!(next_day_iso(""), None);
        assert_eq!(next_day_iso("2025-2-28"), None);
        assert_eq!(next_day_iso("2025-02-29"), None);
        assert_eq!(next_day_iso("2025-13-01"), None);
        assert_eq!(next_day_iso("2025-00-10"), None);
        assert_eq!(next_day_iso("2025-01-00"), None);
        assert_eq!(next_day_iso("abcd-01-01"), None);
    }

    #[test]
    fn toolchain_candidate_specs_order_and_dedup() {
        assert_eq!(
            candidate_toolchain_specs(
                "1.101.0-nightly",
                "2026-11-02",
                Some("nightly-2026-11-03"),
            ),
            vec![
                "nightly-2026-11-03".to_string(),
                "nightly-2026-11-02".to_string(),
            ]
        );

        assert_eq!(
            candidate_toolchain_specs(
                "1.101.0-nightly",
                "2026-11-02",
                Some("--profile=complete"),
            ),
            vec![
                "nightly-2026-11-03".to_string(),
                "nightly-2026-11-02".to_string(),
            ]
        );

        assert_eq!(
            candidate_toolchain_specs("1.88.0", "2025-06-23", Some("stable")),
            vec!["stable".to_string(), "1.88.0".to_string()]
        );

        assert_eq!(
            candidate_toolchain_specs("1.89.0-beta.1", "2025-07-01", None),
            vec![
                "beta-2025-07-02".to_string(),
                "beta-2025-07-01".to_string(),
                "1.89.0-beta.1".to_string(),
            ]
        );

        assert!(
            candidate_toolchain_specs("1.101.0-nightly", "not-a-date", Some("../evil"))
                .is_empty()
        );
    }

    #[test]
    fn toolchain_merge_into_dedups_and_unions_targets() {
        let base_info = ToolchainInfo {
            rustc_release: "1.88.0".to_string(),
            commit_hash: "abc123".to_string(),
            commit_date: "2025-06-23".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "20.1.5".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        };
        let mut list = vec![DiscoveredToolchain {
            info: base_info.clone(),
            rustc_bin: PathBuf::from("/usr/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        }];

        let mut second_info = base_info;
        second_info.target_triples = vec![
            "x86_64-unknown-linux-gnu".to_string(),
            "aarch64-unknown-linux-gnu".to_string(),
        ];
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: second_info,
                rustc_bin: PathBuf::from("/usr/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );

        assert_eq!(list.len(), 1);
        assert_eq!(
            list[0].info.target_triples,
            vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "aarch64-unknown-linux-gnu".to_string(),
            ]
        );
    }

    #[test]
    fn toolchain_merge_into_preserves_distinct_rustc_bin_sysroots() {
        let make_tc = |rustc_bin: &str, targets: Vec<&str>| DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.88.0".to_string(),
                commit_hash: "abc123".to_string(),
                commit_date: "2025-06-23".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "20.1.5".to_string(),
                target_triples: targets.into_iter().map(ToString::to_string).collect(),
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: false,
                bitcode_sharding_supported: false,
                llvm_targets: Vec::new(),
                parallel_frontend_supported: false,
                cranelift_supported: false,
                supports_darwin_lld_linking: false,
                supports_msvc_lld_linking: false,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: false,
                supports_dtlto_leader: false,
                supports_fast_rmeta: false,
            },
            rustc_bin: PathBuf::from(rustc_bin),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        };

        let mut list = vec![make_tc(
            "/opt/sysroot-a/bin/rustc",
            vec!["x86_64-unknown-linux-gnu"],
        )];

        // Different rustc_bin with identical metadata must stay separate.
        merge_toolchain_into(
            &mut list,
            make_tc("/opt/sysroot-b/bin/rustc", vec!["aarch64-unknown-linux-gnu"]),
        );
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].rustc_bin, PathBuf::from("/opt/sysroot-a/bin/rustc"));
        assert_eq!(
            list[0].info.target_triples,
            vec!["x86_64-unknown-linux-gnu".to_string()]
        );
        assert_eq!(list[1].rustc_bin, PathBuf::from("/opt/sysroot-b/bin/rustc"));
        assert_eq!(
            list[1].info.target_triples,
            vec!["aarch64-unknown-linux-gnu".to_string()]
        );

        // Identical rustc_bin must still union target_triples into the matching entry.
        merge_toolchain_into(
            &mut list,
            make_tc(
                "/opt/sysroot-a/bin/rustc",
                vec!["x86_64-unknown-linux-gnu", "wasm32-unknown-unknown"],
            ),
        );
        assert_eq!(list.len(), 2);
        assert_eq!(
            list[0].info.target_triples,
            vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "wasm32-unknown-unknown".to_string(),
            ]
        );
        assert_eq!(
            list[1].info.target_triples,
            vec!["aarch64-unknown-linux-gnu".to_string()]
        );
    }

    #[test]
    fn toolchain_install_blocking_rejects_untrusted_inputs() {
        let bad_commit = crate::proto::InstallToolchain {
            rustc_release: "1.88.0".to_string(),
            commit_hash: "unknown".to_string(),
            commit_date: "2025-06-23".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            rustup_toolchain_hint: None,
            requires_host_abi: false,
            require_cranelift: false,
            require_clippy: false,
        };
        assert!(install_toolchain_blocking(&bad_commit, None).unwrap().is_none());

        let bad_target = crate::proto::InstallToolchain {
            rustc_release: "1.88.0".to_string(),
            commit_hash: "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
            commit_date: "2025-06-23".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "--bad-flag".to_string(),
            rustup_toolchain_hint: None,
            requires_host_abi: false,
            require_cranelift: false,
            require_clippy: false,
        };
        assert!(install_toolchain_blocking(&bad_target, None).unwrap().is_none());
    }

    #[test]
    fn toolchain_strip_host_triple_suffix_rewrites_foreign_hints() {
        assert_eq!(
            strip_host_triple_suffix("1.99.1-aarch64-apple-darwin", "aarch64-apple-darwin"),
            "1.99.1"
        );
        assert_eq!(
            strip_host_triple_suffix("stable-aarch64-apple-darwin", "aarch64-apple-darwin"),
            "stable"
        );
        assert_eq!(
            strip_host_triple_suffix(
                "nightly-2026-11-03-aarch64-apple-darwin",
                "aarch64-apple-darwin"
            ),
            "nightly-2026-11-03"
        );
        assert_eq!(
            strip_host_triple_suffix("1.99.1", "aarch64-apple-darwin"),
            "1.99.1"
        );
        assert_eq!(
            strip_host_triple_suffix("-aarch64-apple-darwin", "aarch64-apple-darwin"),
            "-aarch64-apple-darwin"
        );
    }

    #[test]
    fn toolchain_merge_into_preserves_cgu_plugin_and_rustup_name() {
        let base_info = ToolchainInfo {
            rustc_release: "1.101.0-nightly".to_string(),
            commit_hash: "1c3a6506966e21845b31de0b075d2527660db132".to_string(),
            commit_date: "2026-11-02".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "23.1.5".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        };
        let mut list = vec![DiscoveredToolchain {
            info: base_info.clone(),
            rustc_bin: PathBuf::from("/opt/nightly/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        }];

        let mut second_info = base_info;
        second_info.cgu_sharding_supported = true;
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: second_info,
                rustc_bin: PathBuf::from("/opt/nightly/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: Some(PathBuf::from("/cache/libshardc_codegen.so")),
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: Some("nightly-2026-11-03".to_string()),
            },
        );

        assert_eq!(list.len(), 1);
        assert!(list[0].info.cgu_sharding_supported);
        assert_eq!(
            list[0].cgu_plugin_path.as_deref(),
            Some(Path::new("/cache/libshardc_codegen.so"))
        );
        assert_eq!(
            list[0].rustup_toolchain_name.as_deref(),
            Some("nightly-2026-11-03")
        );

        // Merging an entry without plugin/name must not overwrite existing values.
        let third_info = ToolchainInfo {
            cgu_sharding_supported: false,
            ..list[0].info.clone()
        };
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: third_info,
                rustc_bin: PathBuf::from("/opt/nightly/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert!(list[0].info.cgu_sharding_supported);
        assert_eq!(
            list[0].cgu_plugin_path.as_deref(),
            Some(Path::new("/cache/libshardc_codegen.so"))
        );
        assert_eq!(
            list[0].rustup_toolchain_name.as_deref(),
            Some("nightly-2026-11-03")
        );
    }

    #[test]
    fn toolchain_try_install_rustc_dev_rejects_invalid_spec() {
        assert!(!try_install_rustc_dev_component("--bad"));
        assert!(!try_install_rustc_dev_component(""));
        assert!(!try_install_rustc_dev_component("a..b"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_native_linker_available_matches_host_cc() {
        let expected = detect_glibc_version().is_some()
            && (Path::new("/usr/bin/cc").exists() || Path::new("/bin/cc").exists());
        assert_eq!(probe_native_linker_available(), expected);
    }

    #[test]
    fn probe_lld_for_toolchain_prefers_rust_lld_then_gcc_ld_and_merge_ors_flag() {
        let dir = tempfile::TempDir::new().unwrap();
        let sysroot = dir.path();
        let host = "x86_64-unknown-linux-gnu";
        let rust_lld = sysroot
            .join("lib")
            .join("rustlib")
            .join(host)
            .join("bin")
            .join("rust-lld");
        let gcc_ld = sysroot
            .join("lib")
            .join("rustlib")
            .join(host)
            .join("bin")
            .join("gcc-ld")
            .join("ld.lld");
        std::fs::create_dir_all(gcc_ld.parent().unwrap()).unwrap();
        std::fs::write(&gcc_ld, b"ld").unwrap();
        assert_eq!(probe_lld_for_toolchain(sysroot, host), Some(gcc_ld.clone()));

        std::fs::create_dir_all(rust_lld.parent().unwrap()).unwrap();
        std::fs::write(&rust_lld, b"rust-lld").unwrap();
        assert_eq!(probe_lld_for_toolchain(sysroot, host), Some(rust_lld.clone()));

        let base_info = ToolchainInfo {
            rustc_release: "1.88.0".to_string(),
            commit_hash: "abc123".to_string(),
            commit_date: "2025-06-23".to_string(),
            host_triple: host.to_string(),
            llvm_version: "20.1.5".to_string(),
            target_triples: vec![host.to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        };
        let mut list = vec![DiscoveredToolchain {
            info: base_info.clone(),
            rustc_bin: PathBuf::from("/opt/tc/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        }];
        let mut with_lld = base_info;
        with_lld.supports_sysroot_lld_linking = true;
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: with_lld,
                rustc_bin: PathBuf::from("/opt/tc/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: Some(rust_lld.clone()),
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert_eq!(list.len(), 1);
        assert!(list[0].info.supports_sysroot_lld_linking);
        assert_eq!(list[0].lld_bin, Some(rust_lld));
    }

    #[test]
    fn probe_lld_bins_distinguishes_rust_lld_from_gcc_ld_lld_and_merges_darwin_capability() {
        assert!(is_darwin_target("aarch64-apple-darwin"));
        assert!(is_darwin_target("x86_64-apple-darwin"));
        assert!(!is_darwin_target("x86_64-unknown-linux-gnu"));
        assert!(!is_darwin_target("aarch64-unknown-linux-musl"));

        let dir = tempfile::TempDir::new().unwrap();
        let sysroot = dir.path().join("sysroot");
        let host = "x86_64-unknown-linux-gnu";

        // 1. Empty sysroot with empty system candidates yields None for all.
        assert_eq!(
            probe_lld_bins_with_system_candidates(&sysroot, host, &[], &[], &[]),
            ProbedLldBins {
                gnu_lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                supports_bundled_rust_lld: false,
                supports_dtlto_distributor: false,
            }
        );

        // 2. gcc-ld/ld.lld satisfies GNU only, NEVER Darwin or MSVC.
        let gcc_ld = sysroot
            .join("lib")
            .join("rustlib")
            .join(host)
            .join("bin")
            .join("gcc-ld")
            .join("ld.lld");
        std::fs::create_dir_all(gcc_ld.parent().unwrap()).unwrap();
        std::fs::write(&gcc_ld, b"gnu-ld").unwrap();
        assert_eq!(
            probe_lld_bins_with_system_candidates(&sysroot, host, &[], &[], &[]),
            ProbedLldBins {
                gnu_lld_bin: Some(gcc_ld.clone()),
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                supports_bundled_rust_lld: true,
                supports_dtlto_distributor: false,
            }
        );

        // 3. System ld64.lld satisfies Darwin when present while GNU stays gcc-ld/ld.lld,
        // and system ld.lld satisfies GNU only when gcc-ld/ld.lld is absent.
        let sys_bin = dir.path().join("usr_bin");
        std::fs::create_dir_all(&sys_bin).unwrap();
        let sys_ld_lld = sys_bin.join("ld.lld");
        let sys_ld64_lld = sys_bin.join("ld64.lld");
        std::fs::write(&sys_ld_lld, b"sys-gnu").unwrap();
        std::fs::write(&sys_ld64_lld, b"sys-darwin").unwrap();
        assert_eq!(
            probe_lld_bins_with_system_candidates(
                &sysroot,
                host,
                &[sys_ld_lld.as_path()],
                &[sys_ld64_lld.as_path()],
                &[],
            ),
            ProbedLldBins {
                gnu_lld_bin: Some(gcc_ld),
                darwin_lld_bin: Some(sys_ld64_lld.clone()),
                msvc_lld_bin: None,
                supports_bundled_rust_lld: true,
                supports_dtlto_distributor: false,
            }
        );
        // If only gnu system candidate is given as darwin candidate? No, test that ld.lld alone
        // with empty darwin candidates still produces darwin_lld_bin == None.
        let bare_sysroot = dir.path().join("bare-sysroot");
        assert_eq!(
            probe_lld_bins_with_system_candidates(
                &bare_sysroot,
                host,
                &[sys_ld_lld.as_path()],
                &[],
                &[],
            ),
            ProbedLldBins {
                gnu_lld_bin: Some(sys_ld_lld),
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                supports_bundled_rust_lld: false,
                supports_dtlto_distributor: false,
            }
        );

        // 4. rust-lld satisfies BOTH GNU and Darwin and takes precedence over gcc-ld/ld.lld and ld64.lld.
        let rust_lld = sysroot
            .join("lib")
            .join("rustlib")
            .join(host)
            .join("bin")
            .join("rust-lld");
        std::fs::create_dir_all(rust_lld.parent().unwrap()).unwrap();
        std::fs::write(&rust_lld, b"rust-lld").unwrap();
        assert_eq!(
            probe_lld_bins_with_system_candidates(
                &sysroot,
                host,
                &[],
                &[sys_ld64_lld.as_path()],
                &[],
            ),
            ProbedLldBins {
                gnu_lld_bin: Some(rust_lld.clone()),
                darwin_lld_bin: Some(rust_lld.clone()),
                msvc_lld_bin: None,
                supports_bundled_rust_lld: true,
                supports_dtlto_distributor: false,
            }
        );

        // 5. merge_toolchain_into OR-merges supports_darwin_lld_linking and preserves darwin_lld_bin.
        let base_info = ToolchainInfo {
            rustc_release: "1.88.0".to_string(),
            commit_hash: "abc123".to_string(),
            commit_date: "2025-06-23".to_string(),
            host_triple: host.to_string(),
            llvm_version: "20.1.5".to_string(),
            target_triples: vec![host.to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        };
        let mut list = vec![DiscoveredToolchain {
            info: base_info.clone(),
            rustc_bin: PathBuf::from("/opt/tc/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        }];
        let mut darwin_info = base_info.clone();
        darwin_info.supports_sysroot_lld_linking = true;
        darwin_info.supports_darwin_lld_linking = true;
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: darwin_info,
                rustc_bin: PathBuf::from("/opt/tc/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: Some(rust_lld.clone()),
                darwin_lld_bin: Some(rust_lld.clone()),
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert!(list[0].info.supports_darwin_lld_linking);
        assert_eq!(list[0].darwin_lld_bin, Some(rust_lld.clone()));

        // Merging a toolchain without darwin lld must not clobber existing darwin capability.
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: base_info.clone(),
                rustc_bin: PathBuf::from("/opt/tc/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert!(list[0].info.supports_darwin_lld_linking);
        assert_eq!(list[0].darwin_lld_bin, Some(rust_lld));

        // 6. merge_toolchain_into OR-merges supports_msvc_lld_linking and preserves msvc_lld_bin.
        let msvc_lld = PathBuf::from("/usr/bin/lld-link");
        let mut msvc_info = base_info.clone();
        msvc_info.supports_msvc_lld_linking = true;
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: msvc_info,
                rustc_bin: PathBuf::from("/opt/tc/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: Some(msvc_lld.clone()),
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert!(list[0].info.supports_msvc_lld_linking);
        assert_eq!(list[0].msvc_lld_bin, Some(msvc_lld.clone()));

        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: base_info,
                rustc_bin: PathBuf::from("/opt/tc/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert!(list[0].info.supports_msvc_lld_linking);
        assert_eq!(list[0].msvc_lld_bin, Some(msvc_lld));
    }

    #[test]
    fn toolchain_merge_into_preserves_bitcode_sharding_and_dedups_llvm_targets() {
        let base_info = ToolchainInfo {
            rustc_release: "1.99.1".to_string(),
            commit_hash: "abc123".to_string(),
            commit_date: "2026-01-01".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1.0".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: vec!["x86_64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        };
        let mut list = vec![DiscoveredToolchain {
            info: base_info.clone(),
            rustc_bin: PathBuf::from("/opt/tc/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        }];

        let mut second_info = base_info;
        second_info.bitcode_sharding_supported = true;
        second_info.llvm_targets = vec!["x86_64".to_string(), "aarch64".to_string()];
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: second_info,
                rustc_bin: PathBuf::from("/opt/tc/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: Some(PathBuf::from("/opt/tc/lib/libLLVM.so.21")),
                rustup_toolchain_name: None,
            },
        );

        assert_eq!(list.len(), 1);
        assert!(list[0].info.bitcode_sharding_supported);
        assert_eq!(
            list[0].info.llvm_targets,
            vec!["x86_64".to_string(), "aarch64".to_string()]
        );
        assert_eq!(
            list[0].llvm_lib_path.as_deref(),
            Some(Path::new("/opt/tc/lib/libLLVM.so.21"))
        );

        // Merging an entry without bitcode support/path must not clobber existing values.
        let third_info = ToolchainInfo {
            bitcode_sharding_supported: false,
            llvm_targets: vec!["aarch64".to_string(), "riscv64".to_string()],
            ..list[0].info.clone()
        };
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: third_info,
                rustc_bin: PathBuf::from("/opt/tc/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert!(list[0].info.bitcode_sharding_supported);
        assert_eq!(
            list[0].info.llvm_targets,
            vec![
                "x86_64".to_string(),
                "aarch64".to_string(),
                "riscv64".to_string(),
            ]
        );
        assert_eq!(
            list[0].llvm_lib_path.as_deref(),
            Some(Path::new("/opt/tc/lib/libLLVM.so.21"))
        );
    }

    #[test]
    fn llvm_version_supports_bitcode_sharding_checks_major_ge_18() {
        assert!(llvm_version_supports_bitcode_sharding("18.1.8"));
        assert!(llvm_version_supports_bitcode_sharding("22.1.0"));
        assert!(llvm_version_supports_bitcode_sharding(
            "23.1.0-rust-1.99.1-stable"
        ));
        assert!(!llvm_version_supports_bitcode_sharding(""));
        assert!(!llvm_version_supports_bitcode_sharding("17.0.6"));
        assert!(!llvm_version_supports_bitcode_sharding("unknown"));
    }

    #[test]
    fn parse_z_help_supports_threads_matches_nightly_format_and_rejects_unrelated() {
        let nightly_help = "\
Available unstable options:

    -Z thinlto                -- enable ThinLTO if possible
    -Z threads=val            -- use a thread pool with N threads
";
        assert!(parse_z_help_supports_threads(nightly_help));
        assert!(parse_z_help_supports_threads(
            "    -Z                                       threads=val -- use `--jobs-frontend` instead\n"
        ));
        assert!(parse_z_help_supports_threads("    -Z threads val -- docs\n"));
        assert!(parse_z_help_supports_threads("  threads=val -- use a thread pool\n"));
        assert!(parse_z_help_supports_threads("  threads val -- use a thread pool\n"));

        assert!(!parse_z_help_supports_threads(
            "    -Z                              has-thread-local=val -- docs\n"
        ));
        assert!(!parse_z_help_supports_threads("    -Z thinlto -- enable ThinLTO\n"));
        assert!(!parse_z_help_supports_threads("    -Z thread-pool=4\n"));
        assert!(!parse_z_help_supports_threads(""));

        // Non-nightly release must return false immediately without spawning rustc.
        assert!(!probe_parallel_frontend_support(
            Path::new("/nonexistent/shardc_rustc"),
            "1.86.0"
        ));
    }

    #[test]
    fn merge_into_existing_ors_parallel_frontend_supported() {
        let base_info = ToolchainInfo {
            rustc_release: "1.101.0-nightly".to_string(),
            commit_hash: "abc123".to_string(),
            commit_date: "2026-11-02".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "23.1.5".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        };
        let mut list = vec![DiscoveredToolchain {
            info: base_info.clone(),
            rustc_bin: PathBuf::from("/opt/nightly/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        }];

        let mut second_info = base_info;
        second_info.parallel_frontend_supported = true;
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: second_info,
                rustc_bin: PathBuf::from("/opt/nightly/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert_eq!(list.len(), 1);
        assert!(list[0].info.parallel_frontend_supported);

        let third_info = ToolchainInfo {
            parallel_frontend_supported: false,
            ..list[0].info.clone()
        };
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: third_info,
                rustc_bin: PathBuf::from("/opt/nightly/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert!(list[0].info.parallel_frontend_supported);
    }

    #[test]
    fn probe_cranelift_for_toolchain_detects_so_and_dylib_and_ignores_unrelated() {
        let dir = tempfile::tempdir().expect("tempdir");
        let linux_sysroot = dir.path().join("linux-sysroot");
        let linux_host = "x86_64-unknown-linux-gnu";
        assert!(!probe_cranelift_for_toolchain(&linux_sysroot, linux_host));

        let linux_backends = linux_sysroot
            .join("lib")
            .join("rustlib")
            .join(linux_host)
            .join("codegen-backends");
        std::fs::create_dir_all(&linux_backends).unwrap();
        std::fs::write(linux_backends.join("librustc_codegen_llvm.so"), b"elf").unwrap();
        assert!(!probe_cranelift_for_toolchain(&linux_sysroot, linux_host));

        // Subdirectory matching the name must not count as a shared library file.
        std::fs::create_dir_all(linux_backends.join("librustc_codegen_cranelift.so")).unwrap();
        assert!(!probe_cranelift_for_toolchain(&linux_sysroot, linux_host));

        std::fs::write(
            linux_backends.join("librustc_codegen_cranelift-1.101.0-nightly.so"),
            b"elf",
        )
        .unwrap();
        assert!(probe_cranelift_for_toolchain(&linux_sysroot, linux_host));

        let mac_sysroot = dir.path().join("mac-sysroot");
        let mac_host = "aarch64-apple-darwin";
        let mac_backends = mac_sysroot
            .join("lib")
            .join("rustlib")
            .join(mac_host)
            .join("codegen-backends");
        std::fs::create_dir_all(&mac_backends).unwrap();
        std::fs::write(
            mac_backends.join("librustc_codegen_cranelift-1.101.0-nightly.dylib"),
            b"macho",
        )
        .unwrap();
        assert!(probe_cranelift_for_toolchain(&mac_sysroot, mac_host));
    }

    #[test]
    fn merge_into_existing_ors_cranelift_supported() {
        let base_info = ToolchainInfo {
            rustc_release: "1.101.0-nightly".to_string(),
            commit_hash: "abc123".to_string(),
            commit_date: "2026-11-02".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "23.1.5".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        };
        let mut list = vec![DiscoveredToolchain {
            info: base_info.clone(),
            rustc_bin: PathBuf::from("/opt/nightly/bin/rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        }];

        let mut second_info = base_info;
        second_info.cranelift_supported = true;
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: second_info,
                rustc_bin: PathBuf::from("/opt/nightly/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert_eq!(list.len(), 1);
        assert!(list[0].info.cranelift_supported);

        let third_info = ToolchainInfo {
            cranelift_supported: false,
            ..list[0].info.clone()
        };
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: third_info,
                rustc_bin: PathBuf::from("/opt/nightly/bin/rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert!(list[0].info.cranelift_supported);
    }

    #[test]
    fn try_install_cranelift_component_rejects_invalid_toolchain_spec() {
        assert!(!try_install_cranelift_component(""));
        assert!(!try_install_cranelift_component("nightly 2026-11-03"));
        assert!(!try_install_cranelift_component("../nightly-2026-11-03"));
        assert!(!try_install_cranelift_component("nightly;echo"));
        assert!(!try_install_cranelift_component("nightly&&id"));
    }

    #[cfg(unix)]
    #[test]
    fn discover_darwin_dsymutil_and_llvm_ar_find_installed_and_fail_closed_on_missing_configured_path()
    {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");

        // Empty explicit path must fail closed without falling back to system PATH.
        assert_eq!(discover_darwin_dsymutil(Some(Path::new(""))), None);
        assert_eq!(discover_darwin_llvm_ar(Some(Path::new(""))), None);

        // Missing explicit path must fail closed without falling back to system tools.
        let missing = dir.path().join("does-not-exist-tool");
        assert_eq!(discover_darwin_dsymutil(Some(&missing)), None);
        assert_eq!(discover_darwin_llvm_ar(Some(&missing)), None);

        // Failing explicit executable (--version exits 1) must fail closed.
        let failing_bin = dir.path().join("failing-tool");
        std::fs::write(&failing_bin, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&failing_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(discover_darwin_dsymutil(Some(&failing_bin)), None);
        assert_eq!(discover_darwin_llvm_ar(Some(&failing_bin)), None);

        // Working explicit executable succeeds and returns canonicalized path via symlink.
        let ok_real = dir.path().join("ok-tool-real");
        std::fs::write(&ok_real, "#!/bin/sh\necho 'LLVM version 21.0'\nexit 0\n").unwrap();
        std::fs::set_permissions(&ok_real, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ok_link = dir.path().join("ok-tool-link");
        std::os::unix::fs::symlink(&ok_real, &ok_link).unwrap();
        let canon_real = std::fs::canonicalize(&ok_real).unwrap();
        assert_eq!(
            discover_darwin_dsymutil(Some(&ok_link)).as_deref(),
            Some(canon_real.as_path())
        );
        assert_eq!(
            discover_darwin_llvm_ar(Some(&ok_link)).as_deref(),
            Some(canon_real.as_path())
        );

        // Auto-discovery on Linux test host finds installed dsymutil / llvm-ar if present.
        let found_dsymutil = discover_darwin_dsymutil(None);
        if std::path::Path::new("/usr/bin/dsymutil-21").exists()
            || std::path::Path::new("/usr/bin/dsymutil").exists()
        {
            assert!(
                found_dsymutil.is_some(),
                "expected discover_darwin_dsymutil(None) to find installed dsymutil"
            );
        }
        let found_llvm_ar = discover_darwin_llvm_ar(None);
        if std::path::Path::new("/usr/bin/llvm-ar-21").exists()
            || std::path::Path::new("/usr/bin/llvm-ar").exists()
        {
            assert!(
                found_llvm_ar.is_some(),
                "expected discover_darwin_llvm_ar(None) to find installed llvm-ar"
            );
        }
    }

    #[test]
    fn parse_rustup_toolchain_list_floating_specs_and_uninstall_validation() {
        assert!(parse_rustup_toolchain_list_output("no installed toolchains\n\n").is_empty());

        let list_out = "\
stable-x86_64-unknown-linux-gnu (default)
1.99.1-x86_64-unknown-linux-gnu (override)
nightly-2026-11-03-x86_64-unknown-linux-gnu

";
        let parsed = parse_rustup_toolchain_list_output(list_out);
        assert_eq!(
            parsed,
            HashSet::from([
                "stable-x86_64-unknown-linux-gnu".to_string(),
                "1.99.1-x86_64-unknown-linux-gnu".to_string(),
                "nightly-2026-11-03-x86_64-unknown-linux-gnu".to_string(),
            ])
        );

        assert!(is_floating_channel_spec("stable"));
        assert!(is_floating_channel_spec("beta"));
        assert!(is_floating_channel_spec("nightly"));
        assert!(is_floating_channel_spec("stable-x86_64-unknown-linux-gnu"));
        assert!(is_floating_channel_spec("beta-x86_64-unknown-linux-gnu"));
        assert!(is_floating_channel_spec("nightly-x86_64-unknown-linux-gnu"));
        assert!(!is_floating_channel_spec("nightly-2026-11-03"));
        assert!(!is_floating_channel_spec("nightly-2026-11-03-x86_64-unknown-linux-gnu"));
        assert!(!is_floating_channel_spec("beta-2026-11-03"));
        assert!(!is_floating_channel_spec("1.99.1"));
        assert!(!is_floating_channel_spec("1.99.1-x86_64-unknown-linux-gnu"));

        let floating_only_req = crate::proto::InstallToolchain {
            rustc_release: "1.101.0-nightly".to_string(),
            commit_hash: "1c3a6506966e21845b31de0b075d2527660db132".to_string(),
            commit_date: "not-a-date".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            rustup_toolchain_hint: Some("nightly".to_string()),
            requires_host_abi: false,
            require_cranelift: false,
            require_clippy: false,
        };
        assert!(!validate_install_toolchain_request(&floating_only_req, false));
        assert!(validate_install_toolchain_request(&floating_only_req, true));

        let valid_req = crate::proto::InstallToolchain {
            rustc_release: "1.99.1".to_string(),
            commit_date: "2026-09-01".to_string(),
            rustup_toolchain_hint: Some("stable".to_string()),
            ..floating_only_req.clone()
        };
        assert!(validate_install_toolchain_request(&valid_req, false));

        let unknown_commit_req = crate::proto::InstallToolchain {
            commit_hash: "unknown".to_string(),
            ..valid_req.clone()
        };
        assert!(!validate_install_toolchain_request(&unknown_commit_req, false));
        assert!(!validate_install_toolchain_request(&unknown_commit_req, true));

        let bad_target_req = crate::proto::InstallToolchain {
            target_triple: "--bad-flag".to_string(),
            ..valid_req
        };
        assert!(!validate_install_toolchain_request(&bad_target_req, false));

        assert!(uninstall_toolchain_blocking("--bad-flag").is_err());
        assert!(uninstall_toolchain_blocking("1.99..1").is_err());
        assert!(uninstall_toolchain_blocking("").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn probe_clippy_and_merge_and_install_validation() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let sysroot = dir.path().join("sysroot");
        let bin_dir = sysroot.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();

        // Missing clippy-driver returns None.
        assert_eq!(probe_clippy_for_toolchain(&sysroot), None);

        // Non-executable clippy-driver returns None.
        let clippy_path = bin_dir.join("clippy-driver");
        std::fs::write(&clippy_path, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&clippy_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(probe_clippy_for_toolchain(&sysroot), None);

        // Executable clippy-driver returns Some(clippy_path).
        std::fs::set_permissions(&clippy_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            probe_clippy_for_toolchain(&sysroot),
            Some(clippy_path.clone())
        );

        // merge_into_existing ORs clippy_supported and fills/preserves clippy_bin.
        let base_info = ToolchainInfo {
            rustc_release: "1.99.1".to_string(),
            commit_hash: "abc123".to_string(),
            commit_date: "2026-09-01".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "22.0.0".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        };
        let mut list = vec![DiscoveredToolchain {
            info: base_info.clone(),
            rustc_bin: bin_dir.join("rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        }];

        let mut with_clippy = base_info.clone();
        with_clippy.clippy_supported = true;
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: with_clippy,
                rustc_bin: bin_dir.join("rustc"),
                clippy_bin: Some(clippy_path.clone()),
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert!(list[0].info.clippy_supported);
        assert_eq!(list[0].clippy_bin, Some(clippy_path.clone()));

        // Merging an entry without clippy_supported / clippy_bin must not clobber existing values.
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: base_info,
                rustc_bin: bin_dir.join("rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert!(list[0].info.clippy_supported);
        assert_eq!(list[0].clippy_bin, Some(clippy_path));

        // try_install_clippy_component rejects untrusted toolchain specs before spawning rustup.
        assert!(!try_install_clippy_component(""));
        assert!(!try_install_clippy_component("--bad"));
        assert!(!try_install_clippy_component("../nightly-2026-11-03"));
        assert!(!try_install_clippy_component("nightly 2026-11-03"));
        assert!(!try_install_clippy_component("nightly;echo"));

        assert_eq!(list[0].sysroot(), Some(sysroot.as_path()));
        let bare = DiscoveredToolchain {
            rustc_bin: PathBuf::from("rustc"),
            ..list[0].clone()
        };
        assert_eq!(bare.sysroot(), None);
    }

    #[cfg(unix)]
    #[test]
    fn install_toolchain_blocking_disables_rustup_auto_install_on_which_probe() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let toolchains_dir = root.join("toolchains");
        let log_file = root.join("rustup.log");
        let fake_rustup = root.join("fake-rustup");

        let commit = "1c3a6506966e21845b31de0b075d2527660db132";
        let script = format!(
            r#"#!/bin/sh
set -eu
ROOT="{root}"
LOG="{log}"
echo "auto=${{RUSTUP_AUTO_INSTALL:-unset}} args=$*" >> "$LOG"

create_tc() {{
  spec="$1"
  canon="${{spec}}-x86_64-unknown-linux-gnu"
  sysroot="$ROOT/toolchains/$canon"
  mkdir -p "$sysroot/bin"
  cat > "$sysroot/bin/rustc" <<'RUSTC'
#!/bin/sh
case "$*" in
  "-vV")
    echo "rustc 1.101.0-nightly (1c3a65069 2026-11-02)"
    echo "binary: rustc"
    echo "commit-hash: {commit}"
    echo "commit-date: 2026-11-02"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.101.0-nightly"
    echo "LLVM version: 23.1.5"
    ;;
  "--print sysroot")
    dirname "$(dirname "$0")"
    ;;
  *) exit 1 ;;
esac
RUSTC
  chmod +x "$sysroot/bin/rustc"
}}

case "$1" in
  which)
    spec="$3"
    canon="${{spec}}-x86_64-unknown-linux-gnu"
    bin="$ROOT/toolchains/$canon/bin/rustc"
    if [ -x "$bin" ]; then
      echo "$bin"
      exit 0
    fi
    # Simulate rustup >= 1.28 auto-install when RUSTUP_AUTO_INSTALL != 0.
    if [ "${{RUSTUP_AUTO_INSTALL:-1}}" != "0" ]; then
      create_tc "$spec"
      echo "$bin"
      exit 0
    fi
    exit 1
    ;;
  toolchain)
    case "$2" in
      list)
        if [ -d "$ROOT/toolchains" ]; then
          ls -1 "$ROOT/toolchains"
        else
          echo "no installed toolchains"
        fi
        ;;
      install)
        create_tc "$3"
        ;;
      uninstall)
        rm -rf "$ROOT/toolchains/$3" "$ROOT/toolchains/$3-x86_64-unknown-linux-gnu"
        ;;
      *) exit 1 ;;
    esac
    ;;
  target)
    if [ "$2" = "list" ]; then
      echo "x86_64-unknown-linux-gnu"
    fi
    ;;
  *) exit 1 ;;
esac
"#,
            root = root.display(),
            log = log_file.display(),
            commit = commit,
        );
        std::fs::create_dir_all(&toolchains_dir).unwrap();
        write_exec_script_via_child(&fake_rustup, &script);

        let req = crate::proto::InstallToolchain {
            rustc_release: "1.101.0-nightly".to_string(),
            commit_hash: commit.to_string(),
            commit_date: "2026-11-02".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            rustup_toolchain_hint: Some("nightly".to_string()),
            requires_host_abi: false,
            require_cranelift: false,
            require_clippy: false,
        };

        let installed = install_toolchain_blocking_with_bin(&fake_rustup, &req, None)
            .expect("install should not error")
            .expect("install should find and install nightly-2026-11-03");
        assert_eq!(installed.info.commit_hash, commit);
        assert_eq!(
            installed.rustup_toolchain_name.as_deref(),
            Some("nightly-2026-11-03-x86_64-unknown-linux-gnu")
        );

        let log = std::fs::read_to_string(&log_file).unwrap();
        assert!(
            log.lines().all(|line| line.starts_with("auto=0 ")),
            "every rustup invocation must pass RUSTUP_AUTO_INSTALL=0:\n{log}"
        );
        assert!(
            log.contains("args=toolchain install nightly-2026-11-03 --profile minimal --no-self-update"),
            "expected explicit minimal install of nightly-2026-11-03:\n{log}"
        );
        assert!(
            !log.contains("nightly-2026-11-02"),
            "should not probe fallback date once nightly-2026-11-03 matches:\n{log}"
        );
    }

    #[cfg(unix)]
    fn write_exec_script_via_child(path: &Path, content: &str) {
        use std::io::Write as _;
        use std::process::Stdio;
        // Write via a short-lived child process so the test runner never holds a write FD
        // on the script that a concurrent test thread's fork() could inherit (ETXTBSY).
        let mut child = Command::new("sh")
            .args([
                "-c",
                r#"cat > "$1" && chmod 0755 "$1""#,
                "_",
                path.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .spawn()
            .expect("spawn sh to write test script");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(content.as_bytes())
            .expect("write test script");
        let status = child.wait().expect("wait sh");
        assert!(
            status.success(),
            "failed to write test script {}",
            path.display()
        );
    }

    #[cfg(unix)]
    #[test]
    fn install_toolchain_blocking_reuses_existing_matching_and_skips_mismatched_without_clobber() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let toolchains_dir = root.join("toolchains");
        let log_file = root.join("rustup.log");
        let fake_rustup = root.join("fake-rustup");

        let write_fake_rustc = |sysroot: &Path, commit: &str| {
            std::fs::create_dir_all(sysroot.join("bin")).unwrap();
            let rustc = sysroot.join("bin").join("rustc");
            let content = format!(
                r#"#!/bin/sh
case "$*" in
  "-vV")
    echo "rustc 1.101.0-nightly (abc 2026-11-02)"
    echo "binary: rustc"
    echo "commit-hash: {commit}"
    echo "commit-date: 2026-11-02"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.101.0-nightly"
    echo "LLVM version: 23.1.5"
    ;;
  "--print sysroot")
    dirname "$(dirname "$0")"
    ;;
  *) exit 1 ;;
esac
"#
            );
            write_exec_script_via_child(&rustc, &content);
        };

        let matching_commit = "1c3a6506966e21845b31de0b075d2527660db132";
        let mismatched_commit = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

        // Pre-populate nightly-2026-11-03 with a mismatched commit and nightly-2026-11-02 with the matching commit.
        let tc_mismatch = toolchains_dir.join("nightly-2026-11-03-x86_64-unknown-linux-gnu");
        let tc_match = toolchains_dir.join("nightly-2026-11-02-x86_64-unknown-linux-gnu");
        write_fake_rustc(&tc_mismatch, mismatched_commit);
        write_fake_rustc(&tc_match, matching_commit);

        let script = format!(
            r#"#!/bin/sh
set -eu
ROOT="{root}"
LOG="{log}"
echo "auto=${{RUSTUP_AUTO_INSTALL:-unset}} args=$*" >> "$LOG"
case "$1" in
  which)
    spec="$3"
    bin="$ROOT/toolchains/${{spec}}-x86_64-unknown-linux-gnu/bin/rustc"
    if [ -x "$bin" ]; then
      echo "$bin"
      exit 0
    fi
    exit 1
    ;;
  toolchain)
    case "$2" in
      list) ls -1 "$ROOT/toolchains" ;;
      install|uninstall)
        echo "UNEXPECTED_$2" >> "$LOG"
        exit 1
        ;;
      *) exit 1 ;;
    esac
    ;;
  target)
    if [ "$2" = "list" ]; then
      echo "x86_64-unknown-linux-gnu"
    fi
    ;;
  *) exit 1 ;;
esac
"#,
            root = root.display(),
            log = log_file.display(),
        );
        write_exec_script_via_child(&fake_rustup, &script);

        let req = crate::proto::InstallToolchain {
            rustc_release: "1.101.0-nightly".to_string(),
            commit_hash: matching_commit.to_string(),
            commit_date: "2026-11-02".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            rustup_toolchain_hint: None,
            requires_host_abi: false,
            require_cranelift: false,
            require_clippy: false,
        };

        let reused = install_toolchain_blocking_with_bin(&fake_rustup, &req, None)
            .expect("reuse should succeed")
            .expect("should reuse matching pre-existing nightly-2026-11-02");
        assert_eq!(reused.info.commit_hash, matching_commit);
        assert_eq!(
            reused.rustup_toolchain_name.as_deref(),
            Some("nightly-2026-11-02-x86_64-unknown-linux-gnu")
        );

        let log = std::fs::read_to_string(&log_file).unwrap();
        assert!(!log.contains("UNEXPECTED_"), "must not install or uninstall existing toolchains:\n{log}");
        assert!(tc_mismatch.exists(), "mismatched pre-existing toolchain must not be deleted");
    }

    #[cfg(unix)]
    #[test]
    fn probe_rustdoc_and_merge() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let sysroot = dir.path().join("sysroot");
        let bin_dir = sysroot.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();

        // Missing rustdoc returns None.
        assert_eq!(probe_rustdoc_for_toolchain(&sysroot), None);

        // Non-executable rustdoc returns None.
        let rustdoc_path = bin_dir.join("rustdoc");
        std::fs::write(&rustdoc_path, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&rustdoc_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(probe_rustdoc_for_toolchain(&sysroot), None);

        // Executable rustdoc returns Some(rustdoc_path).
        std::fs::set_permissions(&rustdoc_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            probe_rustdoc_for_toolchain(&sysroot),
            Some(rustdoc_path.clone())
        );

        // merge_into_existing ORs rustdoc_supported and fills/preserves rustdoc_bin.
        let base_info = ToolchainInfo {
            rustc_release: "1.99.1".to_string(),
            commit_hash: "abc123".to_string(),
            commit_date: "2026-09-01".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "22.0.0".to_string(),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        };
        let mut list = vec![DiscoveredToolchain {
            info: base_info.clone(),
            rustc_bin: bin_dir.join("rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: None,
        }];

        let mut with_rustdoc = base_info.clone();
        with_rustdoc.rustdoc_supported = true;
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: with_rustdoc,
                rustc_bin: bin_dir.join("rustc"),
                clippy_bin: None,
                rustdoc_bin: Some(rustdoc_path.clone()),
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert!(list[0].info.rustdoc_supported);
        assert_eq!(list[0].rustdoc_bin, Some(rustdoc_path.clone()));

        // Merging an entry without rustdoc_supported / rustdoc_bin must not clobber existing values.
        merge_toolchain_into(
            &mut list,
            DiscoveredToolchain {
                info: base_info,
                rustc_bin: bin_dir.join("rustc"),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: None,
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: None,
                rustup_toolchain_name: None,
            },
        );
        assert!(list[0].info.rustdoc_supported);
        assert_eq!(list[0].rustdoc_bin, Some(rustdoc_path));
    }

    #[test]
    fn find_static_lib_in_dir_resolves_msvc_lib_fallback_a_verbatim_and_case_insensitive() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        // Unsafe names produce no candidates and never resolve.
        assert!(static_lib_candidate_filenames("", false, "x86_64-pc-windows-msvc").is_empty());
        assert!(static_lib_candidate_filenames("..", false, "x86_64-pc-windows-msvc").is_empty());
        assert!(static_lib_candidate_filenames("a/b", false, "x86_64-pc-windows-msvc").is_empty());
        assert!(
            static_lib_candidate_filenames("a\\b", false, "x86_64-pc-windows-msvc").is_empty()
        );

        assert!(is_windows_msvc_target("x86_64-pc-windows-msvc"));
        assert!(is_windows_msvc_target("aarch64-pc-windows-msvc"));
        assert!(!is_windows_msvc_target("x86_64-pc-windows-gnu"));
        assert!(!is_windows_msvc_target("x86_64-unknown-linux-gnu"));

        assert_eq!(
            static_lib_candidate_filenames("foo", false, "x86_64-pc-windows-msvc"),
            vec!["foo.lib", "libfoo.a"]
        );
        assert_eq!(
            static_lib_candidate_filenames("foo.LIB", false, "x86_64-pc-windows-msvc"),
            vec!["foo.LIB", "libfoo.LIB.a"]
        );
        assert_eq!(
            static_lib_candidate_filenames("foo", false, "x86_64-unknown-linux-gnu"),
            vec!["libfoo.a"]
        );
        assert_eq!(
            static_lib_candidate_filenames("custom.obj", true, "x86_64-pc-windows-msvc"),
            vec!["custom.obj"]
        );

        // Directories named `dirlib.lib` are ignored.
        std::fs::create_dir(dir.join("dirlib.lib")).unwrap();
        assert_eq!(
            find_static_lib_in_dir(dir, "dirlib", false, "x86_64-pc-windows-msvc"),
            None
        );

        // Precedence on windows-msvc: `<name>.lib` wins over `lib<name>.a`.
        std::fs::write(dir.join("libpref.a"), b"a").unwrap();
        assert_eq!(
            find_static_lib_in_dir(dir, "pref", false, "x86_64-pc-windows-msvc").as_deref(),
            Some("libpref.a")
        );
        std::fs::write(dir.join("pref.lib"), b"lib").unwrap();
        assert_eq!(
            find_static_lib_in_dir(dir, "pref", false, "x86_64-pc-windows-msvc").as_deref(),
            Some("pref.lib")
        );

        // Non-msvc ignores `.lib` and requires exact case `lib<name>.a`.
        std::fs::write(dir.join("onlylib.lib"), b"lib").unwrap();
        assert_eq!(
            find_static_lib_in_dir(dir, "onlylib", false, "x86_64-unknown-linux-gnu"),
            None
        );
        std::fs::write(dir.join("LIBUPPER.A"), b"a").unwrap();
        assert_eq!(
            find_static_lib_in_dir(dir, "upper", false, "x86_64-unknown-linux-gnu"),
            None
        );

        // Case-insensitive lookup on windows-msvc finds uppercase `.LIB` (and verbatim).
        std::fs::write(dir.join("MYWIN.LIB"), b"win").unwrap();
        assert_eq!(
            find_static_lib_in_dir(dir, "mywin", false, "x86_64-pc-windows-msvc").as_deref(),
            Some("MYWIN.LIB")
        );
        assert_eq!(
            find_static_lib_in_dir(dir, "mywin.lib", true, "x86_64-pc-windows-msvc").as_deref(),
            Some("MYWIN.LIB")
        );
        assert_eq!(
            find_static_lib_in_dir(dir, "mywin.lib", true, "x86_64-unknown-linux-gnu"),
            None
        );

        // Verbatim exact match on non-msvc works.
        std::fs::write(dir.join("exact.a"), b"exact").unwrap();
        assert_eq!(
            find_static_lib_in_dir(dir, "exact.a", true, "x86_64-unknown-linux-gnu").as_deref(),
            Some("exact.a")
        );
    }

    #[test]
    fn driver_basename_matches_strips_exe_case_insensitively() {
        assert!(driver_basename_matches(Path::new("/usr/bin/rustc"), "rustc"));
        assert!(driver_basename_matches(Path::new("/usr/bin/rustc.exe"), "rustc"));
        assert!(driver_basename_matches(Path::new("RUSTC.EXE"), "rustc"));
        assert!(driver_basename_matches(
            Path::new("clippy-driver.ExE"),
            "clippy-driver"
        ));
        assert!(driver_basename_matches(
            Path::new("/toolchains/bin/rustdoc.exe"),
            "rustdoc"
        ));
        assert!(!driver_basename_matches(Path::new("rustc.dll"), "rustc"));
        assert!(!driver_basename_matches(Path::new("cargo.exe"), "rustc"));
        assert!(!driver_basename_matches(Path::new(""), "rustc"));
    }

    #[cfg(unix)]
    #[test]
    fn verify_lld_link_supports_vfsoverlay_accepts_help_and_rejects_old_or_failing_bin() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();

        // Missing path -> false.
        assert!(!verify_lld_link_supports_vfsoverlay_within_5s(
            &dir.path().join("missing-lld-link")
        ));

        // Non-executable file -> false.
        let non_exec = dir.path().join("non-exec-lld-link");
        std::fs::write(&non_exec, "#!/bin/sh\necho '/vfsoverlay:<value>'\n").unwrap();
        std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!verify_lld_link_supports_vfsoverlay_within_5s(&non_exec));

        // Executable lld-link printing /vfsoverlay on /help -> true.
        let good_lld_link = dir.path().join("bin").join("lld-link");
        std::fs::create_dir_all(good_lld_link.parent().unwrap()).unwrap();
        write_exec_script_via_child(
            &good_lld_link,
            "#!/bin/sh\nif [ \"$1\" = \"/help\" ]; then\n  echo '  /vfsoverlay:<value>  Overlay the vfs'\n  exit 0\nfi\nexit 1\n",
        );
        assert!(verify_lld_link_supports_vfsoverlay_within_5s(&good_lld_link));

        // Executable rust-lld must be invoked with `-flavor link /help`; accepts stderr too.
        let sysroot = dir.path().join("sysroot");
        let host = "x86_64-unknown-linux-gnu";
        let good_rust_lld = sysroot
            .join("lib")
            .join("rustlib")
            .join(host)
            .join("bin")
            .join("rust-lld");
        std::fs::create_dir_all(good_rust_lld.parent().unwrap()).unwrap();
        write_exec_script_via_child(
            &good_rust_lld,
            "#!/bin/sh\nif [ \"$1\" = \"-flavor\" ] && [ \"$2\" = \"link\" ] && [ \"$3\" = \"/help\" ]; then\n  echo '  /VFSOVERLAY:<value>' >&2\n  exit 0\nfi\nexit 1\n",
        );
        assert!(verify_lld_link_supports_vfsoverlay_within_5s(&good_rust_lld));

        // Old lld-link without /vfsoverlay -> false.
        let old_lld_link = dir.path().join("old-lld-link");
        write_exec_script_via_child(
            &old_lld_link,
            "#!/bin/sh\necho '  /nologo  Suppress banner'\nexit 0\n",
        );
        assert!(!verify_lld_link_supports_vfsoverlay_within_5s(&old_lld_link));

        // Failing lld-link (non-zero exit even if /vfsoverlay is printed) -> false.
        let failing_lld_link = dir.path().join("failing-lld-link");
        write_exec_script_via_child(
            &failing_lld_link,
            "#!/bin/sh\necho '/vfsoverlay:<value>'\nexit 1\n",
        );
        assert!(!verify_lld_link_supports_vfsoverlay_within_5s(
            &failing_lld_link
        ));

        // Bundled rust-lld lacking /vfsoverlay falls back to system /usr/bin/lld-link candidate.
        let old_sysroot = dir.path().join("old-sysroot");
        let old_rust_lld = old_sysroot
            .join("lib")
            .join("rustlib")
            .join(host)
            .join("bin")
            .join("rust-lld");
        std::fs::create_dir_all(old_rust_lld.parent().unwrap()).unwrap();
        write_exec_script_via_child(
            &old_rust_lld,
            "#!/bin/sh\necho 'no vfs overlay'\nexit 0\n",
        );
        assert_eq!(
            probe_lld_bins_with_system_candidates(
                &old_sysroot,
                host,
                &[],
                &[],
                &[old_lld_link.as_path(), good_lld_link.as_path()],
            ),
            ProbedLldBins {
                gnu_lld_bin: Some(old_rust_lld.clone()),
                darwin_lld_bin: Some(old_rust_lld),
                msvc_lld_bin: Some(good_lld_link),
                supports_bundled_rust_lld: true,
                supports_dtlto_distributor: false,
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn is_lld_bin_inside_sysroot_accepts_bundled_and_rejects_system_and_symlink_escape() {
        let dir = tempfile::tempdir().unwrap();
        let sysroot = dir.path().join("sysroot");
        let host = "x86_64-unknown-linux-gnu";
        let bundled = rust_lld_bin_path(&sysroot, host);
        std::fs::create_dir_all(bundled.parent().unwrap()).unwrap();
        std::fs::write(&bundled, b"bundled").unwrap();
        assert!(is_lld_bin_inside_sysroot(&bundled, &sysroot));

        let outside = dir.path().join("usr_bin").join("ld.lld");
        std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
        std::fs::write(&outside, b"system").unwrap();
        assert!(!is_lld_bin_inside_sysroot(&outside, &sysroot));

        let escaped = sysroot
            .join("lib")
            .join("rustlib")
            .join(host)
            .join("bin")
            .join("escaped-lld");
        std::os::unix::fs::symlink(&outside, &escaped).unwrap();
        assert!(!is_lld_bin_inside_sysroot(&escaped, &sysroot));

        assert!(!is_lld_bin_inside_sysroot(
            &dir.path().join("missing"),
            &sysroot
        ));
    }

    #[cfg(unix)]
    #[test]
    fn probe_lld_bins_distinguishes_bundled_rust_lld_from_system_lld() {
        let dir = tempfile::tempdir().unwrap();
        let host = "x86_64-unknown-linux-gnu";

        // 1. Fake sysroot rust-lld echoing --thinlto-distributor sets both flags.
        let sysroot_dtlto = dir.path().join("sysroot-dtlto");
        let rust_lld_dtlto = rust_lld_bin_path(&sysroot_dtlto, host);
        std::fs::create_dir_all(rust_lld_dtlto.parent().unwrap()).unwrap();
        write_exec_script_via_child(
            &rust_lld_dtlto,
            "#!/bin/sh\nif [ \"$1\" = \"-flavor\" ] && [ \"$2\" = \"gnu\" ] && [ \"$3\" = \"--help\" ]; then\n  echo '  --thinlto-distributor=<value>  DTLTO distributor'\n  exit 0\nfi\nexit 1\n",
        );
        let probed_dtlto = probe_lld_bins_with_system_candidates(&sysroot_dtlto, host, &[], &[], &[]);
        assert!(probed_dtlto.supports_bundled_rust_lld);
        assert!(probed_dtlto.supports_dtlto_distributor);
        assert_eq!(probed_dtlto.gnu_lld_bin, Some(rust_lld_dtlto));

        // 2. Fake sysroot rust-lld without --thinlto-distributor sets bundled=true, dtlto=false.
        let sysroot_old = dir.path().join("sysroot-old");
        let rust_lld_old = rust_lld_bin_path(&sysroot_old, host);
        std::fs::create_dir_all(rust_lld_old.parent().unwrap()).unwrap();
        write_exec_script_via_child(
            &rust_lld_old,
            "#!/bin/sh\nif [ \"$1\" = \"-flavor\" ] && [ \"$2\" = \"gnu\" ] && [ \"$3\" = \"--help\" ]; then\n  echo '  --thinlto-jobs=<value>'\n  exit 0\nfi\nexit 1\n",
        );
        let probed_old = probe_lld_bins_with_system_candidates(&sysroot_old, host, &[], &[], &[]);
        assert!(probed_old.supports_bundled_rust_lld);
        assert!(!probed_old.supports_dtlto_distributor);
        assert_eq!(probed_old.gnu_lld_bin, Some(rust_lld_old));

        // 3. System-only ld.lld (even if it echoes --thinlto-distributor) sets both false.
        let sysroot_empty = dir.path().join("sysroot-empty");
        std::fs::create_dir_all(&sysroot_empty).unwrap();
        let sys_lld = dir.path().join("system-bin").join("ld.lld");
        std::fs::create_dir_all(sys_lld.parent().unwrap()).unwrap();
        write_exec_script_via_child(
            &sys_lld,
            "#!/bin/sh\necho '  --thinlto-distributor=<value>'\nexit 0\n",
        );
        let probed_sys = probe_lld_bins_with_system_candidates(
            &sysroot_empty,
            host,
            &[sys_lld.as_path()],
            &[],
            &[],
        );
        assert!(!probed_sys.supports_bundled_rust_lld);
        assert!(!probed_sys.supports_dtlto_distributor);
        assert_eq!(probed_sys.gnu_lld_bin, Some(sys_lld));
    }
}
