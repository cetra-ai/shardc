use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Context;

use crate::coordinator::validate::{
    MAX_REMOTE_C_PREPROCESSED_BYTES, SUPPORTED_REMOTE_C_LANGUAGES, SUPPORTED_REMOTE_C_TARGETS,
    clang_cpp_output_language, find_trusted_x86_intrin_splice_directive,
    supported_remote_c_languages_for_target, validate_c_compile_flags,
    validate_c_msvc_compat_version,
};
use crate::path_leak::{PathLeakNeedles, scan_bytes_for_canonical_path_leaks};
use crate::proto::{
    CANONICAL_PREFIX, ClangTargetCapability, ClangToolchainInfo, ExecuteCRequest,
};
use crate::worker::bwrap::ClangCompileOutcome;
use crate::worker::safe_fs;
use crate::worker::toolchain::is_darwin_target;

pub const MIN_REMOTE_CLANG_MAJOR: u32 = 19;
pub const MIN_DTLTO_CLANG_MAJOR: u32 = 22;
pub const MAX_C_OBJECT_STDIO_BYTES: usize = 64 * 1024;

const PROBE_C_SOURCE: &[u8] = b"int shardc_probe(void) { return 0; }\n";
pub(crate) const DEFAULT_CLANG_NAMES: &[&str] = &["clang-21", "clang-20", "clang-19", "clang"];
pub(crate) const DEFAULT_DTLTO_CLANG_NAMES: &[&str] =
    &["clang-25", "clang-24", "clang-23", "clang-22", "clang"];
pub(crate) const DEFAULT_CLANG_DIRS: &[&str] = &["/usr/bin", "/usr/local/bin"];
pub const SUPPORTED_DTLTO_TARGETS: &[&str] = &[
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
];

#[derive(Debug, Clone)]
pub struct DiscoveredClang {
    pub clang_bin: PathBuf,
    pub info: ClangToolchainInfo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDtltoClang {
    pub clang_bin: PathBuf,
    pub info: crate::proto::DtltoClangBackend,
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
/// - `x86_64-pc-windows-msvc`: x86_64 COFF relocatable object (standard COFF or `ANON_OBJECT_HEADER_BIGOBJ`) validated structurally via `is_valid_coff_x86_64_object`.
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
        "x86_64-pc-windows-msvc" => is_valid_coff_x86_64_object(bytes),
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

const COFF_MACHINE_AMD64: u16 = 0x8664;
const COFF_HEADER_SIZE: usize = 20;
const COFF_BIGOBJ_HEADER_SIZE: usize = 56;
const COFF_SECTION_HEADER_SIZE: usize = 40;
const COFF_SYMBOL_SIZE: usize = 18;
const COFF_BIGOBJ_SYMBOL_SIZE: usize = 20;
const COFF_BIGOBJ_MAGIC: [u8; 4] = [0x00, 0x00, 0xff, 0xff];
const COFF_BIGOBJ_MIN_VERSION: u16 = 2;
const COFF_BIGOBJ_CLASS_ID: [u8; 16] = [
    0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8,
];
const MAX_COFF_BIGOBJ_SECTIONS: usize = 1_000_000;

/// Structural validation of an x86_64 COFF relocatable object (standard COFF or `ANON_OBJECT_HEADER_BIGOBJ`):
/// - Rejects PE executables (`MZ` / `PE\0\0`), short import headers (`Version == 0`), and `SizeOfOptionalHeader != 0`.
/// - Validates header, full section table within `bytes.len()`, every non-BSS section raw data range
///   (`ptr_to_raw >= sec_table_end && ptr_to_raw + size_of_raw <= bytes.len()`), and symbol table consistency
///   (`ptr_to_symtab == 0 => num_symbols == 0`; `ptr_to_symtab != 0 => ptr_to_symtab >= sec_table_end`
///   and `ptr_to_symtab + num_symbols * sym_size + 4 <= bytes.len()` for the mandatory 4-byte COFF string table header).
pub(crate) fn is_valid_coff_x86_64_object(bytes: &[u8]) -> bool {
    let (sec_table_off, num_sections, ptr_to_symtab, num_symbols, sym_size) =
        if bytes.len() >= 4 && bytes[0..4] == COFF_BIGOBJ_MAGIC {
            if bytes.len() < COFF_BIGOBJ_HEADER_SIZE {
                return false;
            }
            let version = u16::from_le_bytes([bytes[4], bytes[5]]);
            let machine = u16::from_le_bytes([bytes[6], bytes[7]]);
            if version < COFF_BIGOBJ_MIN_VERSION
                || machine != COFF_MACHINE_AMD64
                || bytes[12..28] != COFF_BIGOBJ_CLASS_ID
            {
                return false;
            }
            let nsec = u32::from_le_bytes(bytes[44..48].try_into().unwrap()) as usize;
            if nsec == 0 || nsec > MAX_COFF_BIGOBJ_SECTIONS {
                return false;
            }
            let sym_ptr = u32::from_le_bytes(bytes[48..52].try_into().unwrap()) as usize;
            let nsym = u32::from_le_bytes(bytes[52..56].try_into().unwrap()) as usize;
            (COFF_BIGOBJ_HEADER_SIZE, nsec, sym_ptr, nsym, COFF_BIGOBJ_SYMBOL_SIZE)
        } else {
            if bytes.len() < COFF_HEADER_SIZE {
                return false;
            }
            let machine = u16::from_le_bytes([bytes[0], bytes[1]]);
            let nsec = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
            let sym_ptr = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
            let nsym = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
            let opt_hdr = u16::from_le_bytes([bytes[16], bytes[17]]);
            if machine != COFF_MACHINE_AMD64 || opt_hdr != 0 || nsec == 0 {
                return false;
            }
            (COFF_HEADER_SIZE, nsec, sym_ptr, nsym, COFF_SYMBOL_SIZE)
        };

    let Some(sec_table_bytes) = num_sections.checked_mul(COFF_SECTION_HEADER_SIZE) else {
        return false;
    };
    let Some(sec_table_end) = sec_table_off.checked_add(sec_table_bytes) else {
        return false;
    };
    if sec_table_end > bytes.len() {
        return false;
    }
    for i in 0..num_sections {
        let off = sec_table_off + i * COFF_SECTION_HEADER_SIZE;
        let size_of_raw =
            u32::from_le_bytes(bytes[off + 16..off + 20].try_into().unwrap()) as usize;
        let ptr_to_raw =
            u32::from_le_bytes(bytes[off + 20..off + 24].try_into().unwrap()) as usize;
        if ptr_to_raw != 0 && size_of_raw != 0 {
            if ptr_to_raw < sec_table_end {
                return false;
            }
            let Some(end) = ptr_to_raw.checked_add(size_of_raw) else {
                return false;
            };
            if end > bytes.len() {
                return false;
            }
        }
    }
    if ptr_to_symtab == 0 {
        if num_symbols != 0 {
            return false;
        }
    } else {
        if ptr_to_symtab < sec_table_end {
            return false;
        }
        let Some(symtab_bytes) = num_symbols.checked_mul(sym_size) else {
            return false;
        };
        let Some(symtab_end) = ptr_to_symtab.checked_add(symtab_bytes) else {
            return false;
        };
        let Some(min_strtab_end) = symtab_end.checked_add(4) else {
            return false;
        };
        if min_strtab_end > bytes.len() {
            return false;
        }
        let strtab_size =
            u32::from_le_bytes(bytes[symtab_end..min_strtab_end].try_into().unwrap()) as usize;
        if strtab_size < 4
            || !symtab_end
                .checked_add(strtab_size)
                .is_some_and(|end| end <= bytes.len())
        {
            return false;
        }
    }
    true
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

    let mut cmd = std::process::Command::new(clang_bin);
    if crate::toolchain::is_windows_msvc_target(target_triple) {
        cmd.args([
            "--driver-mode=cl",
            &format!("--target={target_triple}"),
            "/nologo",
            "/Brepro",
            "/c",
            &format!("/Fo{}", out_path.display()),
            "--",
        ])
        .arg(&in_path);
    } else {
        cmd.args(["-x", cpp_lang])
            .arg(format!("--target={target_triple}"))
            .arg("-c")
            .arg(&in_path)
            .arg("-o")
            .arg(&out_path);
    }
    let status = cmd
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

fn probe_clang_version_info(candidate: &Path) -> Option<(u32, String, String)> {
    let ver_out = std::process::Command::new(candidate)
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
    parse_clang_version(&stdout_str)
}

fn probe_clang_candidate(candidate: PathBuf) -> Option<DiscoveredClang> {
    if !is_executable_file(&candidate) {
        return None;
    }

    let (_major, clang_version, version_banner) = probe_clang_version_info(&candidate)?;

    let probe_tmp = tempfile::Builder::new()
        .prefix("shardc-clang-probe-")
        .tempdir()
        .ok()?;

    let mut supported_targets = Vec::new();
    let mut target_capabilities = Vec::new();
    for &target in SUPPORTED_REMOTE_C_TARGETS {
        let mut langs = Vec::new();
        for &lang in supported_remote_c_languages_for_target(target) {
            if probe_clang_target_lang(&candidate, probe_tmp.path(), target, lang) {
                langs.push(lang.to_string());
            }
        }
        if !langs.is_empty() {
            supported_targets.push(target.to_string());
            target_capabilities.push(ClangTargetCapability {
                target_triple: target.to_string(),
                languages: langs,
            });
        }
    }
    if target_capabilities.is_empty() {
        return None;
    }

    let non_msvc_caps: Vec<&ClangTargetCapability> = target_capabilities
        .iter()
        .filter(|cap| !crate::toolchain::is_windows_msvc_target(&cap.target_triple))
        .collect();
    let caps_for_flat = if non_msvc_caps.is_empty() {
        target_capabilities.iter().collect::<Vec<_>>()
    } else {
        non_msvc_caps
    };
    let supported_languages: Vec<String> = SUPPORTED_REMOTE_C_LANGUAGES
        .iter()
        .filter(|&&lang| {
            caps_for_flat
                .iter()
                .all(|cap| cap.languages.iter().any(|l| l == lang))
        })
        .map(|&lang| lang.to_string())
        .collect();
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
            target_capabilities,
        },
    })
}

/// Probes `explicit_path` (if `Some`) or candidate binaries (`clang-21`, `clang-20`,
/// `clang-19`, `clang` on `/usr/bin` & `/usr/local/bin`), verifies upstream LLVM major >= 19
/// (rejecting Apple clang banners), and probes each target in `SUPPORTED_REMOTE_C_TARGETS`
/// across `supported_remote_c_languages_for_target(target)` (`["c", "c++"]` for MSVC via
/// `clang --driver-mode=cl`, full `SUPPORTED_REMOTE_C_LANGUAGES` for Unix/Darwin) by compiling
/// `"int shardc_probe(void) { return 0; }\n"` to a temp file and checking
/// `is_valid_object_for_target`, populating per-target `target_capabilities` (`DW-8`) and
/// deriving legacy flat `supported_languages` from non-MSVC targets so MSVC never strips
/// `objective-c`/`objective-c++` from Darwin workers.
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

/// Discovers official versioned `clang` binaries (`major >= MIN_DTLTO_CLANG_MAJOR`) across
/// `dirs` × `names`, probing C compilation for each target in `SUPPORTED_DTLTO_TARGETS`,
/// deduplicating by canonical path and LLVM major version, and returning results sorted by
/// `llvm_major` ascending.
pub(crate) fn discover_dtlto_clang_backends_in_dirs(
    dirs: &[&Path],
    names: &[&str],
) -> Vec<DiscoveredDtltoClang> {
    let mut seen_canonical = HashSet::new();
    let mut seen_majors = HashSet::new();
    let mut discovered = Vec::new();

    for &dir in dirs {
        for &name in names {
            let candidate = dir.join(name);
            if !is_executable_file(&candidate) {
                continue;
            }
            let canon = std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
            if !seen_canonical.insert(canon) {
                continue;
            }
            let Some((llvm_major, _, _)) = probe_clang_version_info(&candidate) else {
                continue;
            };
            if llvm_major < MIN_DTLTO_CLANG_MAJOR || seen_majors.contains(&llvm_major) {
                continue;
            }
            let Ok(probe_tmp) = tempfile::Builder::new()
                .prefix("shardc-dtlto-clang-probe-")
                .tempdir()
            else {
                continue;
            };
            let mut supported_targets = Vec::new();
            for &target in SUPPORTED_DTLTO_TARGETS {
                if probe_clang_target_lang(&candidate, probe_tmp.path(), target, "c") {
                    supported_targets.push(target.to_string());
                }
            }
            if !supported_targets.is_empty() {
                seen_majors.insert(llvm_major);
                discovered.push(DiscoveredDtltoClang {
                    clang_bin: candidate,
                    info: crate::proto::DtltoClangBackend {
                        llvm_major,
                        supported_targets,
                    },
                });
            }
        }
    }

    discovered.sort_by_key(|d| d.info.llvm_major);
    discovered
}

pub const ENV_SHARDC_DTLTO_CLANG_DIR: &str = "SHARDC_DTLTO_CLANG_DIR";
pub(crate) const DEFAULT_DTLTO_LLVM_DIRS: &[&str] = &[
    "/opt/shardc-llvm-25/bin",
    "/opt/shardc-llvm-24/bin",
    "/opt/shardc-llvm-23/bin",
    "/opt/shardc-llvm-22/bin",
];

/// Returns ordered DTLTO `clang` search directories:
/// 1. Any non-empty entries from `SHARDC_DTLTO_CLANG_DIR` (colon/path-list separated),
/// 2. `/opt/shardc-llvm-{25,24,23,22}/bin` (PGO+BOLT toolchain installs),
/// 3. `DEFAULT_CLANG_DIRS` (`/usr/bin`, `/usr/local/bin`).
pub(crate) fn dtlto_clang_search_dirs_with_env(
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(raw) = env(ENV_SHARDC_DTLTO_CLANG_DIR) {
        for p in std::env::split_paths(&raw) {
            if !p.as_os_str().is_empty() && !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    for &d in DEFAULT_DTLTO_LLVM_DIRS {
        let p = PathBuf::from(d);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    for &d in DEFAULT_CLANG_DIRS {
        let p = PathBuf::from(d);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

/// Discovers DTLTO-capable `clang-22+` backends in `SHARDC_DTLTO_CLANG_DIR`,
/// `/opt/shardc-llvm-*/bin`, and `DEFAULT_CLANG_DIRS` using `DEFAULT_DTLTO_CLANG_NAMES`,
/// sorted by `llvm_major` ascending.
pub fn discover_dtlto_clang_backends() -> Vec<DiscoveredDtltoClang> {
    let dirs = dtlto_clang_search_dirs_with_env(&|k| std::env::var_os(k));
    let dir_refs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
    discover_dtlto_clang_backends_in_dirs(&dir_refs, DEFAULT_DTLTO_CLANG_NAMES)
}

pub const ENV_SHARDC_BC_SPLIT_BIN: &str = "SHARDC_BC_SPLIT_BIN";
pub const ENV_SHARDC_THIN_LINK_BIN: &str = "SHARDC_THIN_LINK_BIN";

static BOOTSTRAPPED_THIN_LINK_BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
static BOOTSTRAPPED_THIN_LINK_ERROR: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static BOOTSTRAPPED_BC_SPLIT_BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

pub fn set_bootstrapped_thin_link_bin(path: PathBuf) {
    let _ = BOOTSTRAPPED_THIN_LINK_BIN.set(path);
}

pub fn bootstrapped_thin_link_bin() -> Option<&'static Path> {
    BOOTSTRAPPED_THIN_LINK_BIN.get().map(PathBuf::as_path)
}

pub fn set_bootstrapped_bc_split_bin(path: PathBuf) {
    let _ = BOOTSTRAPPED_BC_SPLIT_BIN.set(path);
}

pub fn bootstrapped_bc_split_bin() -> Option<&'static Path> {
    BOOTSTRAPPED_BC_SPLIT_BIN.get().map(PathBuf::as_path)
}

pub fn set_bootstrapped_thin_link_error(err: String) {
    let _ = BOOTSTRAPPED_THIN_LINK_ERROR.set(err);
}

pub fn bootstrapped_thin_link_error() -> Option<&'static str> {
    BOOTSTRAPPED_THIN_LINK_ERROR.get().map(String::as_str)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlvmSplitTools {
    pub llvm_major: u32,
    pub llvm_split_bin: PathBuf,
    pub opt_bin: PathBuf,
    /// Optional path to `libLLVM.so.<major>*` / `libLLVM-<major>.so` used by the isolated
    /// `__internal-uniquify-bc` subprocess to suffix `internal`/`private` definitions before
    /// `llvm-split` so promoted locals never collide across crates or CGUs.
    pub libllvm_path: Option<PathBuf>,
    /// Optional fused C++ `shardc-bc-split-{major}` helper that performs uniquify + split +
    /// dead-metadata pruning + ThinLTO summary emission in a single process.
    pub fused_split_bin: Option<PathBuf>,
    /// Optional standalone C++ `shardc-thin-link-{major}` helper that performs
    /// parallel ThinLTO symbol resolution, summary loading, and `.thinlto.bc` emission.
    pub thin_link_bin: Option<PathBuf>,
}

impl LlvmSplitTools {
    /// Returns `true` when giant bitcode splitting can uniquify internal/private symbols
    /// (via either the fused `shardc-bc-split` binary or `libLLVM` `__internal-uniquify-bc`).
    pub fn supports_uniquified_split(&self) -> bool {
        self.llvm_major > 0 && (self.fused_split_bin.is_some() || self.libllvm_path.is_some())
    }
}

/// Parses an LLVM tool `--version` banner (e.g. `LLVM version 23.1.4`, multi-line
/// `LLVM (http://llvm.org/):\n  LLVM version 23.1.4`, or `Ubuntu LLVM version 23.1.0`),
/// rejecting `"apple llvm"` case-insensitively across the full output and scanning all
/// non-empty lines for `"llvm version "` to return the integer major version.
pub(crate) fn parse_llvm_tool_major_version(stdout: &str) -> Option<u32> {
    let lower_all = stdout.to_ascii_lowercase();
    if lower_all.contains("apple llvm") {
        return None;
    }

    let marker = "llvm version ";
    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let banner = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
        let lower = banner.to_ascii_lowercase();
        let Some(idx) = lower.find(marker) else {
            continue;
        };
        let Some(after) = banner.get(idx + marker.len()..).map(str::trim_start) else {
            continue;
        };
        let Some(token) = after.split_whitespace().next() else {
            continue;
        };
        let mut end = 0usize;
        let bytes = token.as_bytes();
        while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
            end += 1;
        }
        let version_str = token[..end].trim_end_matches('.');
        if version_str.is_empty() || version_str.starts_with('.') || version_str.contains("..") {
            continue;
        }
        if let Some(Ok(major)) = version_str.split('.').next().map(str::parse::<u32>) {
            return Some(major);
        }
    }
    None
}

fn probe_llvm_tool_major_version(bin: &Path) -> Option<u32> {
    let out = std::process::Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_llvm_tool_major_version(&String::from_utf8_lossy(&out.stdout))
}

fn dir_has_llvm_major_segment(dir: &Path, llvm_major: u32) -> bool {
    let target_seg = format!("llvm-{llvm_major}");
    let shardc_seg = format!("shardc-llvm-{llvm_major}");
    dir.components().any(|c| {
        let s = c.as_os_str();
        s == target_seg.as_str() || s == shardc_seg.as_str()
    })
}

fn find_libllvm_in_dir(dir: &Path, llvm_major: u32) -> Option<PathBuf> {
    let exact_candidates = [
        format!("libLLVM-{llvm_major}.so"),
        format!("libLLVM-{llvm_major}.so.1"),
        format!("libLLVM.so.{llvm_major}"),
        format!("libLLVM.so.{llvm_major}.1"),
    ];
    for name in &exact_candidates {
        let p = dir.join(name);
        if std::fs::metadata(&p).is_ok_and(|m| m.is_file()) {
            return Some(p);
        }
    }
    let prefix_a = format!("libLLVM.so.{llvm_major}.");
    let prefix_b = format!("libLLVM-{llvm_major}.so.");
    let mut matches: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter_map(|entry| {
            let file_name = entry.file_name();
            let s = file_name.to_str()?;
            if (s.starts_with(&prefix_a) || s.starts_with(&prefix_b))
                && std::fs::metadata(entry.path()).is_ok_and(|m| m.is_file())
            {
                Some(entry.path())
            } else {
                None
            }
        })
        .collect();
    matches.sort();
    matches.into_iter().next()
}

fn discover_libllvm_for_tool(
    llvm_major: u32,
    llvm_split_bin: &Path,
    extra_lib_dirs: &[&Path],
) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::with_capacity(2 + extra_lib_dirs.len());
    if let Ok(canon) = std::fs::canonicalize(llvm_split_bin)
        && let Some(parent) = canon.parent().and_then(|p| p.parent())
    {
        dirs.push(parent.join("lib"));
    }
    if let Some(parent) = llvm_split_bin.parent().and_then(|p| p.parent()) {
        dirs.push(parent.join("lib"));
    }
    for &d in extra_lib_dirs {
        dirs.push(d.to_path_buf());
    }
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for dir in dirs {
        if !seen.insert(dir.clone()) {
            continue;
        }
        if let Some(found) = find_libllvm_in_dir(&dir, llvm_major) {
            return Some(found);
        }
    }
    None
}

fn check_split_tools_dir(
    dir: &Path,
    llvm_major: u32,
    allow_unversioned_probe: bool,
    extra_lib_dirs: &[&Path],
) -> Option<LlvmSplitTools> {
    let split_versioned = dir.join(format!("llvm-split-{llvm_major}"));
    let opt_versioned = dir.join(format!("opt-{llvm_major}"));
    if is_executable_file(&split_versioned) && is_executable_file(&opt_versioned) {
        let libllvm_path = discover_libllvm_for_tool(llvm_major, &split_versioned, extra_lib_dirs);
        return Some(LlvmSplitTools {
            llvm_major,
            llvm_split_bin: split_versioned,
            opt_bin: opt_versioned,
            libllvm_path,
            fused_split_bin: None,
            thin_link_bin: None,
        });
    }

    let inside_llvm_dir = dir_has_llvm_major_segment(dir, llvm_major);
    if inside_llvm_dir || allow_unversioned_probe {
        let split_unversioned = dir.join("llvm-split");
        let opt_unversioned = dir.join("opt");
        if is_executable_file(&split_unversioned)
            && is_executable_file(&opt_unversioned)
            && (inside_llvm_dir
                || (probe_llvm_tool_major_version(&split_unversioned) == Some(llvm_major)
                    && probe_llvm_tool_major_version(&opt_unversioned) == Some(llvm_major)))
        {
            let libllvm_path =
                discover_libllvm_for_tool(llvm_major, &split_unversioned, extra_lib_dirs);
            return Some(LlvmSplitTools {
                llvm_major,
                llvm_split_bin: split_unversioned,
                opt_bin: opt_unversioned,
                libllvm_path,
                fused_split_bin: None,
                thin_link_bin: None,
            });
        }
    }

    None
}

fn discover_named_llvm_helper_bin(
    tool_base: &str,
    llvm_major: u32,
    llvm_split_bin: &Path,
    exe_dir: Option<&Path>,
    system_dirs: &[&Path],
    path_env: Option<&std::ffi::OsStr>,
    env_override: Option<&Path>,
) -> Option<PathBuf> {
    let mut seen_cands: HashSet<PathBuf> = HashSet::new();
    let mut check_cand = |cand: &Path| -> Option<PathBuf> {
        if !seen_cands.insert(cand.to_path_buf()) {
            return None;
        }
        if is_executable_file(cand) && probe_llvm_tool_major_version(cand) == Some(llvm_major) {
            Some(cand.to_path_buf())
        } else {
            None
        }
    };

    if let Some(p) = env_override.filter(|p| !p.as_os_str().is_empty())
        && let Some(found) = check_cand(p)
    {
        return Some(found);
    }

    let versioned_name = format!("{tool_base}-{llvm_major}");
    if let Some(dir) = exe_dir.filter(|p| !p.as_os_str().is_empty())
        && let Some(found) = check_cand(&dir.join(&versioned_name))
    {
        return Some(found);
    }

    let mut check_dir = |dir: &Path, allow_unversioned_in_llvm_dir: bool| -> Option<PathBuf> {
        if let Some(found) = check_cand(&dir.join(&versioned_name)) {
            return Some(found);
        }
        if allow_unversioned_in_llvm_dir && dir_has_llvm_major_segment(dir, llvm_major) {
            return check_cand(&dir.join(tool_base));
        }
        None
    };

    if let Some(parent) = llvm_split_bin.parent().filter(|p| !p.as_os_str().is_empty())
        && let Some(found) = check_dir(parent, true)
    {
        return Some(found);
    }
    if let Ok(canon) = std::fs::canonicalize(llvm_split_bin)
        && let Some(parent) = canon.parent().filter(|p| !p.as_os_str().is_empty())
        && let Some(found) = check_dir(parent, true)
    {
        return Some(found);
    }

    for &dir in system_dirs {
        if let Some(found) = check_dir(dir, true) {
            return Some(found);
        }
    }

    if let Some(path_os) = path_env {
        for dir in std::env::split_paths(path_os) {
            if let Some(found) = check_dir(&dir, false) {
                return Some(found);
            }
        }
    }

    None
}

fn discover_fused_split_bin(
    llvm_major: u32,
    llvm_split_bin: &Path,
    exe_dir: Option<&Path>,
    system_dirs: &[&Path],
    path_env: Option<&std::ffi::OsStr>,
    env_override: Option<&Path>,
) -> Option<PathBuf> {
    discover_named_llvm_helper_bin(
        "shardc-bc-split",
        llvm_major,
        llvm_split_bin,
        exe_dir,
        system_dirs,
        path_env,
        env_override,
    )
}

fn discover_thin_link_bin(
    llvm_major: u32,
    llvm_split_bin: &Path,
    exe_dir: Option<&Path>,
    system_dirs: &[&Path],
    path_env: Option<&std::ffi::OsStr>,
    env_override: Option<&Path>,
) -> Option<PathBuf> {
    discover_named_llvm_helper_bin(
        "shardc-thin-link",
        llvm_major,
        llvm_split_bin,
        exe_dir,
        system_dirs,
        path_env,
        env_override,
    )
}

/// Hermetic discovery helper (tested directly with `system_dirs = &[]` and `path_env = None`
/// so unit tests never touch host `/usr/bin` or `PATH`).
/// Returns `None` immediately if `llvm_major < MIN_DTLTO_CLANG_MAJOR`.
/// Search order:
/// 1. Sibling dir of `clang_bin` AND `fs::canonicalize(clang_bin)` (checks `llvm-split-{major}`/`opt-{major}`,
///    and unversioned `llvm-split`/`opt` when inside a directory path containing `/llvm-{major}/` or
///    when `--version` passes `parse_llvm_tool_major_version == Some(llvm_major)`).
/// 2. Each directory in `system_dirs` (checking `llvm-split-{major}` + `opt-{major}`, plus unversioned
///    `llvm-split` + `opt` inside `/llvm-{major}/`).
/// 3. `path_env` entries (`std::env::split_paths`) for `llvm-split-{major}` + `opt-{major}`.
/// Returns `None` if either binary is missing or unexecutable (caller fails open cleanly).
#[cfg(test)]
pub(crate) fn discover_llvm_split_tools_in_dirs(
    llvm_major: u32,
    clang_bin: Option<&Path>,
    system_dirs: &[&Path],
    path_env: Option<&std::ffi::OsStr>,
) -> Option<LlvmSplitTools> {
    discover_llvm_split_tools_in_dirs_with_libs(
        llvm_major,
        clang_bin,
        system_dirs,
        path_env,
        &[],
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn discover_llvm_split_tools_in_dirs_with_libs(
    llvm_major: u32,
    clang_bin: Option<&Path>,
    system_dirs: &[&Path],
    path_env: Option<&std::ffi::OsStr>,
    extra_lib_dirs: &[&Path],
    exe_dir: Option<&Path>,
    fused_env_override: Option<&Path>,
    thin_link_env_override: Option<&Path>,
) -> Option<LlvmSplitTools> {
    if llvm_major < MIN_DTLTO_CLANG_MAJOR {
        return None;
    }

    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    let mut found_tools: Option<LlvmSplitTools> = None;

    if let Some(clang) = clang_bin {
        let mut sibling_dirs: Vec<PathBuf> = Vec::with_capacity(2);
        if let Some(parent) = clang.parent().filter(|p| !p.as_os_str().is_empty()) {
            sibling_dirs.push(parent.to_path_buf());
        }
        if let Ok(canon) = std::fs::canonicalize(clang)
            && let Some(parent) = canon.parent().filter(|p| !p.as_os_str().is_empty())
        {
            sibling_dirs.push(parent.to_path_buf());
        }
        for dir in sibling_dirs {
            if !seen_dirs.insert(dir.clone()) {
                continue;
            }
            if let Some(tools) = check_split_tools_dir(&dir, llvm_major, true, extra_lib_dirs) {
                found_tools = Some(tools);
                break;
            }
        }
    }

    if found_tools.is_none() {
        for &dir in system_dirs {
            if !seen_dirs.insert(dir.to_path_buf()) {
                continue;
            }
            if let Some(tools) = check_split_tools_dir(dir, llvm_major, false, extra_lib_dirs) {
                found_tools = Some(tools);
                break;
            }
        }
    }

    if found_tools.is_none()
        && let Some(path_os) = path_env
    {
        let split_name = format!("llvm-split-{llvm_major}");
        let opt_name = format!("opt-{llvm_major}");
        for dir in std::env::split_paths(path_os) {
            if !seen_dirs.insert(dir.clone()) {
                continue;
            }
            let split_bin = dir.join(&split_name);
            let opt_bin = dir.join(&opt_name);
            if is_executable_file(&split_bin) && is_executable_file(&opt_bin) {
                let libllvm_path =
                    discover_libllvm_for_tool(llvm_major, &split_bin, extra_lib_dirs);
                found_tools = Some(LlvmSplitTools {
                    llvm_major,
                    llvm_split_bin: split_bin,
                    opt_bin,
                    libllvm_path,
                    fused_split_bin: None,
                    thin_link_bin: None,
                });
                break;
            }
        }
    }

    let mut tools = found_tools?;
    tools.fused_split_bin = discover_fused_split_bin(
        llvm_major,
        &tools.llvm_split_bin,
        exe_dir,
        system_dirs,
        path_env,
        fused_env_override,
    );
    tools.thin_link_bin = discover_thin_link_bin(
        llvm_major,
        &tools.llvm_split_bin,
        exe_dir,
        system_dirs,
        path_env,
        thin_link_env_override,
    );
    Some(tools)
}

/// Production wrapper passing `SHARDC_DTLTO_CLANG_DIR` + `/opt/shardc-llvm-{major}/bin` +
/// `/usr/lib/llvm-{major}/bin` + `DEFAULT_CLANG_DIRS` and `std::env::var_os("PATH")`.
pub fn discover_llvm_split_tools(
    llvm_major: u32,
    clang_bin: Option<&Path>,
) -> Option<LlvmSplitTools> {
    let env_dirs: Vec<PathBuf> = std::env::var_os(ENV_SHARDC_DTLTO_CLANG_DIR)
        .map(|raw| {
            std::env::split_paths(&raw)
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        })
        .unwrap_or_default();
    let env_lib_dirs: Vec<PathBuf> = env_dirs
        .iter()
        .filter_map(|d| d.parent().map(|p| p.join("lib")))
        .collect();
    let opt_llvm_dir = PathBuf::from(format!("/opt/shardc-llvm-{llvm_major}/bin"));
    let opt_llvm_lib_dir = PathBuf::from(format!("/opt/shardc-llvm-{llvm_major}/lib"));
    let llvm_dir = PathBuf::from(format!("/usr/lib/llvm-{llvm_major}/bin"));
    let llvm_lib_dir = PathBuf::from(format!("/usr/lib/llvm-{llvm_major}/lib"));
    let mut system_dirs: Vec<&Path> =
        Vec::with_capacity(env_dirs.len() + 2 + DEFAULT_CLANG_DIRS.len());
    for d in &env_dirs {
        system_dirs.push(d.as_path());
    }
    system_dirs.push(opt_llvm_dir.as_path());
    system_dirs.push(llvm_dir.as_path());
    for &d in DEFAULT_CLANG_DIRS {
        system_dirs.push(Path::new(d));
    }
    let mut extra_lib_dirs: Vec<&Path> = Vec::with_capacity(env_lib_dirs.len() + 6);
    for d in &env_lib_dirs {
        extra_lib_dirs.push(d.as_path());
    }
    extra_lib_dirs.extend_from_slice(&[
        opt_llvm_lib_dir.as_path(),
        llvm_lib_dir.as_path(),
        Path::new("/usr/lib/x86_64-linux-gnu"),
        Path::new("/usr/lib/aarch64-linux-gnu"),
        Path::new("/usr/lib64"),
        Path::new("/usr/lib"),
    ]);
    let path_env = std::env::var_os("PATH");
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let fused_env_override = std::env::var_os(ENV_SHARDC_BC_SPLIT_BIN)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| bootstrapped_bc_split_bin().map(Path::to_path_buf));
    let thin_link_env_override = std::env::var_os(ENV_SHARDC_THIN_LINK_BIN)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| bootstrapped_thin_link_bin().map(Path::to_path_buf));
    discover_llvm_split_tools_in_dirs_with_libs(
        llvm_major,
        clang_bin,
        &system_dirs,
        path_env.as_deref(),
        &extra_lib_dirs,
        exe_dir.as_deref(),
        fused_env_override.as_deref(),
        thin_link_env_override.as_deref(),
    )
}

/// Builds the exact `clang` argv for compiling `input_path` to `output_path`.
pub fn build_remote_clang_args(
    req: &ExecuteCRequest,
    input_path: &Path,
    output_path: &Path,
) -> anyhow::Result<Vec<String>> {
    anyhow::ensure!(
        supported_remote_c_languages_for_target(&req.target_triple)
            .contains(&req.language.as_str()),
        "unsupported remote C language {:?} for target {:?}",
        req.language,
        req.target_triple
    );
    let (cpp_output_lang, _default_input_name) = clang_cpp_output_language(&req.language)
        .ok_or_else(|| anyhow::anyhow!("unsupported remote C language: {:?}", req.language))?;

    if crate::toolchain::is_windows_msvc_target(&req.target_triple) {
        validate_c_msvc_compat_version(&req.target_triple, &req.msvc_compat_version)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut args = Vec::with_capacity(11 + req.compile_flags.len());
        args.push("--driver-mode=cl".to_string());
        args.push(format!("--target={}", req.target_triple));
        args.push(format!(
            "-fms-compatibility-version={}",
            req.msvc_compat_version
        ));
        if let Some(input_dir) = input_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            args.push(format!(
                "/clang:-ffile-prefix-map={}=.",
                input_dir.display()
            ));
        }
        args.push("/clang:-fdebug-compilation-dir=.".to_string());
        args.push("/nologo".to_string());
        args.push("/Brepro".to_string());
        args.extend(req.compile_flags.iter().cloned());
        args.push("/c".to_string());
        args.push(format!("/Fo{}", output_path.display()));
        args.push("--".to_string());
        args.push(input_path.display().to_string());
        return Ok(args);
    }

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

/// Discovers and caches `<clang_bin> -print-resource-dir` + `/include` (canonicalized,
/// verified to contain `emmintrin.h`). Safe with bare `PATH`-resolved `clang_bin` names;
/// never holds the cache mutex across subprocess execution.
pub fn discover_clang_resource_include_dir(clang_bin: &Path) -> anyhow::Result<PathBuf> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, PathBuf>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = std::fs::canonicalize(clang_bin).unwrap_or_else(|_| clang_bin.to_path_buf());
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.get(&key)
            && cached.join("emmintrin.h").is_file()
        {
            return Ok(cached.clone());
        }
    }
    let out = std::process::Command::new(clang_bin)
        .arg("-print-resource-dir")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| {
            format!(
                "failed executing {} -print-resource-dir",
                clang_bin.display()
            )
        })?;
    anyhow::ensure!(
        out.status.success(),
        "{} -print-resource-dir failed with status {}",
        clang_bin.display(),
        out.status
    );
    let raw = String::from_utf8(out.stdout)
        .context("clang -print-resource-dir emitted non-UTF-8 output")?;
    let trimmed = raw.trim();
    anyhow::ensure!(
        !trimmed.is_empty(),
        "clang -print-resource-dir returned empty output"
    );
    let inc = PathBuf::from(trimmed).join("include");
    let canon_inc = std::fs::canonicalize(&inc).with_context(|| {
        format!(
            "clang resource include dir {} does not exist",
            inc.display()
        )
    })?;
    anyhow::ensure!(
        canon_inc.join("emmintrin.h").is_file(),
        "clang resource include dir {} is missing emmintrin.h",
        canon_inc.display()
    );
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(key, canon_inc.clone());
    Ok(canon_inc)
}

/// Filters `compile_flags` down to the safe dialect & x86 ISA subset that affects Clang's
/// builtin SIMD headers, gated defense-in-depth by `validate_c_compile_flags` (rejecting
/// `-march=native`, path characters, `@response`, control/whitespace, and non-allowlisted flags).
pub fn extract_trusted_header_preprocess_flags(compile_flags: &[String]) -> Vec<String> {
    compile_flags
        .iter()
        .filter(|flag| {
            validate_c_compile_flags(std::slice::from_ref(*flag)).is_ok()
                && (flag.as_str() == "-ansi"
                    || flag.as_str() == "-m64"
                    || flag.starts_with("-std=")
                    || flag.starts_with("-march=")
                    || flag.starts_with("-mtune=")
                    || flag.starts_with("-mcpu=")
                    || flag.starts_with("-msse")
                    || flag.starts_with("-mavx")
                    || flag.starts_with("-mfma")
                    || flag.starts_with("-mbmi")
                    || flag.starts_with("-maes")
                    || flag.starts_with("-mpclmul")
                    || flag.starts_with("-msha")
                    || flag.starts_with("-mf16c")
                    || flag.starts_with("-madx")
                    || flag.starts_with("-mrdrnd")
                    || flag.starts_with("-mrdseed")
                    || flag.starts_with("-mcrc32")
                    || flag.starts_with("-mmovbe")
                    || flag.starts_with("-mxsave")
                    || flag.starts_with("-mpopcnt")
                    || flag.starts_with("-mlzcnt")
                    || flag.starts_with("-mno-"))
        })
        .cloned()
        .collect()
}

const TRUSTED_INTRIN_CACHE_MAX_ENTRIES: usize = 32;
const TRUSTED_INTRIN_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;

type TrustedIntrinCacheKey = (PathBuf, String, Vec<String>, Vec<&'static str>);

struct TrustedIntrinCache {
    entries: HashMap<TrustedIntrinCacheKey, Arc<Vec<u8>>>,
    total_bytes: usize,
}

/// If `preprocessed_bytes` contains a validated `/* shardc:splice-x86-intrin:v1 ... */` line,
/// expands ONLY a worker-constructed trusted snippet (`#define __MM_MALLOC_H 1` + allowlisted
/// `#include <<h>>` lines) via `clang_bin -x <lang> -E -P -nostdinc -isystem <inc_dir>`
/// (cached in-memory per `(canon_clang, lang, flags, headers)`), splices the expanded text
/// in place of the directive line, and returns the resulting pure `-x cpp-output` bytes.
///
/// Returns `Ok(None)` when no splice directive is present (zero overhead fast path).
pub fn maybe_splice_trusted_clang_x86_intrinsics(
    clang_bin: &Path,
    req: &ExecuteCRequest,
    preprocessed_bytes: &[u8],
) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(splice) = find_trusted_x86_intrin_splice_directive(
        &req.target_triple,
        &req.language,
        preprocessed_bytes,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?
    else {
        return Ok(None);
    };

    static CACHE: OnceLock<Mutex<TrustedIntrinCache>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| {
        Mutex::new(TrustedIntrinCache {
            entries: HashMap::new(),
            total_bytes: 0,
        })
    });

    let pp_flags = extract_trusted_header_preprocess_flags(&req.compile_flags);
    let clang_key = std::fs::canonicalize(clang_bin).unwrap_or_else(|_| clang_bin.to_path_buf());
    let cache_key: TrustedIntrinCacheKey = (
        clang_key,
        req.language.clone(),
        pp_flags.clone(),
        splice.headers.clone(),
    );

    let expanded = {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.get(&cache_key).cloned()
    };

    let expanded = match expanded {
        Some(hit) => hit,
        None => {
            // Mutex is dropped before discovering resource dir or spawning `clang -E`.
            let inc_dir = discover_clang_resource_include_dir(clang_bin)?;
            let mut trusted_src = String::from("#define __MM_MALLOC_H 1\n");
            for h in &splice.headers {
                trusted_src.push_str("#include <");
                trusted_src.push_str(h);
                trusted_src.push_str(">\n");
            }
            let mut cmd = std::process::Command::new(clang_bin);
            cmd.arg("-x")
                .arg(&req.language)
                .arg("-E")
                .arg("-P")
                .arg("-nostdinc")
                .arg("-isystem")
                .arg(&inc_dir)
                .arg(format!("--target={}", req.target_triple))
                .args(&pp_flags)
                .arg("-")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().with_context(|| {
                format!(
                    "failed spawning {} -E for trusted x86 intrinsic headers",
                    clang_bin.display()
                )
            })?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(trusted_src.as_bytes())
                    .context("failed writing trusted x86 intrinsic snippet to clang stdin")?;
            }
            let out = child
                .wait_with_output()
                .context("failed waiting for trusted x86 intrinsic header expansion")?;
            anyhow::ensure!(
                out.status.success() && !out.stdout.is_empty(),
                "trusted x86 intrinsic header expansion failed (status={}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            let arc = Arc::new(out.stdout);
            if arc.len() <= TRUSTED_INTRIN_CACHE_MAX_BYTES {
                let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
                if guard.entries.len() >= TRUSTED_INTRIN_CACHE_MAX_ENTRIES
                    || guard.total_bytes.saturating_add(arc.len()) > TRUSTED_INTRIN_CACHE_MAX_BYTES
                {
                    guard.entries.clear();
                    guard.total_bytes = 0;
                }
                if !guard.entries.contains_key(&cache_key) {
                    guard.total_bytes += arc.len();
                    guard.entries.insert(cache_key, Arc::clone(&arc));
                }
            }
            arc
        }
    };

    let base_len = preprocessed_bytes
        .len()
        .saturating_sub(splice.byte_end - splice.byte_start);
    let final_len = base_len
        .checked_add(expanded.len())
        .ok_or_else(|| anyhow::anyhow!("spliced C input size overflow"))?;
    anyhow::ensure!(
        final_len <= MAX_REMOTE_C_PREPROCESSED_BYTES as usize,
        "spliced C input size ({final_len}) exceeds MAX_REMOTE_C_PREPROCESSED_BYTES ({MAX_REMOTE_C_PREPROCESSED_BYTES})"
    );
    let mut out = Vec::with_capacity(final_len);
    out.extend_from_slice(&preprocessed_bytes[..splice.byte_start]);
    out.extend_from_slice(&expanded);
    out.extend_from_slice(&preprocessed_bytes[splice.byte_end..]);
    Ok(Some(out))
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

    let clang_bin_owned = clang_bin.to_path_buf();
    let req_for_splice = req.clone();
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
            let effective_bytes = match maybe_splice_trusted_clang_x86_intrinsics(
                &clang_bin_owned,
                &req_for_splice,
                &bytes_owned,
            )? {
                Some(spliced) => spliced,
                None => bytes_owned,
            };
            std::fs::write(&in_path, &effective_bytes)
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
            msvc_compat_version: String::new(),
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
            msvc_compat_version: String::new(),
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

    #[test]
    fn is_valid_object_for_target_validates_coff_x86_64_and_bigobj_structurally() {
        let make_section_hdr = |name: &[u8; 8], size_of_raw: u32, ptr_to_raw: u32| -> [u8; 40] {
            let mut sec = [0u8; 40];
            sec[0..8].copy_from_slice(name);
            sec[16..20].copy_from_slice(&size_of_raw.to_le_bytes());
            sec[20..24].copy_from_slice(&ptr_to_raw.to_le_bytes());
            sec
        };
        let make_std_coff = |sections: &[([u8; 8], u32, u32)],
                             raw_tail: &[u8],
                             ptr_to_symtab: u32,
                             num_symbols: u32,
                             strtab: Option<&[u8]>| {
            let mut buf = vec![0u8; COFF_HEADER_SIZE];
            buf[0..2].copy_from_slice(&COFF_MACHINE_AMD64.to_le_bytes());
            buf[2..4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
            buf[8..12].copy_from_slice(&ptr_to_symtab.to_le_bytes());
            buf[12..16].copy_from_slice(&num_symbols.to_le_bytes());
            for (name, sz, ptr) in sections {
                buf.extend_from_slice(&make_section_hdr(name, *sz, *ptr));
            }
            buf.extend_from_slice(raw_tail);
            if let Some(st) = strtab {
                buf.extend_from_slice(st);
            }
            buf
        };
        let make_bigobj = |version: u16,
                           machine: u16,
                           class_id: &[u8; 16],
                           num_sections: u32,
                           ptr_to_symtab: u32,
                           num_symbols: u32| {
            let mut buf = vec![0u8; COFF_BIGOBJ_HEADER_SIZE];
            buf[0..4].copy_from_slice(&COFF_BIGOBJ_MAGIC);
            buf[4..6].copy_from_slice(&version.to_le_bytes());
            buf[6..8].copy_from_slice(&machine.to_le_bytes());
            buf[12..28].copy_from_slice(class_id);
            buf[44..48].copy_from_slice(&num_sections.to_le_bytes());
            buf[48..52].copy_from_slice(&ptr_to_symtab.to_le_bytes());
            buf[52..56].copy_from_slice(&num_symbols.to_le_bytes());
            buf
        };

        // 1. Valid standard COFF object with .text raw data + .bss (ptr_to_raw == 0 && size_of_raw > 0)
        //    and valid symbol table + 4-byte COFF string table header.
        // Header (20) + 2 sections (80) = 100; raw data at 100..104; symtab (1 * 18) at 104..122; strtab at 122..126.
        let mut sym_and_str = vec![0u8; COFF_SYMBOL_SIZE];
        sym_and_str.extend_from_slice(&4u32.to_le_bytes());
        let valid_std = make_std_coff(
            &[(*b".text\0\0\0", 4, 100), (*b".bss\0\0\0\0", 64, 0)],
            &[0xc3, 0x90, 0x90, 0x90],
            104,
            1,
            Some(&sym_and_str),
        );
        assert!(is_valid_object_for_target(
            &valid_std,
            "x86_64-pc-windows-msvc"
        ));
        assert!(!is_valid_object_for_target(
            &valid_std,
            "x86_64-unknown-linux-gnu"
        ));

        // 2. Valid COFF bigobj with .text + .bss + symbol table + 4-byte string table header.
        // Header (56) + 2 sections (80) = 136; raw data at 136..140; symtab (1 * 20) at 140..160; strtab at 160..164.
        let mut valid_bigobj = make_bigobj(2, COFF_MACHINE_AMD64, &COFF_BIGOBJ_CLASS_ID, 2, 140, 1);
        valid_bigobj.extend_from_slice(&make_section_hdr(b".text\0\0\0", 4, 136));
        valid_bigobj.extend_from_slice(&make_section_hdr(b".bss\0\0\0\0", 128, 0));
        valid_bigobj.extend_from_slice(&[0xc3, 0x90, 0x90, 0x90]);
        valid_bigobj.extend_from_slice(&[0u8; COFF_BIGOBJ_SYMBOL_SIZE]);
        valid_bigobj.extend_from_slice(&4u32.to_le_bytes());
        assert!(is_valid_object_for_target(
            &valid_bigobj,
            "x86_64-pc-windows-msvc"
        ));

        // 3. Rejections:
        // Bare 2-byte 0x64 0x86 and truncated headers.
        assert!(!is_valid_object_for_target(
            &[0x64, 0x86],
            "x86_64-pc-windows-msvc"
        ));
        assert!(!is_valid_object_for_target(
            &valid_std[..19],
            "x86_64-pc-windows-msvc"
        ));
        assert!(!is_valid_object_for_target(
            &valid_bigobj[..55],
            "x86_64-pc-windows-msvc"
        ));

        // PE MZ image rejected.
        let mut pe_mz = vec![0u8; 128];
        pe_mz[0..2].copy_from_slice(b"MZ");
        assert!(!is_valid_object_for_target(&pe_mz, "x86_64-pc-windows-msvc"));

        // Short import header (0x0000 0xFFFF with Version == 0) and wrong bigobj ClassID rejected.
        let short_import = make_bigobj(0, COFF_MACHINE_AMD64, &COFF_BIGOBJ_CLASS_ID, 1, 0, 0);
        assert!(!is_valid_object_for_target(
            &short_import,
            "x86_64-pc-windows-msvc"
        ));
        let bad_class_bigobj = make_bigobj(2, COFF_MACHINE_AMD64, &[0u8; 16], 1, 0, 0);
        assert!(!is_valid_object_for_target(
            &bad_class_bigobj,
            "x86_64-pc-windows-msvc"
        ));

        // Non-zero SizeOfOptionalHeader rejected.
        let mut opt_hdr_coff = make_std_coff(&[(*b".text\0\0\0", 4, 60)], &[0u8; 4], 0, 0, None);
        opt_hdr_coff[16..18].copy_from_slice(&16u16.to_le_bytes());
        assert!(!is_valid_object_for_target(
            &opt_hdr_coff,
            "x86_64-pc-windows-msvc"
        ));

        // Zero sections rejected (standard COFF and bigobj).
        let zero_sec_std = make_std_coff(&[], &[], 0, 0, None);
        assert!(!is_valid_object_for_target(
            &zero_sec_std,
            "x86_64-pc-windows-msvc"
        ));
        let zero_sec_big = make_bigobj(2, COFF_MACHINE_AMD64, &COFF_BIGOBJ_CLASS_ID, 0, 0, 0);
        assert!(!is_valid_object_for_target(
            &zero_sec_big,
            "x86_64-pc-windows-msvc"
        ));

        // ptr_to_raw < sec_table_end rejected.
        let overlap_raw = make_std_coff(&[(*b".text\0\0\0", 4, 20)], &[0u8; 4], 0, 0, None);
        assert!(!is_valid_object_for_target(
            &overlap_raw,
            "x86_64-pc-windows-msvc"
        ));

        // OOB section raw data rejected.
        let oob_raw = make_std_coff(&[(*b".text\0\0\0", 16, 60)], &[0u8; 4], 0, 0, None);
        assert!(!is_valid_object_for_target(
            &oob_raw,
            "x86_64-pc-windows-msvc"
        ));

        // ptr_to_symtab == 0 && num_symbols > 0 rejected.
        let orphan_syms = make_std_coff(&[(*b".text\0\0\0", 4, 60)], &[0u8; 4], 0, 1, None);
        assert!(!is_valid_object_for_target(
            &orphan_syms,
            "x86_64-pc-windows-msvc"
        ));

        // ptr_to_symtab < sec_table_end rejected.
        let overlap_sym = make_std_coff(
            &[(*b".text\0\0\0", 4, 60)],
            &[0u8; 4],
            20,
            1,
            Some(&sym_and_str),
        );
        assert!(!is_valid_object_for_target(
            &overlap_sym,
            "x86_64-pc-windows-msvc"
        ));

        // Missing 4-byte COFF string table header rejected.
        let missing_strtab = make_std_coff(
            &[(*b".text\0\0\0", 4, 60)],
            &[0u8; 4],
            64,
            1,
            Some(&vec![0u8; COFF_SYMBOL_SIZE]),
        );
        assert!(!is_valid_object_for_target(
            &missing_strtab,
            "x86_64-pc-windows-msvc"
        ));

        // Truncated string table size (declared larger than remaining bytes, or < 4) rejected.
        let mut trunc_strtab_buf = vec![0u8; COFF_SYMBOL_SIZE];
        trunc_strtab_buf.extend_from_slice(&32u32.to_le_bytes());
        let trunc_strtab = make_std_coff(
            &[(*b".text\0\0\0", 4, 60)],
            &[0u8; 4],
            64,
            1,
            Some(&trunc_strtab_buf),
        );
        assert!(!is_valid_object_for_target(
            &trunc_strtab,
            "x86_64-pc-windows-msvc"
        ));

        let mut small_strtab_buf = vec![0u8; COFF_SYMBOL_SIZE];
        small_strtab_buf.extend_from_slice(&3u32.to_le_bytes());
        let small_strtab = make_std_coff(
            &[(*b".text\0\0\0", 4, 60)],
            &[0u8; 4],
            64,
            1,
            Some(&small_strtab_buf),
        );
        assert!(!is_valid_object_for_target(
            &small_strtab,
            "x86_64-pc-windows-msvc"
        ));
    }

    #[tokio::test]
    async fn build_remote_clang_args_msvc_uses_driver_mode_cl_and_target_scoped_probe_preserves_objc() {
        let msvc_c_req = ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: "x86_64-pc-windows-msvc".to_string(),
            deployment_target: String::new(),
            language: "c".to_string(),
            compile_flags: vec!["/O2".to_string(), "/MD".to_string()],
            preprocessed_digest: "a".repeat(64),
            preprocessed_size_bytes: 16,
            inline_preprocessed: None,
            output_rel_path: "sqlite3.obj".to_string(),
            no_cache: false,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
            msvc_compat_version: "19.44.35207".to_string(),
        };
        let args_opt = build_remote_clang_args(
            &msvc_c_req,
            Path::new("/opt/input.i"),
            Path::new("/opt/out/output.o"),
        )
        .unwrap();
        assert_eq!(
            args_opt,
            vec![
                "--driver-mode=cl",
                "--target=x86_64-pc-windows-msvc",
                "-fms-compatibility-version=19.44.35207",
                "/clang:-ffile-prefix-map=/opt=.",
                "/clang:-fdebug-compilation-dir=.",
                "/nologo",
                "/Brepro",
                "/O2",
                "/MD",
                "/c",
                "/Fo/opt/out/output.o",
                "--",
                "/opt/input.i",
            ]
        );

        let mut msvc_cpp_req = msvc_c_req.clone();
        msvc_cpp_req.language = "c++".to_string();
        let args_users = build_remote_clang_args(
            &msvc_cpp_req,
            Path::new("/Users/dev/input.ii"),
            Path::new("/Users/dev/out/output.o"),
        )
        .unwrap();
        let dash_dash_idx = args_users.iter().position(|a| a == "--").unwrap();
        let fo_idx = args_users.iter().position(|a| a.starts_with("/Fo")).unwrap();
        assert!(fo_idx < dash_dash_idx);
        assert_eq!(args_users[dash_dash_idx + 1], "/Users/dev/input.ii");

        // Rejects objective-c and empty/malformed msvc_compat_version on MSVC targets.
        let mut bad_lang = msvc_c_req.clone();
        bad_lang.language = "objective-c".to_string();
        assert!(
            build_remote_clang_args(
                &bad_lang,
                Path::new("/tmp/in/input.mi"),
                Path::new("/tmp/out/output.o"),
            )
            .is_err()
        );
        let mut empty_ver = msvc_c_req.clone();
        empty_ver.msvc_compat_version = String::new();
        assert!(
            build_remote_clang_args(
                &empty_ver,
                Path::new("/tmp/in/input.i"),
                Path::new("/tmp/out/output.o"),
            )
            .is_err()
        );

        // Live probe + clang --driver-mode=cl compile if LLVM 19+ clang is present on host.
        let Some(clang) = discover_clang(None) else {
            return;
        };
        let darwin_cap = clang
            .info
            .target_capabilities
            .iter()
            .find(|c| c.target_triple == "aarch64-apple-darwin")
            .expect("discovered clang must include aarch64-apple-darwin target_capabilities");
        assert!(
            darwin_cap.languages.iter().any(|l| l == "objective-c"),
            "aarch64-apple-darwin must preserve objective-c: {:?}",
            clang.info
        );
        assert!(
            clang
                .info
                .supported_languages
                .iter()
                .any(|l| l == "objective-c"),
            "flat supported_languages must preserve objective-c for non-MSVC targets: {:?}",
            clang.info
        );
        let msvc_cap = clang
            .info
            .target_capabilities
            .iter()
            .find(|c| c.target_triple == "x86_64-pc-windows-msvc")
            .expect("discovered clang must include x86_64-pc-windows-msvc target_capabilities");
        assert_eq!(msvc_cap.languages, vec!["c", "c++"]);

        let msvc_src = b"#line 1 \"src/demo.cpp\"\nint msvc_add(int a, int b) { return a + b; }\n";
        let live_req = ExecuteCRequest {
            language: "c++".to_string(),
            compile_flags: vec!["/O2".to_string(), "/EHsc".to_string(), "/Z7".to_string()],
            preprocessed_digest: blake3::hash(msvc_src).to_hex().to_string(),
            preprocessed_size_bytes: msvc_src.len() as u64,
            ..msvc_c_req
        };
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let outcome = run_direct_clang_compile(
            &clang.clang_bin,
            &live_req,
            msvc_src,
            Duration::from_secs(30),
            MAX_REMOTE_C_OBJECT_BYTES,
            rx,
        )
        .await
        .expect("live clang --driver-mode=cl compile should succeed");
        assert_eq!(
            outcome.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&outcome.stderr)
        );
        assert!(!outcome.embeds_canonical_path);
        let obj = outcome
            .object_bytes
            .expect("MSVC compile must produce COFF object bytes");
        assert!(is_valid_object_for_target(&obj, "x86_64-pc-windows-msvc"));
    }

    #[cfg(unix)]
    #[test]
    fn discover_dtlto_clang_backends_filters_major_and_dedups() {
        assert_eq!(DEFAULT_CLANG_NAMES, &["clang-21", "clang-20", "clang-19", "clang"]);
        assert!(DEFAULT_CLANG_NAMES.iter().position(|&n| n == "clang-19").is_some());

        let write_fake_clang = |path: &Path, banner: &str| {
            let script = format!(
                r#"#!/bin/sh
if [ "${{1:-}}" = "--version" ]; then
  printf '%s\n' '{banner}'
  exit 0
fi
target=""
out=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target=*) target="${{1#--target=}}" ;;
    -o) shift; out="${{1:-}}" ;;
  esac
  shift
done
if [ -z "$out" ]; then
  exit 1
fi
case "$target" in
  x86_64-unknown-linux-gnu)
    printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\001\000\076\000' > "$out"
    ;;
  aarch64-unknown-linux-gnu)
    printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\001\000\267\000' > "$out"
    ;;
  *)
    exit 1
    ;;
esac
dd if=/dev/zero bs=1 count=44 >> "$out" 2>/dev/null
exit 0
"#
            );
            let status = std::process::Command::new("sh")
                .args([
                    "-c",
                    "cat > \"$1\" && chmod 0755 \"$1\"",
                    "sh",
                    &path.to_string_lossy(),
                ])
                .stdin(Stdio::piped())
                .spawn()
                .and_then(|mut child| {
                    use std::io::Write as _;
                    if let Some(mut stdin) = child.stdin.take() {
                        stdin.write_all(script.as_bytes())?;
                    }
                    child.wait()
                })
                .expect("write fake clang via sh");
            assert!(status.success());
        };

        let dir = tempfile::tempdir().unwrap();
        let dir_a = dir.path().join("bin_a");
        let dir_b = dir.path().join("bin_b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        // clang-19 (< 22) must be ignored.
        write_fake_clang(&dir_a.join("clang-19"), "Ubuntu clang version 19.1.7");
        // Apple clang must be ignored even if major >= 22.
        write_fake_clang(&dir_a.join("clang-24"), "Apple clang version 24.0.0");
        // clang-23 in dir_a and duplicate clang-23 in dir_b (same major -> deduped).
        let clang_23_a = dir_a.join("clang-23");
        write_fake_clang(&clang_23_a, "Ubuntu clang version 23.1.8");
        write_fake_clang(&dir_b.join("clang-23"), "Ubuntu clang version 23.1.8");
        // clang-22 in dir_a and symlink `clang -> clang-22` (same canonical path -> deduped).
        let clang_22_a = dir_a.join("clang-22");
        write_fake_clang(&clang_22_a, "Ubuntu clang version 22.1.8");
        std::os::unix::fs::symlink(&clang_22_a, dir_a.join("clang")).unwrap();

        let found = discover_dtlto_clang_backends_in_dirs(
            &[dir_a.as_path(), dir_b.as_path()],
            &["clang-24", "clang-23", "clang-22", "clang-19", "clang"],
        );
        assert_eq!(found.len(), 2, "expected 22 and 23 only, got: {found:?}");
        assert_eq!(found[0].clang_bin, clang_22_a);
        assert_eq!(found[0].info.llvm_major, 22);
        assert_eq!(
            found[0].info.supported_targets,
            vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "aarch64-unknown-linux-gnu".to_string(),
            ]
        );
        assert_eq!(found[1].clang_bin, clang_23_a);
        assert_eq!(found[1].info.llvm_major, 23);
        assert_eq!(
            found[1].info.supported_targets,
            vec![
                "x86_64-unknown-linux-gnu".to_string(),
                "aarch64-unknown-linux-gnu".to_string(),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn discover_llvm_split_tools_finds_sibling_and_rejects_missing() {
        assert_eq!(parse_llvm_tool_major_version("LLVM version 23.1.4"), Some(23));
        assert_eq!(
            parse_llvm_tool_major_version(
                "LLVM (http://llvm.org/):\n  LLVM version 23.1.4\n  Optimized build."
            ),
            Some(23)
        );
        assert_eq!(
            parse_llvm_tool_major_version("Ubuntu LLVM version 23.1.0"),
            Some(23)
        );
        assert_eq!(
            parse_llvm_tool_major_version("Apple LLVM version 23.0.0"),
            None
        );
        assert_eq!(
            parse_llvm_tool_major_version("Header\nApple LLVM 15.0\nLLVM version 23.1.0"),
            None
        );
        assert_eq!(parse_llvm_tool_major_version("clang version 23.1.0"), None);
        assert_eq!(parse_llvm_tool_major_version(""), None);

        let write_exec_script = |path: &Path, body: &str| {
            let status = std::process::Command::new("sh")
                .args([
                    "-c",
                    "cat > \"$1\" && chmod 0755 \"$1\"",
                    "sh",
                    &path.to_string_lossy(),
                ])
                .stdin(Stdio::piped())
                .spawn()
                .and_then(|mut child| {
                    use std::io::Write as _;
                    if let Some(mut stdin) = child.stdin.take() {
                        stdin.write_all(body.as_bytes())?;
                    }
                    child.wait()
                })
                .expect("write exec script via sh");
            assert!(status.success());
        };

        let dir = tempfile::tempdir().unwrap();
        let sibling_dir = dir.path().join("sibling");
        let missing_dir = dir.path().join("missing_opt");
        let unversioned_dir = dir.path().join("unversioned");
        let llvm23_bin_dir = dir.path().join("usr/lib/llvm-23/bin");
        let symlink_dir = dir.path().join("usr_bin");
        let sys_dir = dir.path().join("sys_bin");
        let path_dir = dir.path().join("path_bin");
        for d in [
            &sibling_dir,
            &missing_dir,
            &unversioned_dir,
            &llvm23_bin_dir,
            &symlink_dir,
            &sys_dir,
            &path_dir,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }

        let clang_in_sibling = sibling_dir.join("clang-23");
        write_exec_script(&clang_in_sibling, "#!/bin/sh\nexit 0\n");
        let split_23 = sibling_dir.join("llvm-split-23");
        let opt_23 = sibling_dir.join("opt-23");
        write_exec_script(&split_23, "#!/bin/sh\nexit 0\n");
        write_exec_script(&opt_23, "#!/bin/sh\nexit 0\n");

        // Major < MIN_DTLTO_CLANG_MAJOR (22) must return None immediately.
        assert_eq!(
            discover_llvm_split_tools_in_dirs(21, Some(&clang_in_sibling), &[], None),
            None
        );

        // 1. Versioned sibling binaries found hermetically.
        assert_eq!(
            discover_llvm_split_tools_in_dirs(23, Some(&clang_in_sibling), &[], None),
            Some(LlvmSplitTools {
                llvm_major: 23,
                llvm_split_bin: split_23.clone(),
                opt_bin: opt_23.clone(),
                libllvm_path: None,
                fused_split_bin: None,
                thin_link_bin: None,
            })
        );

        // 2. Missing or non-executable opt-23 returns None.
        let clang_in_missing = missing_dir.join("clang-23");
        write_exec_script(&clang_in_missing, "#!/bin/sh\nexit 0\n");
        write_exec_script(&missing_dir.join("llvm-split-23"), "#!/bin/sh\nexit 0\n");
        assert_eq!(
            discover_llvm_split_tools_in_dirs(23, Some(&clang_in_missing), &[], None),
            None
        );
        std::fs::write(missing_dir.join("opt-23"), b"#!/bin/sh\nexit 0\n").unwrap();
        assert_eq!(
            discover_llvm_split_tools_in_dirs(23, Some(&clang_in_missing), &[], None),
            None
        );

        // 3. Unversioned sibling outside `/llvm-23/` requires matching `--version` and rejects mismatch/Apple.
        let clang_in_unver = unversioned_dir.join("clang");
        write_exec_script(&clang_in_unver, "#!/bin/sh\nexit 0\n");
        write_exec_script(
            &unversioned_dir.join("llvm-split"),
            "#!/bin/sh\nprintf 'LLVM version 22.1.0\\n'\n",
        );
        write_exec_script(
            &unversioned_dir.join("opt"),
            "#!/bin/sh\nprintf 'LLVM version 23.1.0\\n'\n",
        );
        assert_eq!(
            discover_llvm_split_tools_in_dirs(23, Some(&clang_in_unver), &[], None),
            None
        );
        write_exec_script(
            &unversioned_dir.join("llvm-split"),
            "#!/bin/sh\nprintf 'LLVM (http://llvm.org/):\\n  LLVM version 23.1.4\\n'\n",
        );
        assert_eq!(
            discover_llvm_split_tools_in_dirs(23, Some(&clang_in_unver), &[], None),
            Some(LlvmSplitTools {
                llvm_major: 23,
                llvm_split_bin: unversioned_dir.join("llvm-split"),
                opt_bin: unversioned_dir.join("opt"),
                libllvm_path: None,
                fused_split_bin: None,
                thin_link_bin: None,
            })
        );

        // 4. Symlinked clang resolves canonical sibling `/llvm-23/bin` with unversioned tools.
        let real_clang = llvm23_bin_dir.join("clang");
        write_exec_script(&real_clang, "#!/bin/sh\nexit 0\n");
        write_exec_script(&llvm23_bin_dir.join("llvm-split"), "#!/bin/sh\nexit 0\n");
        write_exec_script(&llvm23_bin_dir.join("opt"), "#!/bin/sh\nexit 0\n");
        let symlink_clang = symlink_dir.join("clang-23");
        std::os::unix::fs::symlink(&real_clang, &symlink_clang).unwrap();
        assert_eq!(
            discover_llvm_split_tools_in_dirs(23, Some(&symlink_clang), &[], None),
            Some(LlvmSplitTools {
                llvm_major: 23,
                llvm_split_bin: llvm23_bin_dir.join("llvm-split"),
                opt_bin: llvm23_bin_dir.join("opt"),
                libllvm_path: None,
                fused_split_bin: None,
                thin_link_bin: None,
            })
        );

        // 5. Fallback to `system_dirs` and `path_env`.
        write_exec_script(&sys_dir.join("llvm-split-23"), "#!/bin/sh\nexit 0\n");
        write_exec_script(&sys_dir.join("opt-23"), "#!/bin/sh\nexit 0\n");
        assert_eq!(
            discover_llvm_split_tools_in_dirs(23, None, &[sys_dir.as_path()], None),
            Some(LlvmSplitTools {
                llvm_major: 23,
                llvm_split_bin: sys_dir.join("llvm-split-23"),
                opt_bin: sys_dir.join("opt-23"),
                libllvm_path: None,
                fused_split_bin: None,
                thin_link_bin: None,
            })
        );

        write_exec_script(&path_dir.join("llvm-split-23"), "#!/bin/sh\nexit 0\n");
        write_exec_script(&path_dir.join("opt-23"), "#!/bin/sh\nexit 0\n");
        assert_eq!(
            discover_llvm_split_tools_in_dirs(23, None, &[], Some(path_dir.as_os_str())),
            Some(LlvmSplitTools {
                llvm_major: 23,
                llvm_split_bin: path_dir.join("llvm-split-23"),
                opt_bin: path_dir.join("opt-23"),
                libllvm_path: None,
                fused_split_bin: None,
                thin_link_bin: None,
            })
        );

        // 6. Sibling `../lib/libLLVM.so.23.1` is discovered automatically alongside `/llvm-23/bin`.
        let llvm23_lib_dir = dir.path().join("usr/lib/llvm-23/lib");
        std::fs::create_dir_all(&llvm23_lib_dir).unwrap();
        let fake_libllvm = llvm23_lib_dir.join("libLLVM.so.23.1");
        std::fs::write(&fake_libllvm, b"fake-so").unwrap();
        let found = discover_llvm_split_tools_in_dirs(23, Some(&symlink_clang), &[], None)
            .expect("should find tools with sibling libLLVM");
        assert_eq!(found.libllvm_path, Some(fake_libllvm));
    }

    #[cfg(unix)]
    #[test]
    fn discover_llvm_split_tools_discovers_version_matched_fused_split_bin_and_rejects_mismatch() {
        let write_exec_script = |path: &Path, body: &str| {
            let status = std::process::Command::new("sh")
                .args([
                    "-c",
                    "cat > \"$1\" && chmod 0755 \"$1\"",
                    "sh",
                    &path.to_string_lossy(),
                ])
                .stdin(Stdio::piped())
                .spawn()
                .and_then(|mut child| {
                    use std::io::Write as _;
                    if let Some(mut stdin) = child.stdin.take() {
                        stdin.write_all(body.as_bytes())?;
                    }
                    child.wait()
                })
                .expect("write exec script via sh");
            assert!(status.success());
        };

        let dir = tempfile::tempdir().unwrap();
        let anchor_dir = dir.path().join("anchor");
        let llvm23_bin = dir.path().join("opt/llvm-23/bin");
        let override_dir = dir.path().join("override");
        for d in [&anchor_dir, &llvm23_bin, &override_dir] {
            std::fs::create_dir_all(d).unwrap();
        }

        // 1. Version-matched shardc-bc-split-23 sets fused_split_bin and supports_uniquified_split()
        //    even when libllvm_path is None.
        let clang_anchor = anchor_dir.join("clang-23");
        write_exec_script(&clang_anchor, "#!/bin/sh\nexit 0\n");
        write_exec_script(&anchor_dir.join("llvm-split-23"), "#!/bin/sh\nexit 0\n");
        write_exec_script(&anchor_dir.join("opt-23"), "#!/bin/sh\nexit 0\n");
        let fused_anchor = anchor_dir.join("shardc-bc-split-23");
        write_exec_script(
            &fused_anchor,
            "#!/bin/sh\nprintf 'shardc-bc-split LLVM version 23.1.8\\n'\n",
        );

        let tools = discover_llvm_split_tools_in_dirs(23, Some(&clang_anchor), &[], None)
            .expect("should discover tools with fused_split_bin");
        assert_eq!(tools.libllvm_path, None);
        assert_eq!(tools.fused_split_bin, Some(fused_anchor.clone()));
        assert!(tools.supports_uniquified_split());

        // 2. Wrong-major shardc-bc-split-23 (22 vs 23) is rejected -> fused_split_bin == None.
        write_exec_script(
            &fused_anchor,
            "#!/bin/sh\nprintf 'shardc-bc-split LLVM version 22.1.0\\n'\n",
        );
        let tools_mismatch = discover_llvm_split_tools_in_dirs(23, Some(&clang_anchor), &[], None)
            .expect("should still discover 3-tool splitters");
        assert_eq!(tools_mismatch.fused_split_bin, None);
        assert!(!tools_mismatch.supports_uniquified_split());

        // 3. Unversioned shardc-bc-split inside /llvm-23/bin/ with matching --version is discovered.
        let clang_llvm23 = llvm23_bin.join("clang");
        write_exec_script(&clang_llvm23, "#!/bin/sh\nexit 0\n");
        write_exec_script(&llvm23_bin.join("llvm-split"), "#!/bin/sh\nexit 0\n");
        write_exec_script(&llvm23_bin.join("opt"), "#!/bin/sh\nexit 0\n");
        let unversioned_fused = llvm23_bin.join("shardc-bc-split");
        write_exec_script(
            &unversioned_fused,
            "#!/bin/sh\nprintf 'shardc-bc-split LLVM version 23.1.8\\n'\n",
        );
        let tools_unver = discover_llvm_split_tools_in_dirs(23, Some(&clang_llvm23), &[], None)
            .expect("should discover unversioned tools in /llvm-23/bin");
        assert_eq!(tools_unver.fused_split_bin, Some(unversioned_fused.clone()));

        // 4. Env override takes precedence when version matches, and falls through to anchor/unversioned
        //    when env override has mismatched major (or None when anchor has none).
        let override_bin = override_dir.join("custom-splitter");
        write_exec_script(
            &override_bin,
            "#!/bin/sh\nprintf 'shardc-bc-split LLVM version 23.1.8\\n'\n",
        );
        let tools_override = discover_llvm_split_tools_in_dirs_with_libs(
            23,
            Some(&clang_llvm23),
            &[],
            None,
            &[],
            None,
            Some(&override_bin),
            None,
        )
        .expect("should discover with matching override");
        assert_eq!(tools_override.fused_split_bin, Some(override_bin.clone()));

        // Mismatched override falls through to matching anchor (/llvm-23/bin/shardc-bc-split).
        write_exec_script(
            &override_bin,
            "#!/bin/sh\nprintf 'shardc-bc-split LLVM version 22.1.0\\n'\n",
        );
        let tools_fallthrough = discover_llvm_split_tools_in_dirs_with_libs(
            23,
            Some(&clang_llvm23),
            &[],
            None,
            &[],
            None,
            Some(&override_bin),
            None,
        )
        .expect("should fall through to matching anchor");
        assert_eq!(tools_fallthrough.fused_split_bin, Some(unversioned_fused));

        // Mismatched override with mismatched anchor -> None.
        let tools_fallthrough_none = discover_llvm_split_tools_in_dirs_with_libs(
            23,
            Some(&clang_anchor),
            &[],
            None,
            &[],
            None,
            Some(&override_bin),
            None,
        )
        .expect("should discover base tools even when no fused binary matches");
        assert_eq!(tools_fallthrough_none.fused_split_bin, None);
    }

    #[cfg(unix)]
    fn write_test_exec_script(path: &Path, body: &str) {
        let status = std::process::Command::new("sh")
            .args([
                "-c",
                "cat > \"$1\" && chmod 0755 \"$1\"",
                "sh",
                &path.to_string_lossy(),
            ])
            .stdin(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write as _;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(body.as_bytes())?;
                }
                child.wait()
            })
            .expect("write exec script via sh");
        assert!(status.success());
    }

    #[cfg(unix)]
    #[test]
    fn discover_thin_link_bin_finds_versioned_sibling_and_verifies_major() {
        let dir = tempfile::tempdir().unwrap();
        let anchor_dir = dir.path().join("anchor");
        std::fs::create_dir_all(&anchor_dir).unwrap();

        let clang_anchor = anchor_dir.join("clang-23");
        write_test_exec_script(&clang_anchor, "#!/bin/sh\nexit 0\n");
        write_test_exec_script(&anchor_dir.join("llvm-split-23"), "#!/bin/sh\nexit 0\n");
        write_test_exec_script(&anchor_dir.join("opt-23"), "#!/bin/sh\nexit 0\n");

        let thin_link_anchor = anchor_dir.join("shardc-thin-link-23");
        write_test_exec_script(
            &thin_link_anchor,
            "#!/bin/sh\nprintf 'shardc-thin-link LLVM version 23.1.8\\n'\n",
        );

        let tools = discover_llvm_split_tools_in_dirs(23, Some(&clang_anchor), &[], None)
            .expect("should discover tools with thin_link_bin");
        assert_eq!(tools.thin_link_bin, Some(thin_link_anchor.clone()));

        write_test_exec_script(
            &thin_link_anchor,
            "#!/bin/sh\nprintf 'shardc-thin-link LLVM version 22.1.0\\n'\n",
        );
        let tools_mismatch =
            discover_llvm_split_tools_in_dirs(23, Some(&clang_anchor), &[], None)
                .expect("should still discover base tools when thin_link_bin major mismatches");
        assert_eq!(tools_mismatch.thin_link_bin, None);
    }

    #[cfg(unix)]
    #[test]
    fn discover_thin_link_bin_respects_env_override() {
        let dir = tempfile::tempdir().unwrap();
        let anchor_dir = dir.path().join("anchor");
        let override_dir = dir.path().join("override");
        std::fs::create_dir_all(&anchor_dir).unwrap();
        std::fs::create_dir_all(&override_dir).unwrap();

        let clang_anchor = anchor_dir.join("clang-23");
        write_test_exec_script(&clang_anchor, "#!/bin/sh\nexit 0\n");
        write_test_exec_script(&anchor_dir.join("llvm-split-23"), "#!/bin/sh\nexit 0\n");
        write_test_exec_script(&anchor_dir.join("opt-23"), "#!/bin/sh\nexit 0\n");

        let sibling_bin = anchor_dir.join("shardc-thin-link-23");
        write_test_exec_script(
            &sibling_bin,
            "#!/bin/sh\nprintf 'shardc-thin-link LLVM version 23.1.8\\n'\n",
        );

        let override_bin = override_dir.join("custom-thin-link");
        write_test_exec_script(
            &override_bin,
            "#!/bin/sh\nprintf 'shardc-thin-link LLVM version 23.1.8\\n'\n",
        );

        let tools_override = discover_llvm_split_tools_in_dirs_with_libs(
            23,
            Some(&clang_anchor),
            &[],
            None,
            &[],
            None,
            None,
            Some(&override_bin),
        )
        .expect("should discover with matching thin_link env override");
        assert_eq!(tools_override.thin_link_bin, Some(override_bin.clone()));

        // Mismatched override falls back to sibling shardc-thin-link-23.
        write_test_exec_script(
            &override_bin,
            "#!/bin/sh\nprintf 'shardc-thin-link LLVM version 22.1.0\\n'\n",
        );
        let tools_fallback = discover_llvm_split_tools_in_dirs_with_libs(
            23,
            Some(&clang_anchor),
            &[],
            None,
            &[],
            None,
            None,
            Some(&override_bin),
        )
        .expect("should fall back to sibling when override mismatches");
        assert_eq!(tools_fallback.thin_link_bin, Some(sibling_bin));
    }

    #[cfg(unix)]
    #[test]
    fn discover_thin_link_bin_allows_unversioned_inside_llvm_major_dir() {
        let dir = tempfile::tempdir().unwrap();
        let llvm23_bin = dir.path().join("opt/llvm-23/bin");
        std::fs::create_dir_all(&llvm23_bin).unwrap();

        let clang_llvm23 = llvm23_bin.join("clang");
        write_test_exec_script(&clang_llvm23, "#!/bin/sh\nexit 0\n");
        write_test_exec_script(&llvm23_bin.join("llvm-split"), "#!/bin/sh\nexit 0\n");
        write_test_exec_script(&llvm23_bin.join("opt"), "#!/bin/sh\nexit 0\n");

        let unversioned_thin_link = llvm23_bin.join("shardc-thin-link");
        write_test_exec_script(
            &unversioned_thin_link,
            "#!/bin/sh\nprintf 'shardc-thin-link LLVM version 23.1.8\\n'\n",
        );

        let tools = discover_llvm_split_tools_in_dirs(23, Some(&clang_llvm23), &[], None)
            .expect("should discover unversioned tools in /llvm-23/bin");
        assert_eq!(tools.thin_link_bin, Some(unversioned_thin_link));
    }

    #[test]
    fn dtlto_clang_search_dirs_prefers_env_then_opt_shardc_llvm_then_default() {
        let joined = std::env::join_paths([
            Path::new("/custom/llvm23/bin"),
            Path::new("/opt/shardc-llvm-23/bin"),
            Path::new("/custom/llvm23/bin"),
        ])
        .unwrap();
        let dirs = dtlto_clang_search_dirs_with_env(&|k| {
            (k == ENV_SHARDC_DTLTO_CLANG_DIR).then(|| joined.clone())
        });
        assert_eq!(dirs[0], PathBuf::from("/custom/llvm23/bin"));
        assert_eq!(dirs[1], PathBuf::from("/opt/shardc-llvm-23/bin"));
        let pos_opt25 = dirs
            .iter()
            .position(|p| p == Path::new("/opt/shardc-llvm-25/bin"))
            .unwrap();
        let pos_usr_bin = dirs
            .iter()
            .position(|p| p == Path::new("/usr/bin"))
            .unwrap();
        assert!(pos_opt25 < pos_usr_bin);
        // Deduplicated: /custom/llvm23/bin and /opt/shardc-llvm-23/bin each appear once.
        assert_eq!(
            dirs.iter()
                .filter(|p| *p == Path::new("/custom/llvm23/bin"))
                .count(),
            1
        );
        assert_eq!(
            dirs.iter()
                .filter(|p| *p == Path::new("/opt/shardc-llvm-23/bin"))
                .count(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn discover_dtlto_clang_backends_prefers_earlier_dir_unversioned_over_later_dir_versioned() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let preferred_dir = tmp.path().join("preferred");
        let fallback_dir = tmp.path().join("fallback");
        std::fs::create_dir_all(&preferred_dir).unwrap();
        std::fs::create_dir_all(&fallback_dir).unwrap();

        let write_fake_clang = |path: &Path, banner: &str| {
            let script = format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"--version\" ]; then\n\
                   printf '%s\\n' '{banner}'\n\
                   exit 0\n\
                 fi\n\
                 out=''\n\
                 prev=''\n\
                 for a in \"$@\"; do\n\
                   if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi\n\
                   prev=\"$a\"\n\
                 done\n\
                 python3 -c 'import struct,sys; h=bytearray(64); h[0:4]=b\"\\x7fELF\"; h[4]=2; h[5]=1; h[6]=1; struct.pack_into(\"<HH\",h,16,1,62); open(sys.argv[1],\"wb\").write(h)' \"$out\"\n"
            );
            std::fs::write(path, script).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };

        let preferred_clang = preferred_dir.join("clang");
        let fallback_clang_23 = fallback_dir.join("clang-23");
        write_fake_clang(&preferred_clang, "clang version 23.1.4");
        write_fake_clang(&fallback_clang_23, "Ubuntu clang version 23.1.8");

        let found = discover_dtlto_clang_backends_in_dirs(
            &[preferred_dir.as_path(), fallback_dir.as_path()],
            &["clang-23", "clang"],
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].info.llvm_major, 23);
        assert_eq!(found[0].clang_bin, preferred_clang);
        assert!(dir_has_llvm_major_segment(
            Path::new("/opt/shardc-llvm-23/bin"),
            23
        ));
    }

    #[test]
    fn extract_trusted_header_preprocess_flags_filters_to_safe_dialect_and_isa_flags() {
        let input: Vec<String> = [
            "-std=gnu23",
            "-msse4.2",
            "-mavx2",
            "-march=x86-64-v3",
            "-m64",
            "-ansi",
            "-O3",
            "-g",
            "-fPIC",
            "-march=native",
            "-Werror=implicit-function-declaration",
            "-I/etc",
            "-include",
            "@resp",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let filtered = extract_trusted_header_preprocess_flags(&input);
        assert_eq!(
            filtered,
            vec!["-std=gnu23", "-msse4.2", "-mavx2", "-march=x86-64-v3", "-m64", "-ansi"]
        );
    }

    #[tokio::test]
    async fn run_direct_clang_compile_splices_trusted_emmintrin_under_pure_cpp_output() {
        let Some(clang) = discover_clang(None) else {
            eprintln!("skipping: host clang 19+ not installed");
            return;
        };
        let inc_dir = discover_clang_resource_include_dir(&clang.clang_bin)
            .expect("host clang resource include dir must exist");
        let inc_dir_bytes = inc_dir.to_string_lossy().as_bytes().to_vec();

        // 1. Valid splice compiles with -g and leaks zero worker inc_dir paths.
        let src = b"# 1 \"src/simd.c\"\n/* shardc:splice-x86-intrin:v1 emmintrin.h */\n__m128i test_vec(void) { return _mm_set1_epi32(42); }\n";
        let req = ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            deployment_target: String::new(),
            language: "c".to_string(),
            compile_flags: vec!["-g".to_string(), "-O2".to_string()],
            preprocessed_digest: blake3::hash(src).to_hex().to_string(),
            preprocessed_size_bytes: src.len() as u64,
            inline_preprocessed: None,
            output_rel_path: "simd.o".to_string(),
            no_cache: false,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
            msvc_compat_version: String::new(),
        };
        let (_tx1, rx1) = tokio::sync::oneshot::channel();
        let outcome = run_direct_clang_compile(
            &clang.clang_bin,
            &req,
            src,
            Duration::from_secs(30),
            MAX_REMOTE_C_OBJECT_BYTES,
            rx1,
        )
        .await
        .expect("direct clang compile with trusted emmintrin splice should succeed");
        assert_eq!(
            outcome.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&outcome.stderr)
        );
        assert!(!outcome.embeds_canonical_path);
        let obj = outcome.object_bytes.expect("object bytes");
        assert!(is_valid_object_for_target(&obj, "x86_64-unknown-linux-gnu"));
        assert!(
            !obj.windows(inc_dir_bytes.len()).any(|w| w == inc_dir_bytes.as_slice()),
            "worker clang resource include path {} leaked into object bytes",
            inc_dir.display()
        );

        // 2. Disallowed splice header returns Err before spawning Clang.
        let bad_splice = b"/* shardc:splice-x86-intrin:v1 stdlib.h */\nint f(void) { return 0; }\n";
        let bad_req = ExecuteCRequest {
            preprocessed_digest: blake3::hash(bad_splice).to_hex().to_string(),
            preprocessed_size_bytes: bad_splice.len() as u64,
            ..req.clone()
        };
        let (_tx2, rx2) = tokio::sync::oneshot::channel();
        assert!(
            run_direct_clang_compile(
                &clang.clang_bin,
                &bad_req,
                bad_splice,
                Duration::from_secs(30),
                MAX_REMOTE_C_OBJECT_BYTES,
                rx2,
            )
            .await
            .is_err()
        );

        // 3. Alongside a valid splice directive:
        //    (a) user #define is NOT preprocessed (-x cpp-output rejects it / leaves SHARDC_NO_PP undefined).
        let macro_src = b"# 1 \"src/no_pp.c\"\n/* shardc:splice-x86-intrin:v1 emmintrin.h */\n#define SHARDC_NO_PP 42\nint f(void) { return SHARDC_NO_PP; }\n";
        let macro_req = ExecuteCRequest {
            preprocessed_digest: blake3::hash(macro_src).to_hex().to_string(),
            preprocessed_size_bytes: macro_src.len() as u64,
            ..req.clone()
        };
        let (_tx3, rx3) = tokio::sync::oneshot::channel();
        let macro_out = run_direct_clang_compile(
            &clang.clang_bin,
            &macro_req,
            macro_src,
            Duration::from_secs(30),
            MAX_REMOTE_C_OBJECT_BYTES,
            rx3,
        )
        .await
        .expect("clang compile error should return Ok(outcome)");
        assert_ne!(macro_out.exit_code, 0);

        //    (b) user #include <stdlib.h> fails (zero -isystem/system include search paths).
        let inc_src = b"# 1 \"src/no_inc.c\"\n/* shardc:splice-x86-intrin:v1 emmintrin.h */\n#include <stdlib.h>\nint f(void) { return 0; }\n";
        let inc_req = ExecuteCRequest {
            preprocessed_digest: blake3::hash(inc_src).to_hex().to_string(),
            preprocessed_size_bytes: inc_src.len() as u64,
            ..req
        };
        let (_tx4, rx4) = tokio::sync::oneshot::channel();
        let inc_out = run_direct_clang_compile(
            &clang.clang_bin,
            &inc_req,
            inc_src,
            Duration::from_secs(30),
            MAX_REMOTE_C_OBJECT_BYTES,
            rx4,
        )
        .await
        .expect("clang compile error should return Ok(outcome)");
        assert_ne!(inc_out.exit_code, 0);
    }
}
