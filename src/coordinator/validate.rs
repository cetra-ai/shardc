use std::collections::HashSet;
use std::path::Path;

use crate::proto::{
    CANONICAL_PREFIX, DriverKind, EnvVar, ExecuteRequest, ExecuteShardsRequest, InlineBlob,
    InputFile, InputKind, LinkMode, MAX_INLINE_C_PREPROCESSED_RAW_BYTES,
    MAX_INLINE_C_PREPROCESSED_WIRE_BYTES, MAX_INLINE_INPUT_BLOBS, MAX_INLINE_INPUT_FILE_BYTES,
    MAX_INLINE_INPUT_TOTAL_BYTES, RemapOverride, RustdocMergeMode, ThinLtoMode,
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

/// Returns `true` when `a` and `b` are equal or one is an ancestor directory of the other.
pub fn mount_paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Validates a `real_ws_manifest_root` against `real_manifest_dir` and optional `real_out_dir`.
pub fn validate_real_ws_manifest_root(
    real_ws_manifest_root: &str,
    real_manifest_dir: &str,
    real_out_dir: Option<&str>,
) -> Result<(), String> {
    validate_real_manifest_dir_mount_path(real_ws_manifest_root)?;
    validate_real_manifest_dir_mount_path(real_manifest_dir)?;
    let Some(rel) = real_manifest_dir
        .strip_prefix(real_ws_manifest_root)
        .and_then(|s| s.strip_prefix('/'))
    else {
        return Err(format!(
            "real_ws_manifest_root {real_ws_manifest_root:?} must be a strict ancestor of CARGO_MANIFEST_DIR {real_manifest_dir:?}"
        ));
    };
    if !crate::action_key::can_stage_ws_manifest_for_rel(rel) {
        return Err(format!(
            "ws_manifest/Cargo.toml cannot be staged for relative CARGO_MANIFEST_DIR {rel:?}"
        ));
    }
    if let Some(real_out) = real_out_dir {
        let ws_toml = Path::new(real_ws_manifest_root).join("Cargo.toml");
        if mount_paths_overlap(&ws_toml, Path::new(real_out)) {
            return Err(format!(
                "real ws manifest path {} overlaps real OUT_DIR mount {real_out:?}",
                ws_toml.display()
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
    "RUSTDOC",
    "RUSTDOCFLAGS",
];

const FORBIDDEN_ENV_PREFIXES_UPPER: &[&str] = &["LD_", "DYLD_", "SHARDC_", "RUSTDOC_"];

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
/// or Worker execution (`driver_kind`, `target_triple`, `link_mode`, `input_manifest`,
/// `normalized_args`, `normalized_env`), enforcing explicit inline input limits.
pub fn validate_execute_request_args_and_env_with_inline_limits(
    req: &ExecuteRequest,
    max_file_bytes: usize,
    max_total_bytes: usize,
) -> Result<(), String> {
    let driver_kind = DriverKind::try_from(req.driver_kind)
        .map_err(|_| format!("unsupported driver_kind: {}", req.driver_kind))?;
    let merge_mode = RustdocMergeMode::try_from(req.rustdoc_merge_mode)
        .map_err(|_| format!("unsupported rustdoc_merge_mode: {}", req.rustdoc_merge_mode))?;
    if merge_mode != RustdocMergeMode::RustdocMergeDefault
        && driver_kind != DriverKind::RustdocTest
    {
        return Err("rustdoc_merge_mode is only allowed for DRIVER_KIND_RUSTDOC_TEST".to_string());
    }

    let link_mode = LinkMode::try_from(req.link_mode)
        .map_err(|_| format!("invalid link_mode: {}", req.link_mode))?;
    if driver_kind == DriverKind::Clippy && link_mode != LinkMode::None {
        return Err("DRIVER_KIND_CLIPPY requires LINK_MODE_NONE".to_string());
    }
    if driver_kind == DriverKind::RustdocTest && link_mode == LinkMode::None {
        return Err("DRIVER_KIND_RUSTDOC_TEST requires link_mode != LINK_MODE_NONE".to_string());
    }
    if driver_kind == DriverKind::RustdocTest && link_mode == LinkMode::SelfContained {
        return Err(
            "DRIVER_KIND_RUSTDOC_TEST does not support LINK_MODE_SELF_CONTAINED".to_string(),
        );
    }
    if link_mode == LinkMode::SelfContained {
        if !crate::toolchain::is_self_contained_wasm_target(&req.target_triple) {
            return Err(format!(
                "LINK_MODE_SELF_CONTAINED is only supported for wasm32-unknown-unknown, got {:?}",
                req.target_triple
            ));
        }
        if crate::action_key::request_is_proc_macro(req) {
            return Err(
                "LINK_MODE_SELF_CONTAINED is not allowed for proc-macro crates".to_string(),
            );
        }
    }

    if !crate::toolchain::validate_toolchain_spec(&req.target_triple)
        || req.target_triple.to_ascii_lowercase().ends_with(".json")
    {
        return Err(format!("invalid target_triple: {:?}", req.target_triple));
    }

    if link_mode != LinkMode::None
        && crate::action_key::args_have_linker_plugin_lto(&req.normalized_args)
    {
        if driver_kind == DriverKind::RustdocTest {
            return Err(
                "DRIVER_KIND_RUSTDOC_TEST does not support -C linker-plugin-lto linking"
                    .to_string(),
            );
        }
        if link_mode != LinkMode::ClientVirtualSysroot {
            return Err(
                "-C linker-plugin-lto linking requires LINK_MODE_CLIENT_VIRTUAL_SYSROOT"
                    .to_string(),
            );
        }
        if crate::toolchain::is_darwin_target(&req.target_triple)
            || crate::toolchain::is_windows_msvc_target(&req.target_triple)
            || crate::toolchain::is_self_contained_wasm_target(&req.target_triple)
            || !req.target_triple.contains("linux")
            || req.target_triple.contains("musl")
        {
            return Err(format!(
                "-C linker-plugin-lto linking is only supported for Linux non-musl targets, got {:?}",
                req.target_triple
            ));
        }
        if crate::action_key::request_is_proc_macro(req) {
            return Err(
                "-C linker-plugin-lto linking is not allowed for proc-macro crates".to_string(),
            );
        }
    }

    let thinlto_mode = ThinLtoMode::try_from(req.thinlto_mode)
        .map_err(|_| format!("unsupported thinlto_mode: {}", req.thinlto_mode))?;
    if thinlto_mode == ThinLtoMode::TransparentDtlto {
        if driver_kind != DriverKind::Rustc {
            return Err(
                "THIN_LTO_MODE_TRANSPARENT_DTLTO is only allowed for DRIVER_KIND_RUSTC"
                    .to_string(),
            );
        }
        if link_mode != LinkMode::ClientVirtualSysroot {
            return Err(
                "THIN_LTO_MODE_TRANSPARENT_DTLTO requires LINK_MODE_CLIENT_VIRTUAL_SYSROOT"
                    .to_string(),
            );
        }
        if !crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&req.target_triple.as_str()) {
            return Err(format!(
                "THIN_LTO_MODE_TRANSPARENT_DTLTO is only supported for Linux DTLTO targets, got {:?}",
                req.target_triple
            ));
        }
        if !crate::action_key::args_are_compiled_bin_or_test(&req.normalized_args) {
            return Err(
                "THIN_LTO_MODE_TRANSPARENT_DTLTO requires a compiled bin or --test target"
                    .to_string(),
            );
        }
        if !crate::action_key::args_have_effective_thin_lto_only(&req.normalized_args) {
            return Err(
                "THIN_LTO_MODE_TRANSPARENT_DTLTO requires effective -C lto=thin without -C linker-plugin-lto, -C instrument-coverage, or Cranelift"
                    .to_string(),
            );
        }
    } else if thinlto_mode == ThinLtoMode::ScopedRlibDtlto {
        if driver_kind != DriverKind::Rustc {
            return Err(
                "THIN_LTO_MODE_SCOPED_RLIB_DTLTO is only allowed for DRIVER_KIND_RUSTC"
                    .to_string(),
            );
        }
        if link_mode != LinkMode::ClientVirtualSysroot {
            return Err(
                "THIN_LTO_MODE_SCOPED_RLIB_DTLTO requires LINK_MODE_CLIENT_VIRTUAL_SYSROOT"
                    .to_string(),
            );
        }
        if !crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&req.target_triple.as_str()) {
            return Err(format!(
                "THIN_LTO_MODE_SCOPED_RLIB_DTLTO is only supported for Linux DTLTO targets, got {:?}",
                req.target_triple
            ));
        }
        if crate::action_key::request_is_proc_macro(req) {
            return Err(
                "THIN_LTO_MODE_SCOPED_RLIB_DTLTO is not allowed for proc-macro crates".to_string(),
            );
        }
        if crate::action_key::args_have_linker_plugin_lto(&req.normalized_args) {
            return Err(
                "THIN_LTO_MODE_SCOPED_RLIB_DTLTO requires -C linker-plugin-lto to be stripped from final link args"
                    .to_string(),
            );
        }
    }

    validate_clippy_conf_manifest(&req.input_manifest, driver_kind)?;
    validate_ws_manifest_manifest(
        &req.input_manifest,
        &req.normalized_env,
        &req.real_ws_manifest_root,
    )?;
    validate_ws_extra_manifest(
        &req.input_manifest,
        &req.normalized_env,
        &req.real_ws_manifest_root,
    )?;
    validate_inline_inputs_with_limits(
        &req.input_manifest,
        &req.inline_inputs,
        max_file_bytes,
        max_total_bytes,
    )?;
    if driver_kind == DriverKind::RustdocTest {
        validate_rustdoc_normalized_args(
            &req.normalized_args,
            &req.rustc_release,
            link_mode,
            &req.target_triple,
        )?;
    } else {
        validate_normalized_args(&req.normalized_args, link_mode, &req.target_triple)?;
    }
    validate_normalized_env(&req.normalized_env, driver_kind)?;
    Ok(())
}

/// Legacy/worker wrapper (kept verbatim for `src/worker/runner.rs:6530` and tests).
pub fn validate_execute_request_args_and_env(req: &ExecuteRequest) -> Result<(), String> {
    validate_execute_request_args_and_env_with_inline_limits(
        req,
        MAX_INLINE_INPUT_FILE_BYTES,
        MAX_INLINE_INPUT_TOTAL_BYTES,
    )
}

/// Validates `clippy_conf/` entries in `manifest` for driver gating, regular file kind,
/// safe canonical path, non-executable/non-symlink attributes, and at-most-one cardinality.
pub fn validate_clippy_conf_manifest(
    manifest: &[InputFile],
    driver_kind: DriverKind,
) -> Result<(), String> {
    let mut seen_clippy_conf = false;
    for entry in manifest {
        if entry.canonical_path == "clippy_conf" || entry.canonical_path.starts_with("clippy_conf/")
        {
            if driver_kind != DriverKind::Clippy {
                return Err(format!(
                    "clippy_conf manifest entry {:?} is only allowed for DRIVER_KIND_CLIPPY",
                    entry.canonical_path
                ));
            }
            if entry.kind != InputKind::Regular as i32 {
                return Err(format!(
                    "clippy_conf manifest entry {:?} must be INPUT_KIND_REGULAR",
                    entry.canonical_path
                ));
            }
            if !crate::action_key::is_valid_clippy_conf_canonical_path(&entry.canonical_path) {
                return Err(format!(
                    "invalid clippy_conf canonical_path: {:?}",
                    entry.canonical_path
                ));
            }
            if entry.is_executable || !entry.symlink_target.is_empty() {
                return Err(format!(
                    "clippy_conf manifest entry {:?} must not be executable or have symlink_target",
                    entry.canonical_path
                ));
            }
            if seen_clippy_conf {
                return Err("duplicate clippy_conf manifest entry".to_string());
            }
            seen_clippy_conf = true;
        }
    }
    Ok(())
}

/// Validates `ws_manifest/` entries in `manifest` for regular file kind, exact canonical path,
/// non-executable/non-symlink attributes, at-most-one cardinality, and non-colliding
/// `CARGO_MANIFEST_DIR` workspace-relative layout (or `real_ws_manifest_root`).
pub fn validate_ws_manifest_manifest(
    manifest: &[InputFile],
    normalized_env: &[EnvVar],
    real_ws_manifest_root: &str,
) -> Result<(), String> {
    let mut seen_ws_manifest = false;
    for entry in manifest {
        if entry.canonical_path == "ws_manifest"
            || entry.canonical_path.starts_with("ws_manifest/")
        {
            if entry.kind != InputKind::Regular as i32 {
                return Err(format!(
                    "ws_manifest manifest entry {:?} must be INPUT_KIND_REGULAR",
                    entry.canonical_path
                ));
            }
            if !crate::action_key::is_valid_ws_manifest_canonical_path(&entry.canonical_path) {
                return Err(format!(
                    "invalid ws_manifest canonical_path: {:?}",
                    entry.canonical_path
                ));
            }
            if entry.is_executable || !entry.symlink_target.is_empty() {
                return Err(format!(
                    "ws_manifest manifest entry {:?} must not be executable or have symlink_target",
                    entry.canonical_path
                ));
            }
            if seen_ws_manifest {
                return Err("duplicate ws_manifest manifest entry".to_string());
            }
            if real_ws_manifest_root.is_empty() {
                let Some(ws_rel) = crate::action_key::canonical_ws_rel_dir_from_env(normalized_env)
                else {
                    return Err(
                        "ws_manifest/Cargo.toml requires canonical workspace layout CARGO_MANIFEST_DIR"
                            .to_string(),
                    );
                };
                if !crate::action_key::can_stage_ws_manifest_for_rel(ws_rel) {
                    return Err(format!(
                        "ws_manifest/Cargo.toml cannot be staged for workspace rel path {ws_rel:?}"
                    ));
                }
            } else {
                if crate::action_key::canonical_ws_rel_dir_from_env(normalized_env).is_some() {
                    return Err(
                        "real_ws_manifest_root cannot be combined with canonical workspace CARGO_MANIFEST_DIR"
                            .to_string(),
                    );
                }
                let Some(real_mdir) =
                    crate::action_key::requested_manifest_dir_mount_from_env(normalized_env)
                else {
                    return Err(
                        "real_ws_manifest_root requires real CARGO_MANIFEST_DIR mount".to_string(),
                    );
                };
                validate_real_ws_manifest_root(
                    real_ws_manifest_root,
                    real_mdir,
                    crate::action_key::requested_out_dir_mount_from_env(normalized_env),
                )?;
            }
            seen_ws_manifest = true;
        }
    }
    if !real_ws_manifest_root.is_empty() && !seen_ws_manifest {
        return Err(
            "real_ws_manifest_root requires ws_manifest/Cargo.toml in input_manifest".to_string(),
        );
    }
    Ok(())
}

/// Validates `ws_extra/` entries in `manifest`:
/// - `kind == InputKind::Regular`, `!is_executable`, `symlink_target.is_empty()`
/// - valid `ws_extra/<rel>` via `parse_valid_ws_extra_rel`
/// - cardinality `<= MAX_WS_EXTRA_FILES`, no duplicates, and no pairwise file/dir prefix collision
///   (e.g. `ws_extra/foo` and `ws_extra/foo/bar`)
/// - `real_ws_manifest_root.is_empty()` (cannot combine `ws_extra/` with `real_ws_manifest_root`)
/// - `canonical_ws_rel_dir_from_env(normalized_env)` is `Some(ws_rel)` with `!ws_rel.is_empty()`
/// - `!ws_extra_rel_conflicts_with_ws_rel(rel, ws_rel)`
pub fn validate_ws_extra_manifest(
    manifest: &[InputFile],
    normalized_env: &[EnvVar],
    real_ws_manifest_root: &str,
) -> Result<(), String> {
    let mut seen_rels: HashSet<&str> = HashSet::new();
    let mut ancestor_dirs: HashSet<&str> = HashSet::new();
    let mut ws_extra_count = 0usize;

    for entry in manifest {
        if entry.canonical_path == "ws_extra"
            || entry.canonical_path.starts_with(crate::action_key::WS_EXTRA_PREFIX)
        {
            ws_extra_count += 1;
            if ws_extra_count > crate::action_key::MAX_WS_EXTRA_FILES {
                return Err(format!(
                    "ws_extra manifest entries exceed MAX_WS_EXTRA_FILES ({})",
                    crate::action_key::MAX_WS_EXTRA_FILES
                ));
            }
            if entry.kind != InputKind::Regular as i32 {
                return Err(format!(
                    "ws_extra manifest entry {:?} must be INPUT_KIND_REGULAR",
                    entry.canonical_path
                ));
            }
            if entry.is_executable || !entry.symlink_target.is_empty() {
                return Err(format!(
                    "ws_extra manifest entry {:?} must not be executable or have symlink_target",
                    entry.canonical_path
                ));
            }
            let Some(rel) = crate::action_key::parse_valid_ws_extra_rel(&entry.canonical_path)
            else {
                return Err(format!(
                    "invalid ws_extra canonical_path: {:?}",
                    entry.canonical_path
                ));
            };
            if !seen_rels.insert(rel) {
                return Err(format!(
                    "duplicate ws_extra manifest entry: {:?}",
                    entry.canonical_path
                ));
            }
            for (idx, _) in rel.match_indices('/') {
                ancestor_dirs.insert(&rel[..idx]);
            }
        }
    }

    if seen_rels.is_empty() {
        return Ok(());
    }

    if !real_ws_manifest_root.is_empty() {
        return Err("ws_extra entries cannot be combined with real_ws_manifest_root".to_string());
    }

    let Some(ws_rel) = crate::action_key::canonical_ws_rel_dir_from_env(normalized_env) else {
        return Err(
            "ws_extra entries require canonical workspace layout CARGO_MANIFEST_DIR".to_string(),
        );
    };
    if ws_rel.is_empty() {
        return Err(
            "ws_extra entries require non-empty workspace member relative path".to_string(),
        );
    }

    for &rel in &seen_rels {
        if ancestor_dirs.contains(rel) {
            return Err(format!(
                "ws_extra file/directory prefix collision at {:?}",
                format!("{}{rel}", crate::action_key::WS_EXTRA_PREFIX)
            ));
        }
        if crate::action_key::ws_extra_rel_conflicts_with_ws_rel(rel, ws_rel) {
            return Err(format!(
                "ws_extra entry {:?} conflicts with workspace member path {ws_rel:?}",
                format!("{}{rel}", crate::action_key::WS_EXTRA_PREFIX)
            ));
        }
    }

    Ok(())
}

/// Validates untrusted `inline_inputs` on `ExecuteRequest` / `ExecuteShardsRequest`
/// against explicit per-blob and cumulative wire/decoded caps before any decompression,
/// worker dispatch, or CAS write:
/// - cardinality `<= MAX_INLINE_INPUT_BLOBS`
/// - valid 64-hex BLAKE3 digests, no duplicates
/// - every digest referenced by a `Regular` or `TreeBundle` entry in `input_manifest`
/// - wire payload per blob `<= max_file_bytes` and cumulative wire bytes `<= max_total_bytes`
/// - declared raw size per blob `<= max_file_bytes` and cumulative raw bytes `<= max_total_bytes`
pub fn validate_inline_inputs_with_limits(
    manifest: &[InputFile],
    inline_inputs: &[InlineBlob],
    max_file_bytes: usize,
    max_total_bytes: usize,
) -> Result<(), String> {
    if inline_inputs.is_empty() {
        return Ok(());
    }
    if inline_inputs.len() > MAX_INLINE_INPUT_BLOBS {
        return Err(format!(
            "inline_inputs count {} exceeds MAX_INLINE_INPUT_BLOBS ({MAX_INLINE_INPUT_BLOBS})",
            inline_inputs.len()
        ));
    }

    let manifest_digests: HashSet<&str> = manifest
        .iter()
        .filter(|entry| {
            matches!(
                InputKind::try_from(entry.kind),
                Ok(InputKind::Regular | InputKind::TreeBundle)
            ) && !entry.digest.is_empty()
        })
        .map(|entry| entry.digest.as_str())
        .collect();

    let mut seen: HashSet<&str> = HashSet::with_capacity(inline_inputs.len());
    let mut total_wire_bytes: usize = 0;
    let mut total_declared_bytes: usize = 0;

    for blob in inline_inputs {
        crate::cas::CasStore::validate_digest(&blob.digest)
            .map_err(|e| format!("invalid inline_inputs digest {:?}: {e}", blob.digest))?;
        if !seen.insert(blob.digest.as_str()) {
            return Err(format!("duplicate inline_inputs digest {:?}", blob.digest));
        }
        if !manifest_digests.contains(blob.digest.as_str()) {
            return Err(format!(
                "inline_inputs digest {:?} is not referenced by input_manifest",
                blob.digest
            ));
        }
        if blob.data.len() > max_file_bytes {
            return Err(format!(
                "inline_inputs blob {:?} wire size {} exceeds MAX_INLINE_INPUT_FILE_BYTES ({max_file_bytes})",
                blob.digest,
                blob.data.len()
            ));
        }
        total_wire_bytes = total_wire_bytes.saturating_add(blob.data.len());
        if total_wire_bytes > max_total_bytes {
            return Err(format!(
                "inline_inputs total wire bytes {total_wire_bytes} exceeds MAX_INLINE_INPUT_TOTAL_BYTES ({max_total_bytes})"
            ));
        }

        let declared_raw = if blob.is_zstd {
            if blob.raw_len > max_file_bytes as u64 {
                return Err(format!(
                    "inline_inputs blob {:?} raw_len {} exceeds MAX_INLINE_INPUT_FILE_BYTES ({max_file_bytes})",
                    blob.digest, blob.raw_len
                ));
            }
            if blob.raw_len == 0 && !blob.data.is_empty() {
                return Err(format!(
                    "inline_inputs blob {:?} has non-empty zstd data for raw_len=0",
                    blob.digest
                ));
            }
            if blob.raw_len > 0 && blob.data.is_empty() {
                return Err(format!(
                    "inline_inputs blob {:?} has empty zstd data for raw_len={}",
                    blob.digest, blob.raw_len
                ));
            }
            blob.raw_len as usize
        } else {
            blob.data.len()
        };

        total_declared_bytes = total_declared_bytes.saturating_add(declared_raw);
        if total_declared_bytes > max_total_bytes {
            return Err(format!(
                "inline_inputs total declared bytes {total_declared_bytes} exceeds MAX_INLINE_INPUT_TOTAL_BYTES ({max_total_bytes})"
            ));
        }
    }
    Ok(())
}

/// Legacy/worker default wrapper enforcing `MAX_INLINE_INPUT_FILE_BYTES` (64 KiB)
/// and `MAX_INLINE_INPUT_TOTAL_BYTES` (512 KiB). Used by workers and existing callers.
pub fn validate_inline_inputs(
    manifest: &[InputFile],
    inline_inputs: &[InlineBlob],
) -> Result<(), String> {
    validate_inline_inputs_with_limits(
        manifest,
        inline_inputs,
        MAX_INLINE_INPUT_FILE_BYTES,
        MAX_INLINE_INPUT_TOTAL_BYTES,
    )
}

/// Validates untrusted `ExecuteShardsRequest` fields (`base_request` and `remap_overrides`)
/// with explicit inline input limits.
pub fn validate_execute_shards_request_with_inline_limits(
    req: &ExecuteShardsRequest,
    max_file_bytes: usize,
    max_total_bytes: usize,
) -> Result<(), String> {
    let base = req
        .base_request
        .as_ref()
        .ok_or_else(|| "ExecuteShardsRequest missing base_request".to_string())?;
    if base.driver_kind != DriverKind::Rustc as i32 {
        return Err("ExecuteShards only supports DRIVER_KIND_RUSTC".to_string());
    }
    validate_execute_request_args_and_env_with_inline_limits(
        base,
        max_file_bytes,
        max_total_bytes,
    )?;
    validate_remap_overrides(&req.remap_overrides)?;
    Ok(())
}

/// Legacy/worker wrapper enforcing `MAX_INLINE_INPUT_FILE_BYTES` and `MAX_INLINE_INPUT_TOTAL_BYTES`.
pub fn validate_execute_shards_request(req: &ExecuteShardsRequest) -> Result<(), String> {
    validate_execute_shards_request_with_inline_limits(
        req,
        MAX_INLINE_INPUT_FILE_BYTES,
        MAX_INLINE_INPUT_TOTAL_BYTES,
    )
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

fn is_ascii_dec_u32(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u32>().is_ok()
}

fn is_ascii_dec_u64(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok()
}

fn is_ascii_dec_or_hex_u32(s: &str) -> bool {
    is_ascii_dec_u32(s)
        || s.strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .is_some_and(|hex| {
                !hex.is_empty()
                    && hex.bytes().all(|b| b.is_ascii_hexdigit())
                    && u32::from_str_radix(hex, 16).is_ok()
            })
}

fn is_ascii_dec_or_hex_u64(s: &str) -> bool {
    is_ascii_dec_u64(s)
        || s.strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .is_some_and(|hex| {
                !hex.is_empty()
                    && hex.bytes().all(|b| b.is_ascii_hexdigit())
                    && u64::from_str_radix(hex, 16).is_ok()
            })
}

/// Stateless validator for `-C link-arg` / `-C link-args` tokens targeting
/// `x86_64-pc-windows-msvc` under `LinkMode::ClientVirtualSysroot` (`lld-link`).
#[derive(Debug, Clone, Default)]
pub struct MsvcLinkArgValidator;

impl MsvcLinkArgValidator {
    pub fn is_idle(&self) -> bool {
        true
    }

    pub fn push_token(&mut self, tok: &str) -> Result<(), String> {
        if tok.is_empty()
            || !tok.is_ascii()
            || tok.len() > 256
            || tok
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
            || tok.starts_with('@')
            || tok.contains('\\')
            || tok.contains("..")
        {
            return Err(format!("disallowed MSVC link-arg token: {tok:?}"));
        }

        let Some(body) = tok.strip_prefix('/').or_else(|| tok.strip_prefix('-')) else {
            return Err(format!(
                "MSVC link-arg token must start with '/' or '-': {tok:?}"
            ));
        };

        let (raw_flag, opt_val) = match body.split_once(':') {
            Some((f, v)) => (f, Some(v)),
            None => (body, None),
        };
        if raw_flag.is_empty() || opt_val == Some("") {
            return Err(format!("invalid MSVC link-arg flag syntax: {tok:?}"));
        }

        let flag = raw_flag.to_ascii_uppercase();
        let allowed = match (flag.as_str(), opt_val) {
            (
                "NOLOGO"
                | "DLL"
                | "DEBUG"
                | "DYNAMICBASE"
                | "HIGHENTROPYVA"
                | "NXCOMPAT"
                | "LARGEADDRESSAWARE"
                | "CETCOMPAT"
                | "RELEASE"
                | "BREPRO"
                | "NODEFAULTLIB"
                | "WX",
                None,
            ) => true,
            ("DEBUG", Some(val)) => matches!(
                val.to_ascii_uppercase().as_str(),
                "NONE" | "FULL" | "FASTLINK" | "GHASH" | "NOGHASH"
            ),
            ("OPT", Some(val)) => {
                !val.is_empty()
                    && val.split(',').all(|item| {
                        matches!(
                            item.to_ascii_uppercase().as_str(),
                            "REF" | "NOREF" | "ICF" | "NOICF" | "LBR" | "NOLBR"
                        )
                    })
            }
            (
                "INCREMENTAL"
                | "DYNAMICBASE"
                | "HIGHENTROPYVA"
                | "NXCOMPAT"
                | "LARGEADDRESSAWARE"
                | "FIXED"
                | "WX",
                Some(val),
            ) => val.eq_ignore_ascii_case("NO"),
            ("SUBSYSTEM", Some(val)) => {
                let (kind, opt_ver) = match val.split_once(',') {
                    Some((k, v)) => (k, Some(v)),
                    None => (val, None),
                };
                let kind_ok = matches!(
                    kind.to_ascii_uppercase().as_str(),
                    "CONSOLE" | "WINDOWS" | "NATIVE" | "POSIX" | "EFI_APPLICATION"
                );
                let ver_ok = match opt_ver {
                    None => true,
                    Some(ver) => match ver.split_once('.') {
                        Some((maj, min)) => is_ascii_dec_u32(maj) && is_ascii_dec_u32(min),
                        None => is_ascii_dec_u32(ver),
                    },
                };
                kind_ok && ver_ok
            }
            ("STACK" | "HEAP", Some(val)) => match val.split_once(',') {
                Some((reserve, commit)) => {
                    is_ascii_dec_or_hex_u64(reserve) && is_ascii_dec_or_hex_u64(commit)
                }
                None => is_ascii_dec_or_hex_u64(val),
            },
            ("ENTRY", Some(val)) => {
                !val.is_empty()
                    && val
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'$' | b'?'))
            }
            ("MACHINE", Some(val)) => {
                val.eq_ignore_ascii_case("X64") || val.eq_ignore_ascii_case("AMD64")
            }
            ("GUARD", Some(val)) => {
                matches!(val.to_ascii_uppercase().as_str(), "CF" | "NO" | "EHCONT")
            }
            ("MANIFEST", Some(val)) => {
                if val.eq_ignore_ascii_case("NO") || val.eq_ignore_ascii_case("EMBED") {
                    true
                } else if let Some((prefix, id_part)) = val.split_once(',') {
                    prefix.eq_ignore_ascii_case("EMBED")
                        && id_part
                            .split_once('=')
                            .is_some_and(|(k, v)| k.eq_ignore_ascii_case("ID") && is_ascii_dec_u32(v))
                } else {
                    false
                }
            }
            ("NODEFAULTLIB" | "DEFAULTLIB", Some(val)) => {
                crate::toolchain::is_safe_filename(val)
                    && val
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            }
            ("EXPORT", Some(val)) => {
                !val.is_empty()
                    && val.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'_' | b'@' | b'$' | b'?' | b'=' | b',')
                    })
            }
            ("PDBALTPATH", Some(val)) => val.eq_ignore_ascii_case("%_PDB%"),
            ("IGNORE", Some(val)) => !val.is_empty() && val.split(',').all(is_ascii_dec_u32),
            ("DEPENDENTLOADFLAG" | "ALIGN" | "FILEALIGN", Some(val)) => is_ascii_dec_or_hex_u32(val),
            ("VERSION", Some(val)) => match val.split_once('.') {
                Some((maj, min)) => is_ascii_dec_u32(maj) && is_ascii_dec_u32(min),
                None => is_ascii_dec_u32(val),
            },
            _ => false,
        };

        if !allowed {
            return Err(format!("disallowed MSVC link-arg token: {tok:?}"));
        }
        Ok(())
    }

    pub fn finish(&self) -> Result<(), String> {
        Ok(())
    }
}

fn validate_codegen_value(
    val: &str,
    link_mode: LinkMode,
    is_darwin: bool,
    is_windows_msvc: bool,
    darwin_link_arg_state: &mut DarwinLinkArgValidator,
    msvc_link_arg_state: &mut MsvcLinkArgValidator,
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
            if matches!(link_mode, LinkMode::None | LinkMode::SelfContained) {
                return Err(format!(
                    "-C {key} is not allowed when link_mode is {}",
                    if link_mode == LinkMode::None {
                        "LINK_MODE_NONE"
                    } else {
                        "LINK_MODE_SELF_CONTAINED"
                    }
                ));
            }
            let use_darwin_validator = is_darwin && link_mode == LinkMode::ClientVirtualSysroot;
            let use_msvc_validator =
                is_windows_msvc && link_mode == LinkMode::ClientVirtualSysroot;
            if key == "link-arg" {
                if use_darwin_validator {
                    darwin_link_arg_state.push_token(rhs)?;
                } else if use_msvc_validator {
                    msvc_link_arg_state.push_token(rhs)?;
                } else {
                    validate_link_arg_token(rhs)?;
                }
            } else {
                let mut count = 0usize;
                for tok in rhs.split_ascii_whitespace() {
                    count += 1;
                    if use_darwin_validator {
                        darwin_link_arg_state.push_token(tok)?;
                    } else if use_msvc_validator {
                        msvc_link_arg_state.push_token(tok)?;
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

fn validate_extern_value(val: &str) -> Result<(), String> {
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
    Ok(())
}

fn validate_remap_path_prefix_value(val: &str) -> Result<(), String> {
    let Some((from, _to)) = val.rsplit_once('=') else {
        return Err(format!("malformed --remap-path-prefix: {val:?}"));
    };
    if !is_under_canonical_root(from) {
        return Err(format!(
            "--remap-path-prefix source outside canonical root: {from:?}"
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

    let is_darwin = crate::toolchain::is_darwin_target(target_triple);
    let is_windows_msvc = crate::toolchain::is_windows_msvc_target(target_triple);
    let mut darwin_link_arg_state = DarwinLinkArgValidator::default();
    let mut msvc_link_arg_state = MsvcLinkArgValidator::default();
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
            validate_codegen_value(
                val,
                link_mode,
                is_darwin,
                is_windows_msvc,
                &mut darwin_link_arg_state,
                &mut msvc_link_arg_state,
            )?;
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
            validate_extern_value(val)?;
            i += step;
            continue;
        }

        // --remap-path-prefix
        if let Some(res) = take_long_flag_val(args, i, "--remap-path-prefix") {
            let (val, step) = res?;
            validate_remap_path_prefix_value(val)?;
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
    if is_windows_msvc && link_mode == LinkMode::ClientVirtualSysroot {
        msvc_link_arg_state.finish()?;
    }

    Ok(())
}

/// Validates normalized `rustdoc --test` arguments using a strict allowlist.
pub fn validate_rustdoc_normalized_args(
    args: &[String],
    rustc_release: &str,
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

    let is_darwin = crate::toolchain::is_darwin_target(target_triple);
    let is_windows_msvc = crate::toolchain::is_windows_msvc_target(target_triple);
    let mut darwin_link_arg_state = DarwinLinkArgValidator::default();
    let mut msvc_link_arg_state = MsvcLinkArgValidator::default();
    let mut after_double_dash = false;
    let mut saw_test = false;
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

        if arg == "--test" {
            saw_test = true;
            i += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "--display-doctest-warnings"
                | "--document-private-items"
                | "--document-hidden-items"
        ) {
            i += 1;
            continue;
        }

        if let Some(res) = take_short_flag_val(args, i, "-C")
            .or_else(|| take_long_flag_val(args, i, "--codegen"))
        {
            let (val, step) = res?;
            validate_codegen_value(
                val,
                link_mode,
                is_darwin,
                is_windows_msvc,
                &mut darwin_link_arg_state,
                &mut msvc_link_arg_state,
            )?;
            i += step;
            continue;
        }

        if let Some(res) = take_short_flag_val(args, i, "-L")
            .or_else(|| take_long_flag_val(args, i, "--library-path"))
        {
            let (val, step) = res?;
            validate_l_search_path(val, link_mode, is_darwin)?;
            i += step;
            continue;
        }

        if let Some(res) = take_long_flag_val(args, i, "--extern") {
            let (val, step) = res?;
            validate_extern_value(val)?;
            i += step;
            continue;
        }

        if let Some(res) = take_long_flag_val(args, i, "--remap-path-prefix") {
            let (val, step) = res?;
            if !crate::action_key::rustdoc_supports_remap_path_prefix(rustc_release) {
                return Err(format!(
                    "--remap-path-prefix requires rustc >= 1.98 for DRIVER_KIND_RUSTDOC_TEST, got {rustc_release:?}"
                ));
            }
            validate_remap_path_prefix_value(val)?;
            i += step;
            continue;
        }

        if let Some(res) = take_long_flag_val(args, i, "--test-args") {
            let (val, step) = res?;
            crate::action_key::validate_rustdoc_test_args(val)?;
            i += step;
            continue;
        }

        if let Some(res) = take_short_flag_val(args, i, "-W")
            .or_else(|| take_short_flag_val(args, i, "-A"))
            .or_else(|| take_short_flag_val(args, i, "-D"))
            .or_else(|| take_short_flag_val(args, i, "-F"))
            .or_else(|| take_long_flag_val(args, i, "--warn"))
            .or_else(|| take_long_flag_val(args, i, "--allow"))
            .or_else(|| take_long_flag_val(args, i, "--deny"))
            .or_else(|| take_long_flag_val(args, i, "--forbid"))
            .or_else(|| take_long_flag_val(args, i, "--force-warn"))
        {
            let (val, step) = res?;
            if val.is_empty() || val == "help" || val == "=help" {
                return Err(format!("invalid lint flag value in {arg:?}: {val:?}"));
            }
            i += step;
            continue;
        }

        if let Some(res) = take_long_flag_val(args, i, "--cap-lints") {
            let (val, step) = res?;
            if !matches!(val, "allow" | "warn" | "deny" | "forbid") {
                return Err(format!("invalid --cap-lints value: {val:?}"));
            }
            i += step;
            continue;
        }

        if let Some(res) = take_long_flag_val(args, i, "--diagnostic-width") {
            let (val, step) = res?;
            if val.is_empty()
                || !val.bytes().all(|b| b.is_ascii_digit())
                || !val.parse::<u32>().is_ok_and(|n| n > 0)
            {
                return Err(format!("invalid --diagnostic-width value: {val:?}"));
            }
            i += step;
            continue;
        }

        let mut matched_other_long = false;
        for flag in [
            "--crate-name",
            "--crate-type",
            "--edition",
            "--crate-version",
            "--cfg",
            "--check-cfg",
            "--error-format",
            "--json",
            "--color",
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

        return Err(format!("disallowed rustdoc argument: {arg:?}"));
    }

    if !saw_test {
        return Err("DRIVER_KIND_RUSTDOC_TEST requires --test".to_string());
    }
    if is_darwin && link_mode == LinkMode::ClientVirtualSysroot {
        darwin_link_arg_state.finish()?;
    }
    if is_windows_msvc && link_mode == LinkMode::ClientVirtualSysroot {
        msvc_link_arg_state.finish()?;
    }

    Ok(())
}

fn validate_normalized_env(env: &[EnvVar], driver_kind: DriverKind) -> Result<(), String> {
    let mut seen_manifest_dir = false;
    let mut seen_out_dir = false;
    let mut real_manifest_mount: Option<&str> = None;
    let mut real_out_mount: Option<&str> = None;
    let mut seen_clippy_args = false;
    let mut seen_clippy_conf_dir = false;
    let mut seen_clippy_disable_docs_links = false;
    for ev @ EnvVar { key, value } in env {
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
        if driver_kind == DriverKind::RustdocTest && key.eq_ignore_ascii_case("RUSTC_BOOTSTRAP") {
            return Err(
                "RUSTC_BOOTSTRAP is not allowed in DRIVER_KIND_RUSTDOC_TEST normalized_env"
                    .to_string(),
            );
        }
        if upper.starts_with("CLIPPY_") {
            if driver_kind != DriverKind::Clippy {
                return Err(format!(
                    "CLIPPY_* env var {key:?} is only allowed for DRIVER_KIND_CLIPPY"
                ));
            }
            match key.as_str() {
                "CLIPPY_ARGS" => {
                    if seen_clippy_args {
                        return Err("duplicate CLIPPY_ARGS env var".to_string());
                    }
                    crate::action_key::validate_clippy_args(&ev.value)?;
                    seen_clippy_args = true;
                }
                "CLIPPY_CONF_DIR" => {
                    if seen_clippy_conf_dir {
                        return Err("duplicate CLIPPY_CONF_DIR env var".to_string());
                    }
                    crate::action_key::validate_clippy_conf_dir_canonical(&ev.value)?;
                    seen_clippy_conf_dir = true;
                }
                "CLIPPY_DISABLE_DOCS_LINKS" => {
                    if seen_clippy_disable_docs_links {
                        return Err("duplicate CLIPPY_DISABLE_DOCS_LINKS env var".to_string());
                    }
                    crate::action_key::validate_clippy_disable_docs_links(&ev.value)?;
                    seen_clippy_disable_docs_links = true;
                }
                _ => return Err(format!("unsupported CLIPPY_* env var: {key:?}")),
            }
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
                    real_manifest_mount = Some(value.as_str());
                }
            }
        }
        if key == "OUT_DIR" {
            if seen_out_dir {
                return Err("duplicate OUT_DIR env var".to_string());
            }
            seen_out_dir = true;
            if !value.is_empty() && !crate::action_key::is_canonical_out_dir(value) {
                validate_real_manifest_dir_mount_path(value)?;
                real_out_mount = Some(value.as_str());
            }
        }
    }
    if let (Some(m), Some(o)) = (real_manifest_mount, real_out_mount)
        && mount_paths_overlap(Path::new(m), Path::new(o))
    {
        return Err(format!(
            "real OUT_DIR mount {o:?} overlaps real CARGO_MANIFEST_DIR mount {m:?}"
        ));
    }
    Ok(())
}

pub const SUPPORTED_REMOTE_C_LANGUAGES: &[&str] = &[
    "c",
    "c++",
    "objective-c",
    "objective-c++",
];

pub const SUPPORTED_REMOTE_C_TARGETS: &[&str] = &[
    "aarch64-apple-darwin",
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
];

pub fn supported_remote_c_languages_for_target(target_triple: &str) -> &'static [&'static str] {
    if crate::toolchain::is_windows_msvc_target(target_triple) {
        &["c", "c++"]
    } else {
        SUPPORTED_REMOTE_C_LANGUAGES
    }
}

pub fn clang_supports_target_lang(
    info: &crate::proto::ClangToolchainInfo,
    target_triple: &str,
    language: &str,
) -> bool {
    if !info.target_capabilities.is_empty() {
        info.target_capabilities.iter().any(|cap| {
            cap.target_triple == target_triple && cap.languages.iter().any(|l| l == language)
        })
    } else {
        info.supported_targets.iter().any(|t| t == target_triple)
            && info.supported_languages.iter().any(|l| l == language)
    }
}

pub const MAX_REMOTE_C_PREPROCESSED_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const MAX_REMOTE_C_OBJECT_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB execution bound (distinct from cache cap)
pub const MAX_REMOTE_C_COMPILE_FLAGS: usize = 256;

/// Maps canonical language name to Clang's exact `-x <mode>` preprocessed input mode
/// (verified on LLVM 21: C is `"cpp-output"`, NOT `"c-cpp-output"`!).
pub fn clang_cpp_output_language(language: &str) -> Option<(&'static str, &'static str)> {
    match language {
        "c" => Some(("cpp-output", "input.i")),
        "c++" => Some(("c++-cpp-output", "input.ii")),
        "objective-c" => Some(("objective-c-cpp-output", "input.mi")),
        "objective-c++" => Some(("objective-c++-cpp-output", "input.mii")),
        _ => None,
    }
}

fn is_safe_m_ident(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'))
}

fn is_allowed_remote_c_flag(flag: &str) -> bool {
    // Optimization
    if matches!(
        flag,
        "-O" | "-O0" | "-O1" | "-O2" | "-O3" | "-Os" | "-Oz" | "-Og" | "-Ofast"
    ) {
        return true;
    }

    // Debug
    if matches!(
        flag,
        "-g" | "-g0"
            | "-g1"
            | "-g2"
            | "-g3"
            | "-ggdb"
            | "-gdwarf"
            | "-gdwarf-2"
            | "-gdwarf-3"
            | "-gdwarf-4"
            | "-gdwarf-5"
            | "-gline-tables-only"
            | "-gno-column-info"
    ) {
        return true;
    }

    // Language standards
    if matches!(flag, "-ansi" | "-pedantic" | "-pedantic-errors") {
        return true;
    }
    if let Some(std_val) = flag.strip_prefix("-std=") {
        return !std_val.is_empty()
            && std_val
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'+' | b':'));
    }

    // Warnings (explicitly excluding -Wp,*, -Wl,*, -Wa,* and any comma)
    if flag == "-w" {
        return true;
    }
    if let Some(warn_rest) = flag.strip_prefix("-W") {
        if flag.starts_with("-Wl,") || flag.starts_with("-Wa,") || flag.starts_with("-Wp,") {
            return false;
        }
        if let Some(no_rest) = warn_rest.strip_prefix("no-")
            && no_rest.is_empty()
        {
            return false;
        }
        return !warn_rest.is_empty()
            && warn_rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'=' | b'.' | b'-'));
    }

    // Codegen / ABI / PIC / Obj-C safe -f flags
    if matches!(
        flag,
        "-fPIC"
            | "-fpic"
            | "-fPIE"
            | "-fpie"
            | "-fno-PIC"
            | "-fno-pic"
            | "-fno-PIE"
            | "-fno-pie"
            | "-ffunction-sections"
            | "-fdata-sections"
            | "-fno-omit-frame-pointer"
            | "-fomit-frame-pointer"
            | "-fvisibility=default"
            | "-fvisibility=hidden"
            | "-fvisibility=internal"
            | "-fvisibility=protected"
            | "-fvisibility-inlines-hidden"
            | "-fno-exceptions"
            | "-fexceptions"
            | "-fno-rtti"
            | "-frtti"
            | "-fstrict-aliasing"
            | "-fno-strict-aliasing"
            | "-fstrict-overflow"
            | "-fno-strict-overflow"
            | "-fdelete-null-pointer-checks"
            | "-fno-delete-null-pointer-checks"
            | "-fwrapv"
            | "-fno-common"
            | "-fcommon"
            | "-funsigned-char"
            | "-fsigned-char"
            | "-fstack-protector"
            | "-fstack-protector-strong"
            | "-fstack-protector-all"
            | "-fno-stack-protector"
            | "-fblocks"
            | "-fobjc-arc"
            | "-fno-objc-arc"
            | "-fobjc-arc-exceptions"
            | "-fobjc-exceptions"
            | "-fobjc-weak"
            | "-fno-math-errno"
            | "-ffast-math"
            | "-funroll-loops"
            | "-fno-unroll-loops"
            | "-fno-asynchronous-unwind-tables"
            | "-fasynchronous-unwind-tables"
            | "-fno-unwind-tables"
            | "-funwind-tables"
            | "-fcolor-diagnostics"
            | "-fno-color-diagnostics"
            | "-fdiagnostics-color"
            | "-fdiagnostics-color=always"
            | "-fdiagnostics-color=never"
            | "-fdiagnostics-color=auto"
            | "-fdiagnostics-show-option"
            | "-fshort-enums"
            | "-fmerge-all-constants"
            | "-fno-builtin"
            | "-ftrivial-auto-var-init=zero"
            | "-ftrivial-auto-var-init=pattern"
            | "-ftrivial-auto-var-init=uninitialized"
            | "-fno-semantic-interposition"
            | "-fno-plt"
            | "-faligned-new"
    ) {
        return true;
    }
    if let Some(ver) = flag.strip_prefix("-fobjc-abi-version=") {
        return !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(builtin) = flag.strip_prefix("-fno-builtin-") {
        return !builtin.is_empty()
            && builtin
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    if let Some(align) = flag.strip_prefix("-falign-functions=") {
        return !align.is_empty() && align.bytes().all(|b| b.is_ascii_digit());
    }

    // Target-specific safe -m flags
    if matches!(
        flag,
        "-m64"
            | "-mthumb"
            | "-mno-red-zone"
            | "-mstackrealign"
            | "-mfma"
            | "-mpclmul"
            | "-maes"
            | "-msha"
            | "-mcrc32"
            | "-mcrypto"
            | "-moutline-atomics"
            | "-mno-outline-atomics"
            | "-mfloat-abi=soft"
            | "-mfloat-abi=softfp"
            | "-mfloat-abi=hard"
    ) {
        return true;
    }
    if let Some(rest) = flag.strip_prefix("-msse").or_else(|| flag.strip_prefix("-mavx")) {
        return rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    }
    if let Some(val) = flag
        .strip_prefix("-march=")
        .or_else(|| flag.strip_prefix("-mcpu="))
        .or_else(|| flag.strip_prefix("-mtune="))
    {
        return is_safe_m_ident(val)
            && !val
                .split('+')
                .next()
                .is_some_and(|base| base.eq_ignore_ascii_case("native"));
    }
    if let Some(val) = flag
        .strip_prefix("-mfpu=")
        .or_else(|| flag.strip_prefix("-mabi="))
    {
        return is_safe_m_ident(val);
    }

    // Miscellaneous safe flags
    matches!(
        flag,
        "-pthread"
            | "-pipe"
            | "-stdlib=libc++"
            | "-stdlib=libstdc++"
            | "-Qunused-arguments"
            | "-fno-ident"
    )
}

/// Validates `msvc_compat_version` (`-fms-compatibility-version`):
/// empty for non-MSVC targets; `major.minor[.patch]` with `major >= 19` for MSVC targets.
pub fn validate_c_msvc_compat_version(
    target_triple: &str,
    msvc_compat_version: &str,
) -> Result<(), String> {
    if !crate::toolchain::is_windows_msvc_target(target_triple) {
        if msvc_compat_version.is_empty() {
            return Ok(());
        }
        return Err(format!(
            "msvc_compat_version must be empty for non-MSVC target {target_triple:?}, got {msvc_compat_version:?}"
        ));
    }

    if msvc_compat_version.is_empty() || msvc_compat_version.len() > 32 {
        return Err(format!(
            "msvc_compat_version must be 1..=32 bytes for MSVC target {target_triple:?}, got {msvc_compat_version:?}"
        ));
    }
    let parts: Vec<&str> = msvc_compat_version.split('.').collect();
    if !(2..=3).contains(&parts.len()) {
        return Err(format!(
            "invalid msvc_compat_version {msvc_compat_version:?}: expected 2 or 3 dot-separated segments"
        ));
    }
    for part in &parts {
        if part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (*part != "0" && part.starts_with('0'))
        {
            return Err(format!(
                "invalid msvc_compat_version segment in {msvc_compat_version:?}"
            ));
        }
        if part.parse::<u32>().is_err() {
            return Err(format!(
                "msvc_compat_version segment out of u32 range in {msvc_compat_version:?}"
            ));
        }
    }
    let major: u32 = parts[0].parse().map_err(|_| {
        format!("invalid msvc_compat_version major version: {msvc_compat_version:?}")
    })?;
    if major < 19 {
        return Err(format!(
            "msvc_compat_version major version must be >= 19, got {msvc_compat_version:?}"
        ));
    }
    Ok(())
}

/// Strict exact canonical `clang-cl` casing allowlist for remote MSVC C/C++ codegen flags.
pub fn is_allowed_remote_msvc_c_flag(flag: &str) -> bool {
    if !flag.is_ascii()
        || flag.is_empty()
        || flag.len() > 256
        || flag.chars().any(|c| c.is_control() || c.is_whitespace())
        || flag.contains('\\')
        || flag.contains("..")
        || flag.contains('@')
    {
        return false;
    }
    let Some(body) = flag.strip_prefix('/').or_else(|| flag.strip_prefix('-')) else {
        return false;
    };
    if body.contains('/') {
        return false;
    }

    if matches!(
        body,
        // Optimization & codegen
        "O1" | "O2"
            | "Od"
            | "Ox"
            | "Os"
            | "Ot"
            | "Oi"
            | "Oi-"
            | "Oy"
            | "Oy-"
            | "Ob0"
            | "Ob1"
            | "Ob2"
            | "Ob3"
            | "Gy"
            | "Gy-"
            | "Gw"
            | "Gw-"
            | "GF"
            | "GF-"
            | "GS"
            | "GS-"
            | "GR"
            | "GR-"
            | "J"
            | "bigobj"
            | "nologo"
            | "Brepro"
            | "FS"
            | "utf-8"
            | "permissive"
            | "permissive-"
            // CRT selection
            | "MD"
            | "MT"
            | "MDd"
            | "MTd"
            // CodeView embedded debuginfo
            | "Z7"
            // Exception handling
            | "EHs"
            | "EHsc"
            | "EHa"
            | "EHc"
            | "EHc-"
            | "EHs-"
            | "EHa-"
            // Warnings
            | "w"
            | "W0"
            | "W1"
            | "W2"
            | "W3"
            | "W4"
            | "Wall"
            | "WX"
            | "WX-"
            // Standards (exact canonical clang-cl lowercase across LLVM 19+)
            | "std:c11"
            | "std:c17"
            | "std:c++14"
            | "std:c++17"
            | "std:c++20"
            | "std:c++latest"
            // Floating-point / arch / guard / volatile / diagnostics
            | "fp:precise"
            | "fp:fast"
            | "fp:strict"
            | "fp:except"
            | "fp:except-"
            | "arch:AVX"
            | "arch:AVX2"
            | "arch:AVX512"
            | "guard:cf"
            | "guard:cf-"
            | "volatile:iso"
            | "volatile:ms"
            | "diagnostics:column"
            | "diagnostics:caret"
            | "diagnostics:classic"
            // Conformance /Zc:*
            | "Zc:__cplusplus"
            | "Zc:inline"
            | "Zc:wchar_t"
            | "Zc:wchar_t-"
            | "Zc:forScope"
            | "Zc:rvalueCast"
            | "Zc:strictStrings"
            | "Zc:threadSafeInit"
            | "Zc:threadSafeInit-"
            | "Zc:alignedNew"
            | "Zc:alignedNew-"
            | "Zc:sizedDealloc"
            | "Zc:sizedDealloc-"
    ) {
        return true;
    }

    if let Some(rest) = body
        .strip_prefix("wd")
        .or_else(|| body.strip_prefix("we"))
        .or_else(|| body.strip_prefix("wl"))
        .or_else(|| body.strip_prefix("wo"))
        .or_else(|| body.strip_prefix("w1"))
        .or_else(|| body.strip_prefix("w2"))
        .or_else(|| body.strip_prefix("w3"))
        .or_else(|| body.strip_prefix("w4"))
    {
        return (1..=6).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_digit());
    }

    false
}

/// Validates every post-preprocess compile flag for `target_triple` against the
/// target-appropriate strict allowlist (shared by Client pre-check, Coordinator, and Worker).
pub fn validate_c_compile_flags_for_target(
    target_triple: &str,
    flags: &[String],
) -> Result<(), String> {
    if flags.len() > MAX_REMOTE_C_COMPILE_FLAGS {
        return Err(format!(
            "too many compile flags ({} > max {MAX_REMOTE_C_COMPILE_FLAGS})",
            flags.len()
        ));
    }
    if crate::toolchain::is_windows_msvc_target(target_triple) {
        for flag in flags {
            if !is_allowed_remote_msvc_c_flag(flag) {
                return Err(format!(
                    "MSVC compile flag not in remote allowlist: {flag:?}"
                ));
            }
        }
        Ok(())
    } else {
        validate_c_compile_flags(flags)
    }
}

/// Validates every post-preprocess compile flag against a strict allowlist (shared by
/// Client pre-check, Coordinator, and Worker defense-in-depth).
pub fn validate_c_compile_flags(flags: &[String]) -> Result<(), String> {
    if flags.len() > MAX_REMOTE_C_COMPILE_FLAGS {
        return Err(format!(
            "too many compile flags ({} > max {MAX_REMOTE_C_COMPILE_FLAGS})",
            flags.len()
        ));
    }
    for flag in flags {
        if flag.is_empty() || flag.len() > 256 {
            return Err(format!(
                "invalid compile flag length ({} bytes): {flag:?}",
                flag.len()
            ));
        }
        if flag.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!(
                "compile flag contains forbidden control or whitespace characters: {flag:?}"
            ));
        }
        if flag.starts_with('@')
            || !flag.starts_with('-')
            || flag.contains("..")
            || flag.contains('\\')
            || flag.contains('/')
        {
            return Err(format!(
                "disallowed compile flag syntax or path character: {flag:?}"
            ));
        }
        if !is_allowed_remote_c_flag(flag) {
            return Err(format!("compile flag not in remote allowlist: {flag:?}"));
        }
    }
    Ok(())
}

fn validate_c_deployment_target(
    target_triple: &str,
    deployment_target: &str,
) -> Result<(), String> {
    if crate::toolchain::is_darwin_target(target_triple) {
        if deployment_target.is_empty() {
            return Ok(());
        }
        if deployment_target.len() > 16 {
            return Err(format!(
                "deployment_target exceeds max length (16): {deployment_target:?}"
            ));
        }
        let parts: Vec<&str> = deployment_target.split('.').collect();
        if !(1..=3).contains(&parts.len()) {
            return Err(format!(
                "invalid macOS deployment_target: {deployment_target:?}"
            ));
        }
        for part in &parts {
            if part.is_empty()
                || !part.bytes().all(|b| b.is_ascii_digit())
                || (part.len() > 1 && part.starts_with('0'))
            {
                return Err(format!(
                    "invalid macOS deployment_target segment in {deployment_target:?}"
                ));
            }
        }
        let major: u32 = parts[0].parse().map_err(|_| {
            format!("invalid macOS deployment_target major version: {deployment_target:?}")
        })?;
        if major < 11 {
            return Err(format!(
                "macOS deployment_target major version must be >= 11, got {deployment_target:?}"
            ));
        }
        Ok(())
    } else if deployment_target.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "deployment_target must be empty for non-Darwin target {target_triple:?}, got {deployment_target:?}"
        ))
    }
}

/// Validates an untrusted `ExecuteCRequest` before Coordinator queueing/dispatch
/// or Worker `clang` execution.
pub fn validate_execute_c_request(req: &crate::proto::ExecuteCRequest) -> Result<(), String> {
    if req.protocol_version != crate::proto::PROTOCOL_VERSION {
        return Err(format!(
            "unsupported ExecuteC protocol_version: {} (expected {})",
            req.protocol_version,
            crate::proto::PROTOCOL_VERSION
        ));
    }
    if !SUPPORTED_REMOTE_C_TARGETS.contains(&req.target_triple.as_str()) {
        return Err(format!(
            "unsupported remote C target_triple: {:?}",
            req.target_triple
        ));
    }
    if !supported_remote_c_languages_for_target(&req.target_triple)
        .contains(&req.language.as_str())
        || clang_cpp_output_language(&req.language).is_none()
    {
        return Err(format!(
            "unsupported remote C language {:?} for target {:?}",
            req.language, req.target_triple
        ));
    }
    validate_c_deployment_target(&req.target_triple, &req.deployment_target)?;
    validate_c_msvc_compat_version(&req.target_triple, &req.msvc_compat_version)?;
    crate::cas::CasStore::validate_digest(&req.preprocessed_digest)
        .map_err(|e| format!("invalid preprocessed_digest: {e}"))?;
    if req.preprocessed_size_bytes == 0
        || req.preprocessed_size_bytes > MAX_REMOTE_C_PREPROCESSED_BYTES
    {
        return Err(format!(
            "preprocessed_size_bytes ({}) must be in 1..={MAX_REMOTE_C_PREPROCESSED_BYTES}",
            req.preprocessed_size_bytes
        ));
    }
    if !crate::toolchain::is_safe_filename(&req.output_rel_path)
        || req.output_rel_path.len() > 255
        || req.output_rel_path.bytes().any(|b| b == 0x7f)
    {
        return Err(format!(
            "unsafe output_rel_path: {:?}",
            req.output_rel_path
        ));
    }
    validate_c_compile_flags_for_target(&req.target_triple, &req.compile_flags)?;
    if let Some(ref inline) = req.inline_preprocessed {
        if inline.digest != req.preprocessed_digest {
            return Err(
                "inline_preprocessed digest does not match preprocessed_digest".to_string(),
            );
        }
        if req.preprocessed_size_bytes > MAX_INLINE_C_PREPROCESSED_RAW_BYTES as u64 {
            return Err(format!(
                "inline_preprocessed size {} exceeds MAX_INLINE_C_PREPROCESSED_RAW_BYTES ({MAX_INLINE_C_PREPROCESSED_RAW_BYTES})",
                req.preprocessed_size_bytes
            ));
        }
        if inline.data.len() > MAX_INLINE_C_PREPROCESSED_WIRE_BYTES {
            return Err(format!(
                "inline_preprocessed wire size {} exceeds MAX_INLINE_C_PREPROCESSED_WIRE_BYTES ({MAX_INLINE_C_PREPROCESSED_WIRE_BYTES})",
                inline.data.len()
            ));
        }
        if inline.is_zstd && inline.raw_len == 0 && !inline.data.is_empty() {
            return Err("inline_preprocessed has non-empty zstd data for raw_len=0".to_string());
        }
        if inline.is_zstd && inline.raw_len > 0 && inline.data.is_empty() {
            return Err("inline_preprocessed has empty zstd data for non-zero raw_len".to_string());
        }
        let declared_len = if inline.is_zstd {
            inline.raw_len
        } else {
            inline.data.len() as u64
        };
        if declared_len != req.preprocessed_size_bytes {
            return Err(format!(
                "inline_preprocessed declared length {declared_len} does not match preprocessed_size_bytes {}",
                req.preprocessed_size_bytes
            ));
        }
    }
    Ok(())
}

/// Prefix of the single-line marker emitted by the client requesting trusted worker-side
/// pre-expansion and splicing of allowlisted Clang x86 SIMD intrinsic headers into a
/// pure `-x cpp-output` / `-x c++-cpp-output` translation unit.
pub const X86_INTRIN_SPLICE_PREFIX: &[u8] = b"/* shardc:splice-x86-intrin:v1 ";
pub const X86_INTRIN_SPLICE_SUFFIX: &[u8] = b" */";

/// Strictly allowlisted x86 SIMD intrinsic headers that the worker may pre-expand from
/// its own Clang resource include directory (`-nostdinc -isystem <resource_dir>/include`).
pub const ALLOWED_DEFERRED_X86_INTRIN_HEADERS: &[&str] = &[
    "mmintrin.h",
    "xmmintrin.h",
    "emmintrin.h",
    "pmmintrin.h",
    "tmmintrin.h",
    "smmintrin.h",
    "nmmintrin.h",
    "immintrin.h",
    "x86intrin.h",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedX86IntrinSplice {
    /// Byte range `[byte_start..byte_end)` of the exact directive line (excluding trailing `\n`).
    pub byte_start: usize,
    pub byte_end: usize,
    /// Deduplicated, allowlisted header names in request order (1..=9).
    pub headers: Vec<&'static str>,
}

/// Scans `preprocessed_bytes` line-by-line for `/* shardc:splice-x86-intrin:v1 <h1[,h2,...]> */`.
///
/// - Returns `Ok(None)` if no line starts with `X86_INTRIN_SPLICE_PREFIX` (fast path).
/// - Returns `Ok(Some(splice))` iff `target_triple == "x86_64-unknown-linux-gnu"`, `language` is
///   `"c"` or `"c++"`, exactly ONE directive line exists, and every comma-separated header name
///   is in `ALLOWED_DEFERRED_X86_INTRIN_HEADERS` (no duplicates, non-empty).
/// - Returns `Err(...)` on malformed directive, disallowed header, duplicate directive, or
///   unsupported target/language.
pub fn find_trusted_x86_intrin_splice_directive(
    target_triple: &str,
    language: &str,
    preprocessed_bytes: &[u8],
) -> Result<Option<TrustedX86IntrinSplice>, String> {
    let mut found: Option<TrustedX86IntrinSplice> = None;
    let mut offset = 0usize;
    while offset < preprocessed_bytes.len() {
        let line_start = offset;
        let line_end = preprocessed_bytes[offset..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|rel| offset + rel)
            .unwrap_or(preprocessed_bytes.len());
        offset = (line_end + 1).min(preprocessed_bytes.len());
        let raw_line = &preprocessed_bytes[line_start..line_end];
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if !line.starts_with(X86_INTRIN_SPLICE_PREFIX) {
            continue;
        }
        if target_triple != "x86_64-unknown-linux-gnu" || !matches!(language, "c" | "c++") {
            return Err(format!(
                "x86 intrinsic splice directive is only supported for x86_64-unknown-linux-gnu c/c++ (got target={target_triple:?} lang={language:?})"
            ));
        }
        if found.is_some() {
            return Err("duplicate x86 intrinsic splice directive".to_string());
        }
        let body = line
            .strip_prefix(X86_INTRIN_SPLICE_PREFIX)
            .and_then(|s| s.strip_suffix(X86_INTRIN_SPLICE_SUFFIX))
            .ok_or_else(|| "malformed x86 intrinsic splice directive".to_string())?;
        let body_str = std::str::from_utf8(body)
            .map_err(|_| "non-UTF-8 x86 intrinsic splice directive".to_string())?;
        if body_str.is_empty() {
            return Err("empty header list in x86 intrinsic splice directive".to_string());
        }
        let mut headers: Vec<&'static str> = Vec::new();
        for part in body_str.split(',') {
            let Some(&canon) = ALLOWED_DEFERRED_X86_INTRIN_HEADERS
                .iter()
                .find(|&&h| h == part)
            else {
                return Err(format!(
                    "disallowed header {part:?} in x86 intrinsic splice directive"
                ));
            };
            if headers.contains(&canon) {
                return Err(format!(
                    "duplicate header {canon:?} in x86 intrinsic splice directive"
                ));
            }
            headers.push(canon);
        }
        found = Some(TrustedX86IntrinSplice {
            byte_start: line_start,
            byte_end: line_end,
            headers,
        });
    }
    Ok(found)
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

    fn base_valid_execute_c_request() -> crate::proto::ExecuteCRequest {
        crate::proto::ExecuteCRequest {
            protocol_version: crate::proto::PROTOCOL_VERSION,
            target_triple: "aarch64-apple-darwin".to_string(),
            deployment_target: "14.0".to_string(),
            language: "c".to_string(),
            compile_flags: vec![
                "-O2".to_string(),
                "-g".to_string(),
                "-std=gnu11".to_string(),
                "-Wall".to_string(),
                "-Wc++17-extensions".to_string(),
                "-Wno-unused-parameter".to_string(),
                "-fPIC".to_string(),
                "-fvisibility=hidden".to_string(),
                "-fblocks".to_string(),
                "-fobjc-arc".to_string(),
                "-fobjc-abi-version=2".to_string(),
                "-fno-builtin-memcpy".to_string(),
                "-falign-functions=16".to_string(),
                "-mcpu=apple-m1".to_string(),
                "-fno-delete-null-pointer-checks".to_string(),
                "-pthread".to_string(),
                "-stdlib=libc++".to_string(),
            ],
            preprocessed_digest: "a".repeat(64),
            preprocessed_size_bytes: 1024,
            inline_preprocessed: None,
            output_rel_path: "sqlite3.o".to_string(),
            no_cache: false,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
            msvc_compat_version: String::new(),
        }
    }

    #[test]
    fn validate_execute_c_request_accepts_darwin_and_linux_allowlisted_flags() {
        assert_eq!(
            clang_cpp_output_language("c"),
            Some(("cpp-output", "input.i"))
        );
        assert_eq!(
            clang_cpp_output_language("c++"),
            Some(("c++-cpp-output", "input.ii"))
        );
        assert_eq!(
            clang_cpp_output_language("objective-c"),
            Some(("objective-c-cpp-output", "input.mi"))
        );
        assert_eq!(
            clang_cpp_output_language("objective-c++"),
            Some(("objective-c++-cpp-output", "input.mii"))
        );
        assert_eq!(clang_cpp_output_language("assembly"), None);

        let darwin_c = base_valid_execute_c_request();
        assert_eq!(validate_execute_c_request(&darwin_c), Ok(()));

        let mut darwin_objc = base_valid_execute_c_request();
        darwin_objc.language = "objective-c++".to_string();
        darwin_objc.deployment_target = "15.2.1".to_string();
        darwin_objc.compile_flags = vec![
            "-O3".to_string(),
            "-std=c++20".to_string(),
            "-fobjc-arc".to_string(),
            "-fobjc-arc-exceptions".to_string(),
            "-fobjc-weak".to_string(),
            "-ftrivial-auto-var-init=zero".to_string(),
        ];
        assert_eq!(validate_execute_c_request(&darwin_objc), Ok(()));

        let mut darwin_empty_deploy = base_valid_execute_c_request();
        darwin_empty_deploy.deployment_target = String::new();
        assert_eq!(validate_execute_c_request(&darwin_empty_deploy), Ok(()));

        let linux_c = crate::proto::ExecuteCRequest {
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            deployment_target: String::new(),
            language: "c++".to_string(),
            compile_flags: vec![
                "-O2".to_string(),
                "-std=gnu++17".to_string(),
                "-mavx2".to_string(),
                "-msse4.2".to_string(),
                "-march=x86-64-v3".to_string(),
                "-fdiagnostics-color=auto".to_string(),
            ],
            ..base_valid_execute_c_request()
        };
        assert_eq!(validate_execute_c_request(&linux_c), Ok(()));

        let linux_arm64 = crate::proto::ExecuteCRequest {
            target_triple: "aarch64-unknown-linux-gnu".to_string(),
            deployment_target: String::new(),
            ..base_valid_execute_c_request()
        };
        assert_eq!(validate_execute_c_request(&linux_arm64), Ok(()));
    }

    #[test]
    fn validate_execute_c_request_rejects_plugins_config_paths_rsp_and_bad_targets() {
        let forbidden_flags = [
            "-fplugin=/tmp/evil.so",
            "-fplugin-arg-foo-bar",
            "--config=/etc/clang.cfg",
            "--config",
            "-Xclang",
            "-Xpreprocessor",
            "-mllvm",
            "-load",
            "-B/usr/bin",
            "--sysroot=/sysroot",
            "-isysroot",
            "-I/usr/include",
            "-isystem",
            "-iquote",
            "-idirafter",
            "-F/System/Library/Frameworks",
            "-iframework",
            "-include",
            "-imacros",
            "-o",
            "-c",
            "-E",
            "-S",
            "-MD",
            "-xc",
            "-target",
            "--target=aarch64-apple-darwin",
            "-arch",
            "-mmacosx-version-min=14.0",
            "-mmacos-version-min=14.0",
            "-mtargetos=macos14",
            "-fmodules",
            "-fmodule-map-file=module.map",
            "-save-temps",
            "-ftime-trace",
            "-fprofile-generate",
            "-fcoverage-mapping",
            "--coverage",
            "-emit-llvm",
            "-specs=/tmp/s",
            "-march=native",
            "-march=native+crc",
            "-mcpu=native",
            "-mcpu=native+crypto",
            "-mtune=native",
            "-Wl,-rpath,/tmp",
            "-Wa,--noexecstack",
            "-Wp,-MD,foo.d",
            "@args.rsp",
            "positional.c",
            "-Wfoo/bar",
            "-Wfoo..bar",
            "-Wfoo\\bar",
            "-Wfoo@bar",
            "-Wno-",
            "-O2 -Wall",
            "-O2\n-Wall",
        ];

        for bad in forbidden_flags {
            let mut req = base_valid_execute_c_request();
            req.compile_flags = vec![bad.to_string()];
            assert!(
                validate_execute_c_request(&req).is_err(),
                "expected rejection for flag {bad:?}"
            );
        }

        // Too many flags / oversized flag
        let mut too_many = base_valid_execute_c_request();
        too_many.compile_flags = vec!["-O2".to_string(); MAX_REMOTE_C_COMPILE_FLAGS + 1];
        assert!(validate_execute_c_request(&too_many).is_err());

        let mut too_long = base_valid_execute_c_request();
        too_long.compile_flags = vec![format!("-W{}", "a".repeat(255))];
        assert!(validate_execute_c_request(&too_long).is_err());

        // Bad protocol_version, target, language, deployment_target, digest, size, output_rel_path
        let mut bad_proto = base_valid_execute_c_request();
        bad_proto.protocol_version += 1;
        assert!(validate_execute_c_request(&bad_proto).is_err());

        let mut bad_target = base_valid_execute_c_request();
        bad_target.target_triple = "wasm32-unknown-unknown".to_string();
        assert!(validate_execute_c_request(&bad_target).is_err());

        let mut bad_lang = base_valid_execute_c_request();
        bad_lang.language = "rust".to_string();
        assert!(validate_execute_c_request(&bad_lang).is_err());

        for bad_deploy in ["10.15", "014.0", "14.01", "14.", ".14", "14.0.0.1", "14-beta"] {
            let mut bad_mac = base_valid_execute_c_request();
            bad_mac.deployment_target = bad_deploy.to_string();
            assert!(
                validate_execute_c_request(&bad_mac).is_err(),
                "expected rejection for macOS deployment_target {bad_deploy:?}"
            );
        }

        let mut linux_with_deploy = base_valid_execute_c_request();
        linux_with_deploy.target_triple = "x86_64-unknown-linux-gnu".to_string();
        linux_with_deploy.deployment_target = "14.0".to_string();
        assert!(validate_execute_c_request(&linux_with_deploy).is_err());

        let mut bad_digest = base_valid_execute_c_request();
        bad_digest.preprocessed_digest = "not-a-digest".to_string();
        assert!(validate_execute_c_request(&bad_digest).is_err());

        let mut zero_size = base_valid_execute_c_request();
        zero_size.preprocessed_size_bytes = 0;
        assert!(validate_execute_c_request(&zero_size).is_err());

        let mut huge_size = base_valid_execute_c_request();
        huge_size.preprocessed_size_bytes = MAX_REMOTE_C_PREPROCESSED_BYTES + 1;
        assert!(validate_execute_c_request(&huge_size).is_err());

        let mut bad_out = base_valid_execute_c_request();
        bad_out.output_rel_path = "../evil.o".to_string();
        assert!(validate_execute_c_request(&bad_out).is_err());

        let mut long_out = base_valid_execute_c_request();
        long_out.output_rel_path = "a".repeat(256);
        assert!(validate_execute_c_request(&long_out).is_err());

        let mut del_out = base_valid_execute_c_request();
        del_out.output_rel_path = "bad\x7f.o".to_string();
        assert!(validate_execute_c_request(&del_out).is_err());
    }

    #[test]
    fn validate_execute_c_request_msvc_accepts_safe_flags_and_rejects_paths_objc_and_bad_msc_ver() {
        let msvc_base = crate::proto::ExecuteCRequest {
            target_triple: "x86_64-pc-windows-msvc".to_string(),
            deployment_target: String::new(),
            language: "c++".to_string(),
            compile_flags: vec![
                "/O2".to_string(),
                "-MD".to_string(),
                "/Z7".to_string(),
                "/EHsc".to_string(),
                "/W4".to_string(),
                "/wd4100".to_string(),
                "/we4996".to_string(),
                "/w14244".to_string(),
                "/std:c++20".to_string(),
                "/arch:AVX2".to_string(),
                "/fp:precise".to_string(),
                "/guard:cf".to_string(),
                "/volatile:ms".to_string(),
                "/diagnostics:caret".to_string(),
                "/Zc:__cplusplus".to_string(),
                "/Zc:wchar_t-".to_string(),
                "/utf-8".to_string(),
                "/permissive-".to_string(),
                "/Brepro".to_string(),
                "/bigobj".to_string(),
                "/nologo".to_string(),
            ],
            output_rel_path: "sqlite3.obj".to_string(),
            msvc_compat_version: "19.44.35207".to_string(),
            ..base_valid_execute_c_request()
        };
        assert_eq!(validate_execute_c_request(&msvc_base), Ok(()));

        let mut msvc_c_two_part = msvc_base.clone();
        msvc_c_two_part.language = "c".to_string();
        msvc_c_two_part.compile_flags = vec!["/O2".to_string(), "/std:c17".to_string()];
        msvc_c_two_part.msvc_compat_version = "19.44".to_string();
        assert_eq!(validate_execute_c_request(&msvc_c_two_part), Ok(()));

        // Rejects objective-c / objective-c++ on MSVC targets.
        for bad_lang in ["objective-c", "objective-c++"] {
            let mut req = msvc_base.clone();
            req.language = bad_lang.to_string();
            assert!(
                validate_execute_c_request(&req).is_err(),
                "expected MSVC rejection for {bad_lang}"
            );
        }

        // Rejects empty, malformed, leading-zero, or <19 msvc_compat_version on MSVC.
        for bad_ver in ["", "19", "18.99", "19.04", "019.44", "19.44.1.2", "+19.44", "19.44."] {
            let mut req = msvc_base.clone();
            req.msvc_compat_version = bad_ver.to_string();
            assert!(
                validate_execute_c_request(&req).is_err(),
                "expected rejection for msvc_compat_version {bad_ver:?}"
            );
        }
        // Rejects non-empty msvc_compat_version on Linux/macOS targets.
        let mut unix_with_msvc_ver = base_valid_execute_c_request();
        unix_with_msvc_ver.msvc_compat_version = "19.44".to_string();
        assert!(validate_execute_c_request(&unix_with_msvc_ver).is_err());

        // Rejects forbidden MSVC flags, wrong-case flags, paths, and Unix flags on MSVC.
        let forbidden_msvc_flags = [
            "/TC",
            "/TP",
            "/Gt",
            "/Qspectre",
            "/Qpar",
            "/MP",
            "/await",
            "/I/usr/include",
            "/FIheader.h",
            "/Foout.obj",
            "/Fdout.pdb",
            "/Feout.exe",
            "/Faout.asm",
            "/Fpout.pch",
            "/Yc",
            "/Yu",
            "/Zi",
            "/ZI",
            "/GL",
            "/clang:-O3",
            "-Xclang",
            "/imsvc/inc",
            "/showIncludes",
            "/FR",
            "/Fr",
            "/arch:avx2",
            "/arch:SSE2",
            "/std:C11",
            "/std:c23",
            "/std:c++23",
            "//O2",
            "/O2/bad",
            "/wd",
            "/wd1234567",
            "/wdabc",
            "@args.rsp",
            "positional.c",
            "-fPIC",
            "/W4\\evil",
            "/W4..evil",
        ];
        for bad in forbidden_msvc_flags {
            let mut req = msvc_base.clone();
            req.compile_flags = vec![bad.to_string()];
            assert!(
                validate_execute_c_request(&req).is_err(),
                "expected MSVC rejection for flag {bad:?}"
            );
        }
    }

    #[test]
    fn validate_execute_request_clippy_rules_and_security_guards() {
        let valid_digest = "a".repeat(64);
        let clippy_conf_entry = InputFile {
            canonical_path: "clippy_conf/clippy.toml".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: valid_digest.clone(),
            symlink_target: String::new(),
        };

        // 1. Valid Clippy request with CLIPPY_ARGS, CLIPPY_CONF_DIR, CLIPPY_DISABLE_DOCS_LINKS,
        //    and clippy_conf/clippy.toml.
        let mut valid_clippy = base_valid_request();
        valid_clippy.driver_kind = DriverKind::Clippy as i32;
        valid_clippy.link_mode = LinkMode::None as i32;
        valid_clippy.normalized_env = vec![
            EnvVar {
                key: "CLIPPY_ARGS".to_string(),
                value: "__CLIPPY_HACKERY__--no-deps__CLIPPY_HACKERY__-D__CLIPPY_HACKERY__warnings__CLIPPY_HACKERY__".to_string(),
            },
            EnvVar {
                key: "CLIPPY_CONF_DIR".to_string(),
                value: "/__shardc__/clippy_conf".to_string(),
            },
            EnvVar {
                key: "CLIPPY_DISABLE_DOCS_LINKS".to_string(),
                value: "1".to_string(),
            },
        ];
        valid_clippy.input_manifest = vec![clippy_conf_entry.clone()];
        assert_eq!(validate_execute_request_args_and_env(&valid_clippy), Ok(()));

        // 2. Reject CLIPPY_* env vars on Rustc.
        for key in [
            "CLIPPY_ARGS",
            "CLIPPY_CONF_DIR",
            "CLIPPY_DISABLE_DOCS_LINKS",
            "clippy_args",
        ] {
            let mut rustc_req = base_valid_request();
            rustc_req.normalized_env.push(EnvVar {
                key: key.to_string(),
                value: String::new(),
            });
            assert!(
                validate_execute_request_args_and_env(&rustc_req).is_err(),
                "expected Rustc to reject {key}"
            );
        }

        // 3. Reject arbitrary CLIPPY_CONF_DIR, duplicate CLIPPY_CONF_DIR, and unsupported CLIPPY_*.
        for bad_conf_dir in ["/etc", "/__shardc__/ws", "/__shardc__/clippy_conf/sub", ""] {
            let mut req = valid_clippy.clone();
            req.normalized_env = vec![EnvVar {
                key: "CLIPPY_CONF_DIR".to_string(),
                value: bad_conf_dir.to_string(),
            }];
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for CLIPPY_CONF_DIR={bad_conf_dir:?}"
            );
        }

        let mut dup_conf_dir = valid_clippy.clone();
        dup_conf_dir.normalized_env.push(EnvVar {
            key: "CLIPPY_CONF_DIR".to_string(),
            value: "/__shardc__/src".to_string(),
        });
        assert!(validate_execute_request_args_and_env(&dup_conf_dir).is_err());

        let mut dup_clippy_args = valid_clippy.clone();
        dup_clippy_args.normalized_env.push(EnvVar {
            key: "CLIPPY_ARGS".to_string(),
            value: "--no-deps".to_string(),
        });
        assert!(validate_execute_request_args_and_env(&dup_clippy_args).is_err());

        let mut dup_docs_links = valid_clippy.clone();
        dup_docs_links.normalized_env.push(EnvVar {
            key: "CLIPPY_DISABLE_DOCS_LINKS".to_string(),
            value: "1".to_string(),
        });
        assert!(validate_execute_request_args_and_env(&dup_docs_links).is_err());

        let mut bad_clippy_key = valid_clippy.clone();
        bad_clippy_key.normalized_env.push(EnvVar {
            key: "CLIPPY_EVIL".to_string(),
            value: "1".to_string(),
        });
        assert!(validate_execute_request_args_and_env(&bad_clippy_key).is_err());

        // 4. Reject unsafe CLIPPY_ARGS and bad CLIPPY_DISABLE_DOCS_LINKS.
        for bad_args in [
            "-C__CLIPPY_HACKERY__linker=sh",
            "-Z__CLIPPY_HACKERY__unstable-options",
            "--fix",
            "-W__CLIPPY_HACKERY__help",
        ] {
            let mut req = valid_clippy.clone();
            req.normalized_env = vec![EnvVar {
                key: "CLIPPY_ARGS".to_string(),
                value: bad_args.to_string(),
            }];
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for CLIPPY_ARGS={bad_args:?}"
            );
        }

        let mut bad_docs_links = valid_clippy.clone();
        bad_docs_links.normalized_env = vec![EnvVar {
            key: "CLIPPY_DISABLE_DOCS_LINKS".to_string(),
            value: "yes".to_string(),
        }];
        assert!(validate_execute_request_args_and_env(&bad_docs_links).is_err());

        // 5. Reject clippy_conf/ symlink, traversal, wrong filename, executable, duplicate, and non-Clippy.
        let mut symlink_conf = valid_clippy.clone();
        symlink_conf.input_manifest = vec![InputFile {
            canonical_path: "clippy_conf/clippy.toml".to_string(),
            kind: InputKind::Symlink as i32,
            is_executable: false,
            digest: String::new(),
            symlink_target: "/etc/passwd".to_string(),
        }];
        assert!(validate_execute_request_args_and_env(&symlink_conf).is_err());

        for bad_path in [
            "clippy_conf",
            "clippy_conf/other.toml",
            "clippy_conf/../etc/passwd",
            "clippy_conf/sub/clippy.toml",
        ] {
            let mut req = valid_clippy.clone();
            req.input_manifest = vec![InputFile {
                canonical_path: bad_path.to_string(),
                ..clippy_conf_entry.clone()
            }];
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for clippy_conf path {bad_path:?}"
            );
        }

        let mut exec_conf = valid_clippy.clone();
        exec_conf.input_manifest = vec![InputFile {
            is_executable: true,
            ..clippy_conf_entry.clone()
        }];
        assert!(validate_execute_request_args_and_env(&exec_conf).is_err());

        let mut dup_conf = valid_clippy.clone();
        dup_conf.input_manifest = vec![
            clippy_conf_entry.clone(),
            InputFile {
                canonical_path: "clippy_conf/.clippy.toml".to_string(),
                ..clippy_conf_entry.clone()
            },
        ];
        assert!(validate_execute_request_args_and_env(&dup_conf).is_err());

        let mut rustc_with_conf = base_valid_request();
        rustc_with_conf.input_manifest = vec![clippy_conf_entry];
        assert!(validate_execute_request_args_and_env(&rustc_with_conf).is_err());

        // 6. Reject Clippy with link_mode != LINK_MODE_NONE.
        for bad_mode in [LinkMode::WorkerNativeLibc, LinkMode::ClientVirtualSysroot] {
            let mut req = valid_clippy.clone();
            req.link_mode = bad_mode as i32;
            assert!(validate_execute_request_args_and_env(&req).is_err());
        }

        // 7. Reject DriverKind::RustdocTest with LINK_MODE_NONE, non-default RustdocMergeMode on
        //    non-RustdocTest, and unknown driver_kind.
        let mut rustdoc_req = base_valid_request();
        rustdoc_req.driver_kind = DriverKind::RustdocTest as i32;
        assert!(validate_execute_request_args_and_env(&rustdoc_req).is_err());

        let mut bad_merge = base_valid_request();
        bad_merge.rustdoc_merge_mode = RustdocMergeMode::RustdocMergeForceMerged as i32;
        assert!(validate_execute_request_args_and_env(&bad_merge).is_err());

        let mut unknown_driver = base_valid_request();
        unknown_driver.driver_kind = 99;
        assert!(validate_execute_request_args_and_env(&unknown_driver).is_err());

        // 8. Reject ExecuteShards with DriverKind::Clippy.
        let shards_clippy = ExecuteShardsRequest {
            base_request: Some(valid_clippy),
            ..Default::default()
        };
        assert!(validate_execute_shards_request(&shards_clippy).is_err());
    }

    #[test]
    fn validate_execute_request_rustdoc_test_rules_and_security_guards() {
        let mut valid_rustdoc = base_valid_request();
        valid_rustdoc.driver_kind = DriverKind::RustdocTest as i32;
        valid_rustdoc.link_mode = LinkMode::ClientVirtualSysroot as i32;
        valid_rustdoc.rustc_release = "1.98.0".to_string();
        valid_rustdoc.rustdoc_merge_mode = RustdocMergeMode::RustdocMergeForceMerged as i32;
        valid_rustdoc.normalized_args = vec![
            "--test".to_string(),
            "--edition".to_string(),
            "2024".to_string(),
            "--crate-name".to_string(),
            "my_crate".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--crate-version".to_string(),
            "0.1.0".to_string(),
            "--display-doctest-warnings".to_string(),
            "--document-private-items".to_string(),
            "--document-hidden-items".to_string(),
            "--extern".to_string(),
            "dep=/__shardc__/deps/libdep.rlib".to_string(),
            "-L".to_string(),
            "dependency=/__shardc__/deps".to_string(),
            "--library-path".to_string(),
            "native=/__shardc__/native".to_string(),
            "-C".to_string(),
            "opt-level=2".to_string(),
            "--test-args".to_string(),
            "--nocapture my_test".to_string(),
            "--remap-path-prefix".to_string(),
            "/__shardc__/src=/src".to_string(),
            "-W".to_string(),
            "unused".to_string(),
            "--deny=warnings".to_string(),
            "--cap-lints=warn".to_string(),
            "--diagnostic-width=120".to_string(),
            "--".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        assert_eq!(
            validate_execute_request_args_and_env(&valid_rustdoc),
            Ok(())
        );

        let mut nightly_remap = valid_rustdoc.clone();
        nightly_remap.rustc_release = "1.100.0-nightly".to_string();
        assert_eq!(
            validate_execute_request_args_and_env(&nightly_remap),
            Ok(())
        );

        // Missing --test and --test after "--".
        let mut missing_test = valid_rustdoc.clone();
        missing_test.normalized_args = vec!["/__shardc__/src/lib.rs".to_string()];
        assert!(validate_execute_request_args_and_env(&missing_test).is_err());

        let mut test_after_dd = valid_rustdoc.clone();
        test_after_dd.normalized_args = vec!["--".to_string(), "--test".to_string()];
        assert!(validate_execute_request_args_and_env(&test_after_dd).is_err());

        // LinkMode::None rejected.
        let mut none_link = valid_rustdoc.clone();
        none_link.link_mode = LinkMode::None as i32;
        assert!(validate_execute_request_args_and_env(&none_link).is_err());

        // Disallowed rustdoc flags.
        let bad_arg_lists: &[&[&str]] = &[
            &["--test", "--target", "x86_64-unknown-linux-gnu", "/__shardc__/src/lib.rs"],
            &["--test", "-Z", "unstable-options", "/__shardc__/src/lib.rs"],
            &["--test", "--merge-doctests=yes", "/__shardc__/src/lib.rs"],
            &["--test", "--persist-doctests", "/__shardc__/emit", "/__shardc__/src/lib.rs"],
            &["--test", "--no-run", "/__shardc__/src/lib.rs"],
            &["--test", "--test-runtool", "/bin/sh", "/__shardc__/src/lib.rs"],
            &["--test", "--test-builder", "/bin/sh", "/__shardc__/src/lib.rs"],
            &["--test", "--test-run-directory", "/tmp", "/__shardc__/src/lib.rs"],
            &["--test", "--remap-path-scope=macro", "/__shardc__/src/lib.rs"],
            &["--test", "--html-in-header", "/__shardc__/src/h.html", "/__shardc__/src/lib.rs"],
            &["--test", "--out-dir", "/__shardc__/emit", "/__shardc__/src/lib.rs"],
            &["--test", "--emit", "link", "/__shardc__/src/lib.rs"],
            &["--test", "-l", "c", "/__shardc__/src/lib.rs"],
            &["--test", "--cap-lints=bogus", "/__shardc__/src/lib.rs"],
            &["--test", "--diagnostic-width=0", "/__shardc__/src/lib.rs"],
            &["--test", "--test-args", "--logfile=/tmp/x", "/__shardc__/src/lib.rs"],
            &["--test", "--test-args", "foo\u{3000}--nocapture", "/__shardc__/src/lib.rs"],
        ];
        for bad_args in bad_arg_lists {
            let mut req = valid_rustdoc.clone();
            req.normalized_args = bad_args.iter().map(|s| (*s).to_string()).collect();
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for args {bad_args:?}"
            );
        }

        // --remap-path-prefix rejected on rustc < 1.98 (both stable and nightly).
        for old_rel in ["1.95.0", "1.95.0-nightly", "1.97.9"] {
            let mut req = valid_rustdoc.clone();
            req.rustc_release = old_rel.to_string();
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected --remap-path-prefix rejection on {old_rel}"
            );
        }

        // Forbidden env vars on RustdocTest.
        for key in [
            "RUSTDOC_DOCTEST_BIN_PATH",
            "RUSTDOC",
            "RUSTDOCFLAGS",
            "RUSTC_BOOTSTRAP",
            "CLIPPY_ARGS",
        ] {
            let mut req = valid_rustdoc.clone();
            req.normalized_env.push(EnvVar {
                key: key.to_string(),
                value: "1".to_string(),
            });
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for env {key}"
            );
        }

        // RUSTDOC* env vars are also forbidden on DriverKind::Rustc, while RUSTC_BOOTSTRAP stays allowed.
        for key in ["RUSTDOC_DOCTEST_BIN_PATH", "RUSTDOC", "RUSTDOCFLAGS"] {
            let mut req = base_valid_request();
            req.normalized_env.push(EnvVar {
                key: key.to_string(),
                value: "1".to_string(),
            });
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected Rustc to reject {key}"
            );
        }
        let mut rustc_bootstrap = base_valid_request();
        rustc_bootstrap.normalized_env.push(EnvVar {
            key: "RUSTC_BOOTSTRAP".to_string(),
            value: "1".to_string(),
        });
        assert_eq!(
            validate_execute_request_args_and_env(&rustc_bootstrap),
            Ok(())
        );

        // ExecuteShards with DriverKind::RustdocTest must be rejected.
        let shards_rustdoc = ExecuteShardsRequest {
            base_request: Some(valid_rustdoc),
            ..Default::default()
        };
        assert!(validate_execute_shards_request(&shards_rustdoc).is_err());
    }

    #[test]
    fn validate_normalized_env_out_dir_accepts_canonical_and_valid_real_mount_and_rejects_overlap_and_reserved() {
        // Canonical OUT_DIR accepted.
        let mut req_canonical = base_valid_request();
        req_canonical.normalized_env = vec![EnvVar {
            key: "OUT_DIR".to_string(),
            value: "/__shardc__/out".to_string(),
        }];
        assert_eq!(validate_execute_request_args_and_env(&req_canonical), Ok(()));

        // Valid real OUT_DIR accepted.
        let mut req_real = base_valid_request();
        req_real.normalized_env = vec![EnvVar {
            key: "OUT_DIR".to_string(),
            value: "/Users/dev/target/debug/build/foo/out".to_string(),
        }];
        assert_eq!(validate_execute_request_args_and_env(&req_real), Ok(()));

        // Duplicate OUT_DIR rejected.
        let mut req_dup = base_valid_request();
        req_dup.normalized_env = vec![
            EnvVar {
                key: "OUT_DIR".to_string(),
                value: "/__shardc__/out".to_string(),
            },
            EnvVar {
                key: "OUT_DIR".to_string(),
                value: "/Users/dev/target/debug/build/foo/out".to_string(),
            },
        ];
        let dup_err = validate_execute_request_args_and_env(&req_dup).unwrap_err();
        assert!(dup_err.contains("duplicate OUT_DIR env var"), "{dup_err}");

        // Reserved prefix rejected.
        let mut req_reserved = base_valid_request();
        req_reserved.normalized_env = vec![EnvVar {
            key: "OUT_DIR".to_string(),
            value: "/usr/out".to_string(),
        }];
        assert!(validate_execute_request_args_and_env(&req_reserved).is_err());

        // Disjoint real CARGO_MANIFEST_DIR + real OUT_DIR accepted.
        let mut req_disjoint = base_valid_request();
        req_disjoint.normalized_env = vec![
            EnvVar {
                key: "CARGO_MANIFEST_DIR".to_string(),
                value: "/ws/crates/foo".to_string(),
            },
            EnvVar {
                key: "OUT_DIR".to_string(),
                value: "/scratch/target/debug/build/foo/out".to_string(),
            },
        ];
        assert_eq!(validate_execute_request_args_and_env(&req_disjoint), Ok(()));

        // Overlapping ancestor/descendant (CARGO_MANIFEST_DIR=/ws, OUT_DIR=/ws/target/out) rejected.
        let mut req_overlap_desc = base_valid_request();
        req_overlap_desc.normalized_env = vec![
            EnvVar {
                key: "CARGO_MANIFEST_DIR".to_string(),
                value: "/ws".to_string(),
            },
            EnvVar {
                key: "OUT_DIR".to_string(),
                value: "/ws/target/out".to_string(),
            },
        ];
        let err_desc = validate_execute_request_args_and_env(&req_overlap_desc).unwrap_err();
        assert!(err_desc.contains("overlaps real CARGO_MANIFEST_DIR mount"), "{err_desc}");

        // Overlapping equal and reverse ancestor/descendant also rejected.
        let mut req_overlap_eq = base_valid_request();
        req_overlap_eq.normalized_env = vec![
            EnvVar {
                key: "CARGO_MANIFEST_DIR".to_string(),
                value: "/ws/crate".to_string(),
            },
            EnvVar {
                key: "OUT_DIR".to_string(),
                value: "/ws/crate".to_string(),
            },
        ];
        assert!(validate_execute_request_args_and_env(&req_overlap_eq).is_err());

        let mut req_overlap_anc = base_valid_request();
        req_overlap_anc.normalized_env = vec![
            EnvVar {
                key: "CARGO_MANIFEST_DIR".to_string(),
                value: "/ws/crate/sub".to_string(),
            },
            EnvVar {
                key: "OUT_DIR".to_string(),
                value: "/ws/crate".to_string(),
            },
        ];
        assert!(validate_execute_request_args_and_env(&req_overlap_anc).is_err());

        // Non-overlapping sibling prefix (/ws/out vs /ws/out2) accepted.
        assert!(!mount_paths_overlap(Path::new("/ws/out"), Path::new("/ws/out2")));
    }

    #[test]
    fn validate_inline_inputs_enforces_count_size_total_membership_and_dedup() {
        use crate::cas::encode_inline_blob;

        let make_regular = |path: &str, digest: &str| InputFile {
            canonical_path: path.to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: digest.to_string(),
            symlink_target: String::new(),
        };

        // 1. Valid Regular + TreeBundle inline inputs right at exact 512 KiB total (8 * 64 KiB)
        //    including zstd-compressed payloads.
        let mut req_ok = base_valid_request();
        req_ok.input_manifest.clear();
        for i in 0..8u8 {
            let mut payload = vec![i; MAX_INLINE_INPUT_FILE_BYTES];
            payload[0] = i;
            let digest = blake3::hash(&payload).to_hex().to_string();
            req_ok.input_manifest.push(InputFile {
                canonical_path: if i == 0 {
                    "src".to_string()
                } else {
                    format!("deps/f{i}.rs")
                },
                kind: if i == 0 {
                    InputKind::TreeBundle as i32
                } else {
                    InputKind::Regular as i32
                },
                is_executable: false,
                digest: digest.clone(),
                symlink_target: String::new(),
            });
            let blob = encode_inline_blob(digest, payload);
            assert!(blob.is_zstd, "compressible 64 KiB blob should use zstd");
            req_ok.inline_inputs.push(blob);
        }
        assert_eq!(validate_execute_request_args_and_env(&req_ok), Ok(()));

        // 2. Zip-bomb total: 9 * 64 KiB = 576 KiB (> 512 KiB) compressed to a few hundred bytes
        //    must be rejected on both ExecuteRequest and ExecuteShardsRequest.
        let mut req_bomb = req_ok.clone();
        let bomb_payload = vec![0xEEu8; MAX_INLINE_INPUT_FILE_BYTES];
        let bomb_digest = blake3::hash(&bomb_payload).to_hex().to_string();
        req_bomb
            .input_manifest
            .push(make_regular("deps/bomb.rs", &bomb_digest));
        req_bomb
            .inline_inputs
            .push(encode_inline_blob(bomb_digest, bomb_payload));
        let err = validate_execute_request_args_and_env(&req_bomb).unwrap_err();
        assert!(err.contains("MAX_INLINE_INPUT_TOTAL_BYTES"), "{err}");

        let shards_bomb = ExecuteShardsRequest {
            base_request: Some(req_bomb),
            remap_overrides: Vec::new(),
            explicit_codegen_units: None,
            inject_lto_off: false,
            ..Default::default()
        };
        let err_shards = validate_execute_shards_request(&shards_bomb).unwrap_err();
        assert!(
            err_shards.contains("MAX_INLINE_INPUT_TOTAL_BYTES"),
            "{err_shards}"
        );

        // 3. Exact MAX_INLINE_INPUT_BLOBS (256) tiny blobs accepted; 257 rejected.
        let mut req_max_count = base_valid_request();
        req_max_count.input_manifest.clear();
        for i in 0..MAX_INLINE_INPUT_BLOBS {
            let payload = format!("fn f{i}() {{}}").into_bytes();
            let digest = blake3::hash(&payload).to_hex().to_string();
            req_max_count
                .input_manifest
                .push(make_regular(&format!("src/f{i}.rs"), &digest));
            req_max_count
                .inline_inputs
                .push(encode_inline_blob(digest, payload));
        }
        assert_eq!(
            validate_execute_request_args_and_env(&req_max_count),
            Ok(())
        );
        let extra = b"fn extra() {}".to_vec();
        let extra_digest = blake3::hash(&extra).to_hex().to_string();
        req_max_count
            .input_manifest
            .push(make_regular("src/extra.rs", &extra_digest));
        req_max_count
            .inline_inputs
            .push(encode_inline_blob(extra_digest, extra));
        let err_count = validate_execute_request_args_and_env(&req_max_count).unwrap_err();
        assert!(
            err_count.contains("MAX_INLINE_INPUT_BLOBS"),
            "{err_count}"
        );

        // 4. Single blob exceeding MAX_INLINE_INPUT_FILE_BYTES (raw or zstd raw_len).
        let big_payload = vec![0x42u8; MAX_INLINE_INPUT_FILE_BYTES + 1];
        let big_digest = blake3::hash(&big_payload).to_hex().to_string();
        let mut req_big_zstd = base_valid_request();
        req_big_zstd.input_manifest = vec![make_regular("src/big.rs", &big_digest)];
        req_big_zstd.inline_inputs = vec![encode_inline_blob(big_digest.clone(), big_payload.clone())];
        let err_big_zstd = validate_execute_request_args_and_env(&req_big_zstd).unwrap_err();
        assert!(
            err_big_zstd.contains("MAX_INLINE_INPUT_FILE_BYTES"),
            "{err_big_zstd}"
        );

        let mut req_big_raw = base_valid_request();
        req_big_raw.input_manifest = vec![make_regular("src/big.rs", &big_digest)];
        req_big_raw.inline_inputs = vec![InlineBlob {
            digest: big_digest.clone(),
            data: big_payload,
            is_zstd: false,
            raw_len: 0,
        }];
        let err_big_raw = validate_execute_request_args_and_env(&req_big_raw).unwrap_err();
        assert!(
            err_big_raw.contains("MAX_INLINE_INPUT_FILE_BYTES"),
            "{err_big_raw}"
        );

        // 5. Duplicate digest rejected.
        let small = b"fn dup() {}".to_vec();
        let small_digest = blake3::hash(&small).to_hex().to_string();
        let mut req_dup = base_valid_request();
        req_dup.input_manifest = vec![make_regular("src/dup.rs", &small_digest)];
        req_dup.inline_inputs = vec![
            encode_inline_blob(small_digest.clone(), small.clone()),
            encode_inline_blob(small_digest.clone(), small.clone()),
        ];
        let err_dup = validate_execute_request_args_and_env(&req_dup).unwrap_err();
        assert!(err_dup.contains("duplicate"), "{err_dup}");

        // 6. Unreferenced digest (and symlink-only digest) rejected.
        let mut req_unref = base_valid_request();
        req_unref.input_manifest = vec![InputFile {
            canonical_path: "src/link".to_string(),
            kind: InputKind::Symlink as i32,
            is_executable: false,
            digest: small_digest.clone(),
            symlink_target: "other".to_string(),
        }];
        req_unref.inline_inputs = vec![encode_inline_blob(small_digest.clone(), small)];
        let err_unref = validate_execute_request_args_and_env(&req_unref).unwrap_err();
        assert!(err_unref.contains("not referenced"), "{err_unref}");

        // 7. Invalid digest & non-empty zstd data for raw_len=0 rejected.
        let mut req_bad_digest = base_valid_request();
        req_bad_digest.inline_inputs = vec![InlineBlob {
            digest: "not-hex".to_string(),
            data: vec![1, 2, 3],
            is_zstd: false,
            raw_len: 0,
        }];
        assert!(validate_execute_request_args_and_env(&req_bad_digest).is_err());

        let mut req_bad_zstd_zero = base_valid_request();
        req_bad_zstd_zero.input_manifest = vec![make_regular("src/z.rs", &small_digest)];
        req_bad_zstd_zero.inline_inputs = vec![InlineBlob {
            digest: small_digest.clone(),
            data: vec![1, 2, 3],
            is_zstd: true,
            raw_len: 0,
        }];
        assert!(validate_execute_request_args_and_env(&req_bad_zstd_zero).is_err());

        // 8. is_zstd with raw_len > 0 and empty data rejected synchronously.
        let mut req_bad_zstd_empty = base_valid_request();
        req_bad_zstd_empty.input_manifest = vec![make_regular("src/z.rs", &small_digest)];
        req_bad_zstd_empty.inline_inputs = vec![InlineBlob {
            digest: small_digest.clone(),
            data: Vec::new(),
            is_zstd: true,
            raw_len: 16,
        }];
        assert!(validate_execute_request_args_and_env(&req_bad_zstd_empty).is_err());

        // 9. is_zstd with wire bloat (> MAX_INLINE_INPUT_FILE_BYTES) despite small raw_len rejected.
        let mut req_zstd_wire_bloat = base_valid_request();
        req_zstd_wire_bloat.input_manifest = vec![make_regular("src/z.rs", &small_digest)];
        req_zstd_wire_bloat.inline_inputs = vec![InlineBlob {
            digest: small_digest.clone(),
            data: vec![0u8; MAX_INLINE_INPUT_FILE_BYTES + 1],
            is_zstd: true,
            raw_len: 16,
        }];
        let err_wire = validate_execute_request_args_and_env(&req_zstd_wire_bloat).unwrap_err();
        assert!(err_wire.contains("wire size"), "{err_wire}");

        // 10. Cumulative wire bytes > MAX_INLINE_INPUT_TOTAL_BYTES despite small raw_len rejected.
        let mut req_wire_total = base_valid_request();
        req_wire_total.input_manifest.clear();
        for i in 0..9u8 {
            let d = format!("{i:02x}{}", "a".repeat(62));
            req_wire_total
                .input_manifest
                .push(make_regular(&format!("src/w{i}.rs"), &d));
            req_wire_total.inline_inputs.push(InlineBlob {
                digest: d,
                data: vec![0u8; MAX_INLINE_INPUT_FILE_BYTES],
                is_zstd: true,
                raw_len: 16,
            });
        }
        let err_wire_total = validate_execute_request_args_and_env(&req_wire_total).unwrap_err();
        assert!(err_wire_total.contains("total wire bytes"), "{err_wire_total}");

        // 11. ExecuteCRequest rejects zstd wire bloat on inline_preprocessed before cloning,
        //     accepts 512 KiB compressible zstd (wire <= 256 KiB), and rejects raw > 1 MiB.
        let c_req = crate::proto::ExecuteCRequest {
            protocol_version: crate::proto::PROTOCOL_VERSION,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: small_digest.clone(),
            preprocessed_size_bytes: 16,
            output_rel_path: "foo.o".to_string(),
            deployment_target: String::new(),
            inline_preprocessed: Some(InlineBlob {
                digest: small_digest.clone(),
                data: vec![0u8; MAX_INLINE_C_PREPROCESSED_WIRE_BYTES + 1],
                is_zstd: true,
                raw_len: 16,
            }),
            ..Default::default()
        };
        let err_c = validate_execute_c_request(&c_req).unwrap_err();
        assert!(
            err_c.contains("MAX_INLINE_C_PREPROCESSED_WIRE_BYTES"),
            "{err_c}"
        );

        let compressible_512k = vec![b'A'; 512 * 1024];
        let compressible_512k_digest = blake3::hash(&compressible_512k).to_hex().to_string();
        let compressible_512k_blob =
            encode_inline_blob(compressible_512k_digest.clone(), compressible_512k.clone());
        assert!(compressible_512k_blob.is_zstd);
        assert!(compressible_512k_blob.data.len() <= MAX_INLINE_C_PREPROCESSED_WIRE_BYTES);
        let c_req_512k = crate::proto::ExecuteCRequest {
            preprocessed_digest: compressible_512k_digest,
            preprocessed_size_bytes: compressible_512k.len() as u64,
            inline_preprocessed: Some(compressible_512k_blob),
            ..c_req.clone()
        };
        validate_execute_c_request(&c_req_512k).unwrap();

        let over_raw = vec![b'B'; MAX_INLINE_C_PREPROCESSED_RAW_BYTES + 1];
        let over_raw_digest = blake3::hash(&over_raw).to_hex().to_string();
        let over_raw_blob = encode_inline_blob(over_raw_digest.clone(), over_raw.clone());
        assert!(over_raw_blob.data.len() <= MAX_INLINE_C_PREPROCESSED_WIRE_BYTES);
        let c_req_over_raw = crate::proto::ExecuteCRequest {
            preprocessed_digest: over_raw_digest,
            preprocessed_size_bytes: over_raw.len() as u64,
            inline_preprocessed: Some(over_raw_blob),
            ..c_req
        };
        let err_over_raw_c = validate_execute_c_request(&c_req_over_raw).unwrap_err();
        assert!(
            err_over_raw_c.contains("MAX_INLINE_C_PREPROCESSED_RAW_BYTES"),
            "{err_over_raw_c}"
        );
    }

    #[test]
    fn validate_inline_inputs_with_coordinator_limits() {
        use crate::cas::encode_inline_blob;
        use crate::proto::{
            MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES, MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES,
        };

        let make_regular = |path: &str, digest: &str| InputFile {
            canonical_path: path.to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: digest.to_string(),
            symlink_target: String::new(),
        };

        // 1. Single 512 KiB blob and 4 * 512 KiB (2 MiB) total pass coordinator limits.
        let single_payload = vec![0x11u8; MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES];
        let single_digest = blake3::hash(&single_payload).to_hex().to_string();
        let single_manifest = vec![make_regular("src/single.rs", &single_digest)];
        let single_blobs = vec![encode_inline_blob(single_digest, single_payload)];
        assert_eq!(
            validate_inline_inputs_with_limits(
                &single_manifest,
                &single_blobs,
                MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES,
                MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES,
            ),
            Ok(())
        );

        let mut req_ok = base_valid_request();
        req_ok.input_manifest.clear();
        for i in 0..4u8 {
            let mut payload = vec![i; MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES];
            payload[0] = i;
            let digest = blake3::hash(&payload).to_hex().to_string();
            req_ok
                .input_manifest
                .push(make_regular(&format!("deps/c{i}.rs"), &digest));
            req_ok.inline_inputs.push(encode_inline_blob(digest, payload));
        }
        assert_eq!(
            validate_execute_request_args_and_env_with_inline_limits(
                &req_ok,
                MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES,
                MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES,
            ),
            Ok(())
        );
        let shards_ok = ExecuteShardsRequest {
            base_request: Some(req_ok.clone()),
            ..Default::default()
        };
        assert_eq!(
            validate_execute_shards_request_with_inline_limits(
                &shards_ok,
                MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES,
                MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES,
            ),
            Ok(())
        );

        // 2. 5 * 512 KiB (2.5 MiB) exceeds coordinator total cap on Execute and ExecuteShards.
        let mut req_too_big_total = req_ok;
        let extra_payload = vec![0x22u8; MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES];
        let extra_digest = blake3::hash(&extra_payload).to_hex().to_string();
        req_too_big_total
            .input_manifest
            .push(make_regular("deps/c4.rs", &extra_digest));
        req_too_big_total
            .inline_inputs
            .push(encode_inline_blob(extra_digest, extra_payload));
        let err_total = validate_execute_request_args_and_env_with_inline_limits(
            &req_too_big_total,
            MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES,
            MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES,
        )
        .unwrap_err();
        assert!(err_total.contains("MAX_INLINE_INPUT_TOTAL_BYTES"), "{err_total}");
        let shards_too_big = ExecuteShardsRequest {
            base_request: Some(req_too_big_total),
            ..Default::default()
        };
        let err_shards_total = validate_execute_shards_request_with_inline_limits(
            &shards_too_big,
            MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES,
            MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES,
        )
        .unwrap_err();
        assert!(
            err_shards_total.contains("MAX_INLINE_INPUT_TOTAL_BYTES"),
            "{err_shards_total}"
        );

        // 3. 512 KiB + 1 fails coordinator per-file cap (zstd and raw).
        let over_512k = vec![0x33u8; MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES + 1];
        let over_512k_digest = blake3::hash(&over_512k).to_hex().to_string();
        let over_manifest = vec![make_regular("src/over512k.rs", &over_512k_digest)];
        let err_over_zstd = validate_inline_inputs_with_limits(
            &over_manifest,
            &[encode_inline_blob(over_512k_digest.clone(), over_512k.clone())],
            MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES,
            MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES,
        )
        .unwrap_err();
        assert!(
            err_over_zstd.contains("MAX_INLINE_INPUT_FILE_BYTES"),
            "{err_over_zstd}"
        );
        let err_over_raw = validate_inline_inputs_with_limits(
            &over_manifest,
            &[InlineBlob {
                digest: over_512k_digest,
                data: over_512k,
                is_zstd: false,
                raw_len: 0,
            }],
            MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES,
            MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES,
        )
        .unwrap_err();
        assert!(
            err_over_raw.contains("MAX_INLINE_INPUT_FILE_BYTES"),
            "{err_over_raw}"
        );

        // 4. Default validate_inline_inputs / validate_execute_request_args_and_env
        //    still reject 64 KiB + 1 (protecting worker validation).
        let over_64k = vec![0x44u8; MAX_INLINE_INPUT_FILE_BYTES + 1];
        let over_64k_digest = blake3::hash(&over_64k).to_hex().to_string();
        let over_64k_manifest = vec![make_regular("src/over64k.rs", &over_64k_digest)];
        let over_64k_blobs = vec![encode_inline_blob(over_64k_digest, over_64k)];
        let err_worker = validate_inline_inputs(&over_64k_manifest, &over_64k_blobs).unwrap_err();
        assert!(
            err_worker.contains("MAX_INLINE_INPUT_FILE_BYTES"),
            "{err_worker}"
        );
        let mut req_over_64k = base_valid_request();
        req_over_64k.input_manifest = over_64k_manifest;
        req_over_64k.inline_inputs = over_64k_blobs;
        assert!(
            validate_execute_request_args_and_env(&req_over_64k)
                .unwrap_err()
                .contains("MAX_INLINE_INPUT_FILE_BYTES")
        );
    }

    #[test]
    fn validate_execute_request_ws_manifest_rules_and_security_guards() {
        let valid_digest = "a".repeat(64);
        let ws_manifest_entry = InputFile {
            canonical_path: "ws_manifest/Cargo.toml".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: valid_digest,
            symlink_target: String::new(),
        };

        // 1. Valid request with ws_manifest/Cargo.toml and CARGO_MANIFEST_DIR=/__shardc__/ws/crates/foo.
        let mut valid_req = base_valid_request();
        valid_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/ws/crates/foo".to_string(),
        }];
        valid_req.input_manifest = vec![ws_manifest_entry.clone()];
        assert_eq!(validate_execute_request_args_and_env(&valid_req), Ok(()));

        // 2. Reject CARGO_MANIFEST_DIR at workspace root, colliding Cargo.toml, or non-ws /__shardc__/src.
        for bad_manifest_dir in [
            "/__shardc__/ws",
            "/__shardc__/ws/Cargo.toml",
            "/__shardc__/ws/Cargo.toml/sub",
            "/__shardc__/src",
        ] {
            let mut req = valid_req.clone();
            req.normalized_env = vec![EnvVar {
                key: "CARGO_MANIFEST_DIR".to_string(),
                value: bad_manifest_dir.to_string(),
            }];
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for CARGO_MANIFEST_DIR={bad_manifest_dir:?}"
            );
        }

        // 3. Reject missing CARGO_MANIFEST_DIR when ws_manifest/Cargo.toml is present.
        let mut no_env_req = valid_req.clone();
        no_env_req.normalized_env.clear();
        assert!(validate_execute_request_args_and_env(&no_env_req).is_err());

        // 4. Reject non-Regular kind, executable, symlink_target, duplicate, and invalid paths.
        let mut symlink_req = valid_req.clone();
        symlink_req.input_manifest = vec![InputFile {
            canonical_path: "ws_manifest/Cargo.toml".to_string(),
            kind: InputKind::Symlink as i32,
            is_executable: false,
            digest: String::new(),
            symlink_target: "/etc/passwd".to_string(),
        }];
        assert!(validate_execute_request_args_and_env(&symlink_req).is_err());

        let mut exec_req = valid_req.clone();
        exec_req.input_manifest = vec![InputFile {
            is_executable: true,
            ..ws_manifest_entry.clone()
        }];
        assert!(validate_execute_request_args_and_env(&exec_req).is_err());

        let mut non_empty_symlink_target = valid_req.clone();
        non_empty_symlink_target.input_manifest = vec![InputFile {
            symlink_target: "../src/Cargo.toml".to_string(),
            ..ws_manifest_entry.clone()
        }];
        assert!(validate_execute_request_args_and_env(&non_empty_symlink_target).is_err());

        let mut dup_req = valid_req.clone();
        dup_req.input_manifest = vec![ws_manifest_entry.clone(), ws_manifest_entry.clone()];
        assert!(validate_execute_request_args_and_env(&dup_req).is_err());

        for bad_path in [
            "ws_manifest",
            "ws_manifest/other.toml",
            "ws_manifest/../etc/passwd",
            "ws_manifest/sub/Cargo.toml",
        ] {
            let mut req = valid_req.clone();
            req.input_manifest = vec![InputFile {
                canonical_path: bad_path.to_string(),
                ..ws_manifest_entry.clone()
            }];
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for ws_manifest path {bad_path:?}"
            );
        }
    }

    #[test]
    fn validate_ws_manifest_manifest_accepts_strict_ancestor_real_ws_root_and_rejects_overlap_or_reserved()
    {
        let ws_manifest_entry = InputFile {
            canonical_path: "ws_manifest/Cargo.toml".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: "a".repeat(64),
            symlink_target: String::new(),
        };

        // 1. Valid strict ancestor real_ws_manifest_root with real CARGO_MANIFEST_DIR and real OUT_DIR.
        let mut valid_req = base_valid_request();
        valid_req.real_ws_manifest_root = "/home/dev/ws".to_string();
        valid_req.normalized_env = vec![
            EnvVar {
                key: "CARGO_MANIFEST_DIR".to_string(),
                value: "/home/dev/ws/crates/core".to_string(),
            },
            EnvVar {
                key: "OUT_DIR".to_string(),
                value: "/home/dev/ws/target/debug/build/core/out".to_string(),
            },
        ];
        valid_req.input_manifest = vec![ws_manifest_entry.clone()];
        assert_eq!(validate_execute_request_args_and_env(&valid_req), Ok(()));

        // 2. Reject real_ws_manifest_root without ws_manifest/Cargo.toml.
        let mut missing_manifest = valid_req.clone();
        missing_manifest.input_manifest.clear();
        assert!(validate_execute_request_args_and_env(&missing_manifest).is_err());

        // 3. Reject combining real_ws_manifest_root with canonical workspace layout or missing real CARGO_MANIFEST_DIR.
        let mut canonical_ws = valid_req.clone();
        canonical_ws.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/ws/crates/core".to_string(),
        }];
        assert!(validate_execute_request_args_and_env(&canonical_ws).is_err());

        let mut canonical_src = valid_req.clone();
        canonical_src.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/src".to_string(),
        }];
        assert!(validate_execute_request_args_and_env(&canonical_src).is_err());

        // 4. Reject equal or non-ancestor real_ws_manifest_root, Cargo.toml rel collision, and reserved prefix.
        for (bad_root, bad_mdir) in [
            ("/home/dev/ws/crates/core", "/home/dev/ws/crates/core"),
            ("/home/dev/other", "/home/dev/ws/crates/core"),
            ("/home/dev/ws", "/home/dev/ws/Cargo.toml"),
            ("/home/dev/ws", "/home/dev/ws/Cargo.toml/sub"),
            ("/usr", "/usr/local/crates/core"),
            ("/tmp", "/tmp/ws/crates/core"),
            ("/__shardc__", "/__shardc__/ws/crates/core"),
        ] {
            let mut req = valid_req.clone();
            req.real_ws_manifest_root = bad_root.to_string();
            req.normalized_env = vec![EnvVar {
                key: "CARGO_MANIFEST_DIR".to_string(),
                value: bad_mdir.to_string(),
            }];
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for root={bad_root:?}, mdir={bad_mdir:?}"
            );
        }

        // 5. Reject OUT_DIR overlapping {real_ws_root}/Cargo.toml.
        for bad_out in [
            "/home/dev/ws/Cargo.toml",
            "/home/dev/ws/Cargo.toml/sub",
            "/home/dev/ws",
        ] {
            let mut req = valid_req.clone();
            req.normalized_env = vec![
                EnvVar {
                    key: "CARGO_MANIFEST_DIR".to_string(),
                    value: "/home/dev/ws/crates/core".to_string(),
                },
                EnvVar {
                    key: "OUT_DIR".to_string(),
                    value: bad_out.to_string(),
                },
            ];
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for overlapping OUT_DIR={bad_out:?}"
            );
        }
    }

    #[test]
    fn self_contained_link_mode_validation() {
        let mut valid_wasm = base_valid_request();
        valid_wasm.driver_kind = DriverKind::Rustc as i32;
        valid_wasm.target_triple = "wasm32-unknown-unknown".to_string();
        valid_wasm.link_mode = LinkMode::SelfContained as i32;
        valid_wasm.normalized_args = vec![
            "--crate-name".to_string(),
            "wasm_exec".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "--out-dir".to_string(),
            "/__shardc__/emit".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ];
        if let Err(e) = validate_execute_request_args_and_env(&valid_wasm) {
            panic!("expected Rustc + wasm32-unknown-unknown + bin with SelfContained to pass, got: {e}");
        }

        let mut non_wasm = valid_wasm.clone();
        non_wasm.target_triple = "x86_64-unknown-linux-gnu".to_string();
        let err = validate_execute_request_args_and_env(&non_wasm).unwrap_err();
        assert!(
            err.contains("LINK_MODE_SELF_CONTAINED is only supported for wasm32-unknown-unknown"),
            "unexpected error for non-wasm target: {err}"
        );

        let mut rustdoc_test = valid_wasm.clone();
        rustdoc_test.driver_kind = DriverKind::RustdocTest as i32;
        let err = validate_execute_request_args_and_env(&rustdoc_test).unwrap_err();
        assert!(
            err.contains("DRIVER_KIND_RUSTDOC_TEST does not support LINK_MODE_SELF_CONTAINED"),
            "unexpected error for RustdocTest: {err}"
        );

        let mut clippy = valid_wasm.clone();
        clippy.driver_kind = DriverKind::Clippy as i32;
        let err = validate_execute_request_args_and_env(&clippy).unwrap_err();
        assert!(
            err.contains("DRIVER_KIND_CLIPPY requires LINK_MODE_NONE"),
            "unexpected error for Clippy: {err}"
        );

        let mut proc_macro = valid_wasm.clone();
        proc_macro.normalized_args[3] = "proc-macro".to_string();
        let err = validate_execute_request_args_and_env(&proc_macro).unwrap_err();
        assert!(
            err.contains("LINK_MODE_SELF_CONTAINED is not allowed for proc-macro crates"),
            "unexpected error for proc-macro: {err}"
        );

        let mut with_link_arg = valid_wasm.clone();
        with_link_arg.normalized_args.push("-C".to_string());
        with_link_arg.normalized_args.push("link-arg=-s".to_string());
        let err = validate_execute_request_args_and_env(&with_link_arg).unwrap_err();
        assert!(
            err.contains("-C link-arg is not allowed when link_mode is LINK_MODE_SELF_CONTAINED"),
            "unexpected error for link-arg: {err}"
        );

        let mut with_link_args = valid_wasm;
        with_link_args.normalized_args.push("-C".to_string());
        with_link_args
            .normalized_args
            .push("link-args=--export=foo".to_string());
        let err = validate_execute_request_args_and_env(&with_link_args).unwrap_err();
        assert!(
            err.contains("-C link-args is not allowed when link_mode is LINK_MODE_SELF_CONTAINED"),
            "unexpected error for link-args: {err}"
        );
    }

    #[test]
    fn msvc_link_arg_validator_allows_safe_flags_and_rejects_paths_rsp_and_forbidden_flags() {
        let mut msvc_req = req_with_args(
            &[
                "--crate-name",
                "win_app",
                "--crate-type",
                "bin",
                "--out-dir",
                "/__shardc__/emit",
                "-C",
                "link-arg=/NOLOGO",
                "-C",
                "link-arg=-dll",
                "-C",
                "link-arg=/DEBUG:GHASH",
                "-C",
                "link-arg=/OPT:REF,NOICF",
                "-C",
                "link-arg=/INCREMENTAL:NO",
                "-C",
                "link-arg=/SUBSYSTEM:CONSOLE,6.01",
                "-C",
                "link-arg=/STACK:8388608",
                "-C",
                "link-arg=/HEAP:0x100000,0x1000",
                "-C",
                "link-arg=/ENTRY:_WinMain@16",
                "-C",
                "link-arg=/MACHINE:X64",
                "-C",
                "link-arg=/GUARD:CF",
                "-C",
                "link-arg=/MANIFEST:EMBED,ID=1",
                "-C",
                "link-arg=/NODEFAULTLIB:libcmt.lib",
                "-C",
                "link-arg=/DEFAULTLIB:kernel32.lib",
                "-C",
                "link-arg=/EXPORT:foo=@1",
                "-C",
                "link-arg=/PDBALTPATH:%_PDB%",
                "-C",
                "link-arg=/IGNORE:4099,4217",
                "-C",
                "link-arg=/ALIGN:0x1000",
                "-C",
                "link-arg=/VERSION:1.2",
                "-C",
                "link-args=/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /LARGEADDRESSAWARE /CETCOMPAT /RELEASE /BREPRO /WX:NO",
                "/__shardc__/src/main.rs",
            ],
            LinkMode::ClientVirtualSysroot,
        );
        msvc_req.target_triple = "x86_64-pc-windows-msvc".to_string();
        assert_eq!(validate_execute_request_args_and_env(&msvc_req), Ok(()));

        let bad_tokens = [
            "/STACK:+1024",
            "/STACK:-1024",
            "/DEBUG:",
            "/OPT:",
            "/OPT:REF,",
            "@evil.rsp",
            "foo.lib",
            "/LIBPATH:C:/sdk",
            "/LIBPATH:/__shardc__/sysroot",
            "/OUT:evil.exe",
            "/IMPLIB:evil.lib",
            "/PDB:evil.pdb",
            "/DEF:evil.def",
            "/NATVIS:foo.natvis",
            "/WHOLEARCHIVE:foo.lib",
            "/LTCG",
            "/MANIFESTINPUT:app.manifest",
            "/MANIFESTFILE:app.manifest",
            "/VFSOVERLAY:/tmp/vfs.json",
            "/WINMD",
            "/WINMDFILE:foo.winmd",
            "/DELAYLOAD:foo.dll",
            "/STUB:stub.exe",
            "/ENTRY:foo/bar",
            "/EXPORT:foo\\bar",
            "/DEFAULTLIB:../evil.lib",
            "/PDBALTPATH:C:/secret.pdb",
            "/MACHINE:ARM64",
            "/SUBSYSTEM:CONSOLE,6.",
        ];
        for bad in bad_tokens {
            let mut validator = MsvcLinkArgValidator::default();
            assert!(
                validator.push_token(bad).is_err(),
                "expected MsvcLinkArgValidator rejection for {bad:?}"
            );
            let mut req = req_with_args(
                &["-C", &format!("link-arg={bad}"), "/__shardc__/src/main.rs"],
                LinkMode::ClientVirtualSysroot,
            );
            req.target_triple = "x86_64-pc-windows-msvc".to_string();
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected execute request rejection for MSVC link-arg {bad:?}"
            );
        }
    }

    #[test]
    fn validate_ws_extra_manifest_accepts_valid_and_rejects_invalid_and_collisions() {
        let mk_entry = |path: &str| InputFile {
            canonical_path: path.to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: "a".repeat(64),
            symlink_target: String::new(),
        };

        let mut valid_req = base_valid_request();
        valid_req.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/ws/src/cmd".to_string(),
        }];
        valid_req.input_manifest = vec![mk_entry("ws_extra/README.md"), mk_entry("ws_extra/docs/a.md")];
        assert_eq!(validate_execute_request_args_and_env(&valid_req), Ok(()));

        // Rejects real_ws_manifest_root non-empty (even with ws_manifest/Cargo.toml + real CARGO_MANIFEST_DIR).
        let mut with_real_ws = valid_req.clone();
        with_real_ws.real_ws_manifest_root = "/home/dev/ws".to_string();
        with_real_ws.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/home/dev/ws/src/cmd".to_string(),
        }];
        with_real_ws.input_manifest.push(mk_entry("ws_manifest/Cargo.toml"));
        assert!(validate_execute_request_args_and_env(&with_real_ws).is_err());

        // Rejects missing canonical workspace CARGO_MANIFEST_DIR.
        let mut missing_ws_env = valid_req.clone();
        missing_ws_env.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/src".to_string(),
        }];
        assert!(validate_execute_request_args_and_env(&missing_ws_env).is_err());

        // Rejects root workspace CARGO_MANIFEST_DIR=/__shardc__/ws (empty ws_rel).
        let mut empty_ws_rel = valid_req.clone();
        empty_ws_rel.normalized_env = vec![EnvVar {
            key: "CARGO_MANIFEST_DIR".to_string(),
            value: "/__shardc__/ws".to_string(),
        }];
        assert!(validate_execute_request_args_and_env(&empty_ws_rel).is_err());

        // Rejects non-regular kinds (Symlink and TreeBundle).
        for kind in [InputKind::Symlink as i32, InputKind::TreeBundle as i32] {
            let mut req = valid_req.clone();
            req.input_manifest = vec![InputFile {
                kind,
                ..mk_entry("ws_extra/README.md")
            }];
            assert!(validate_execute_request_args_and_env(&req).is_err());
        }

        // Rejects is_executable = true.
        let mut exec_req = valid_req.clone();
        exec_req.input_manifest = vec![InputFile {
            is_executable: true,
            ..mk_entry("ws_extra/README.md")
        }];
        assert!(validate_execute_request_args_and_env(&exec_req).is_err());

        // Rejects non-empty symlink_target.
        let mut sym_target_req = valid_req.clone();
        sym_target_req.input_manifest = vec![InputFile {
            symlink_target: "../target".to_string(),
            ..mk_entry("ws_extra/README.md")
        }];
        assert!(validate_execute_request_args_and_env(&sym_target_req).is_err());

        // Rejects duplicate path.
        let mut dup_req = valid_req.clone();
        dup_req.input_manifest = vec![mk_entry("ws_extra/README.md"), mk_entry("ws_extra/README.md")];
        assert!(validate_execute_request_args_and_env(&dup_req).is_err());

        // Rejects > MAX_WS_EXTRA_FILES.
        let mut too_many_req = valid_req.clone();
        too_many_req.input_manifest = (0..=crate::action_key::MAX_WS_EXTRA_FILES)
            .map(|i| mk_entry(&format!("ws_extra/f_{i}.txt")))
            .collect();
        assert!(validate_execute_request_args_and_env(&too_many_req).is_err());

        // Rejects collision with ws_rel and Cargo.toml and invalid ws_extra paths.
        for bad_path in [
            "ws_extra",
            "ws_extra/",
            "ws_extra/src",
            "ws_extra/src/cmd",
            "ws_extra/src/cmd/x",
            "ws_extra/Cargo.toml",
            "ws_extra/Cargo.toml/x",
            "ws_extra/../README.md",
        ] {
            let mut req = valid_req.clone();
            req.input_manifest = vec![mk_entry(bad_path)];
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for {bad_path:?}"
            );
        }

        // Rejects non-adjacent file/dir prefix collision ("a", "a-b", "a/c").
        let mut collision_req = valid_req.clone();
        collision_req.input_manifest = vec![
            mk_entry("ws_extra/a"),
            mk_entry("ws_extra/a-b"),
            mk_entry("ws_extra/a/c"),
        ];
        assert!(validate_execute_request_args_and_env(&collision_req).is_err());
    }

    #[test]
    fn linker_plugin_lto_link_validation_matrix() {
        // Accepted: Linux glibc ClientVirtualSysroot bin / --test / cdylib with -C linker-plugin-lto
        for (label, args) in [
            (
                "bin",
                &[
                    "--crate-name",
                    "app",
                    "--crate-type",
                    "bin",
                    "--out-dir",
                    "/__shardc__/emit",
                    "-C",
                    "linker-plugin-lto",
                    "/__shardc__/src/main.rs",
                ][..],
            ),
            (
                "test",
                &[
                    "--crate-name",
                    "app_test",
                    "--test",
                    "--out-dir",
                    "/__shardc__/emit",
                    "-C",
                    "linker-plugin-lto=yes",
                    "/__shardc__/src/lib.rs",
                ][..],
            ),
            (
                "cdylib",
                &[
                    "--crate-name",
                    "plugin",
                    "--crate-type",
                    "cdylib",
                    "--out-dir",
                    "/__shardc__/emit",
                    "-Clinker-plugin-lto=true",
                    "/__shardc__/src/lib.rs",
                ][..],
            ),
        ] {
            let req = req_with_args(args, LinkMode::ClientVirtualSysroot);
            assert_eq!(
                validate_execute_request_args_and_env(&req),
                Ok(()),
                "expected Linux glibc ClientVirtualSysroot {label} to be accepted"
            );
        }

        // Accepted: LinkMode::None .rlib with boolean -C linker-plugin-lto
        let rlib_req = req_with_args(
            &[
                "--crate-name",
                "mylib",
                "--crate-type",
                "rlib",
                "--out-dir",
                "/__shardc__/emit",
                "-C",
                "linker-plugin-lto",
                "/__shardc__/src/lib.rs",
            ],
            LinkMode::None,
        );
        assert_eq!(validate_execute_request_args_and_env(&rlib_req), Ok(()));

        // Rejected: WorkerNativeLibc
        let native_req = req_with_args(
            &[
                "--crate-name",
                "app",
                "--crate-type",
                "bin",
                "--out-dir",
                "/__shardc__/emit",
                "-C",
                "linker-plugin-lto",
                "/__shardc__/src/main.rs",
            ],
            LinkMode::WorkerNativeLibc,
        );
        assert!(validate_execute_request_args_and_env(&native_req).is_err());

        // Rejected: SelfContained (even on wasm32)
        let mut self_contained_req = req_with_args(
            &[
                "--crate-name",
                "app",
                "--crate-type",
                "bin",
                "--out-dir",
                "/__shardc__/emit",
                "-C",
                "linker-plugin-lto",
                "/__shardc__/src/main.rs",
            ],
            LinkMode::SelfContained,
        );
        self_contained_req.target_triple = "wasm32-unknown-unknown".to_string();
        assert!(validate_execute_request_args_and_env(&self_contained_req).is_err());

        // Rejected: DriverKind::RustdocTest
        let mut rustdoc_req = req_with_args(
            &[
                "--crate-name",
                "doctest",
                "--crate-type",
                "bin",
                "--out-dir",
                "/__shardc__/emit",
                "-C",
                "linker-plugin-lto",
                "/__shardc__/src/main.rs",
            ],
            LinkMode::ClientVirtualSysroot,
        );
        rustdoc_req.driver_kind = DriverKind::RustdocTest as i32;
        assert!(validate_execute_request_args_and_env(&rustdoc_req).is_err());

        // Rejected: proc-macro under ClientVirtualSysroot
        let proc_macro_req = req_with_args(
            &[
                "--crate-name",
                "my_macro",
                "--crate-type",
                "proc-macro",
                "--out-dir",
                "/__shardc__/emit",
                "-C",
                "linker-plugin-lto",
                "/__shardc__/src/lib.rs",
            ],
            LinkMode::ClientVirtualSysroot,
        );
        assert!(validate_execute_request_args_and_env(&proc_macro_req).is_err());

        // Rejected: Darwin, Windows MSVC, musl, and wasm32 under ClientVirtualSysroot
        for target in [
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "x86_64-unknown-linux-musl",
            "wasm32-unknown-unknown",
        ] {
            let mut req = req_with_args(
                &[
                    "--crate-name",
                    "app",
                    "--crate-type",
                    "bin",
                    "--out-dir",
                    "/__shardc__/emit",
                    "-C",
                    "linker-plugin-lto",
                    "/__shardc__/src/main.rs",
                ],
                LinkMode::ClientVirtualSysroot,
            );
            req.target_triple = target.to_string();
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for target {target}"
            );
        }

        // Rejected: path-valued -C linker-plugin-lto=/tmp/p.so (both None and ClientVirtualSysroot)
        for mode in [LinkMode::None, LinkMode::ClientVirtualSysroot] {
            let bad_path_req = req_with_args(
                &[
                    "--crate-name",
                    "mylib",
                    "--crate-type",
                    "lib",
                    "--out-dir",
                    "/__shardc__/emit",
                    "-C",
                    "linker-plugin-lto=/tmp/p.so",
                    "/__shardc__/src/lib.rs",
                ],
                mode,
            );
            assert!(
                validate_execute_request_args_and_env(&bad_path_req).is_err(),
                "expected path-valued linker-plugin-lto rejection for {mode:?}"
            );
        }
    }

    #[test]
    fn transparent_dtlto_validation_matrix() {
        let make_dtlto_req = |args: &[&str], link_mode: LinkMode| {
            let mut req = req_with_args(args, link_mode);
            req.thinlto_mode = ThinLtoMode::TransparentDtlto as i32;
            req
        };

        // Valid bin and --test requests for supported Linux targets.
        for target in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
            let mut bin_req = make_dtlto_req(
                &[
                    "--crate-name",
                    "app",
                    "--crate-type",
                    "bin",
                    "--out-dir",
                    "/__shardc__/emit",
                    "-C",
                    "lto=thin",
                    "/__shardc__/src/main.rs",
                ],
                LinkMode::ClientVirtualSysroot,
            );
            bin_req.target_triple = target.to_string();
            assert!(
                validate_execute_request_args_and_env(&bin_req).is_ok(),
                "expected valid bin request for {target}"
            );

            let mut test_req = make_dtlto_req(
                &[
                    "--crate-name",
                    "app_test",
                    "--test",
                    "--out-dir",
                    "/__shardc__/emit",
                    "-Clto=thin",
                    "/__shardc__/src/lib.rs",
                ],
                LinkMode::ClientVirtualSysroot,
            );
            test_req.target_triple = target.to_string();
            assert!(
                validate_execute_request_args_and_env(&test_req).is_ok(),
                "expected valid --test request for {target}"
            );
        }

        // Reject unsupported crate types & emits.
        for bad_flags in [
            vec!["--crate-type", "cdylib", "-C", "lto=thin"],
            vec!["--crate-type", "proc-macro", "-C", "lto=thin"],
            vec!["--crate-type", "rlib", "-C", "lto=thin"],
            vec!["--crate-type", "lib", "-C", "lto=thin"],
            vec!["--crate-type", "bin,rlib", "-C", "lto=thin"],
            vec!["--crate-type", "bin", "--emit=obj", "-C", "lto=thin"],
            vec!["--crate-type", "bin", "--emit=metadata", "-C", "lto=thin"],
            vec!["--crate-type", "bin", "-C", "lto=fat"],
            vec!["--crate-type", "bin", "-C", "lto=thin", "-C", "lto"],
            vec![
                "--crate-type",
                "bin",
                "-C",
                "lto=thin",
                "-C",
                "instrument-coverage",
            ],
            vec![
                "--crate-type",
                "bin",
                "-C",
                "lto=thin",
                "-Z",
                "codegen-backend=cranelift",
            ],
        ] {
            let mut full = vec!["--crate-name", "app", "--out-dir", "/__shardc__/emit"];
            full.extend(bad_flags.iter().copied());
            full.push("/__shardc__/src/main.rs");
            let req = make_dtlto_req(&full, LinkMode::ClientVirtualSysroot);
            assert!(
                validate_execute_request_args_and_env(&req).is_err(),
                "expected rejection for args {bad_flags:?}"
            );
        }

        // Reject WorkerNativeLibc.
        let native_req = make_dtlto_req(
            &[
                "--crate-name",
                "app",
                "--crate-type",
                "bin",
                "--out-dir",
                "/__shardc__/emit",
                "-C",
                "lto=thin",
                "/__shardc__/src/main.rs",
            ],
            LinkMode::WorkerNativeLibc,
        );
        assert!(validate_execute_request_args_and_env(&native_req).is_err());

        // ScopedRlibDtlto: accepts stripped -C embed-bitcode=no bin on ClientVirtualSysroot,
        // rejects proc-macro or -C linker-plugin-lto still present.
        let mut scoped_ok = make_dtlto_req(
            &[
                "--crate-name",
                "app",
                "--crate-type",
                "bin",
                "--out-dir",
                "/__shardc__/emit",
                "-C",
                "embed-bitcode=no",
                "/__shardc__/src/main.rs",
            ],
            LinkMode::ClientVirtualSysroot,
        );
        scoped_ok.thinlto_mode = ThinLtoMode::ScopedRlibDtlto as i32;
        assert!(validate_execute_request_args_and_env(&scoped_ok).is_ok());

        let mut scoped_lplto = scoped_ok.clone();
        scoped_lplto.normalized_args.extend([
            "-C".to_string(),
            "linker-plugin-lto".to_string(),
        ]);
        assert!(validate_execute_request_args_and_env(&scoped_lplto).is_err());

        let mut scoped_pm = scoped_ok.clone();
        scoped_pm.normalized_args[3] = "proc-macro".to_string();
        assert!(validate_execute_request_args_and_env(&scoped_pm).is_err());

        // Reject unsupported target triple.
        for bad_target in ["aarch64-apple-darwin", "x86_64-unknown-linux-musl"] {
            let mut bad_target_req = make_dtlto_req(
                &[
                    "--crate-name",
                    "app",
                    "--crate-type",
                    "bin",
                    "--out-dir",
                    "/__shardc__/emit",
                    "-C",
                    "lto=thin",
                    "/__shardc__/src/main.rs",
                ],
                LinkMode::ClientVirtualSysroot,
            );
            bad_target_req.target_triple = bad_target.to_string();
            assert!(
                validate_execute_request_args_and_env(&bad_target_req).is_err(),
                "expected rejection for target {bad_target}"
            );
        }

        // Reject unknown ThinLtoMode enum value.
        let mut unknown_mode_req = base_valid_request();
        unknown_mode_req.thinlto_mode = 99;
        assert!(validate_execute_request_args_and_env(&unknown_mode_req).is_err());
    }

    #[test]
    fn find_trusted_x86_intrin_splice_directive_validates_single_allowlisted_line() {
        // (a) No directive -> Ok(None)
        let plain = b"# 1 \"src/foo.c\"\nint main(void) { return 0; }\n";
        assert_eq!(
            find_trusted_x86_intrin_splice_directive("x86_64-unknown-linux-gnu", "c", plain),
            Ok(None)
        );

        // (b) Single valid directive for x86_64 C and C++ -> Ok(Some(...)) with exact byte range
        let prefix = b"# 1 \"src/simd.c\"\n";
        let dir_line = b"/* shardc:splice-x86-intrin:v1 emmintrin.h,immintrin.h */";
        let suffix = b"\nint f(void) { return 0; }\n";
        let mut valid = Vec::new();
        valid.extend_from_slice(prefix);
        valid.extend_from_slice(dir_line);
        valid.extend_from_slice(suffix);

        for lang in ["c", "c++"] {
            let parsed = find_trusted_x86_intrin_splice_directive(
                "x86_64-unknown-linux-gnu",
                lang,
                &valid,
            )
            .expect("valid directive must parse")
            .expect("directive must be detected");
            assert_eq!(parsed.byte_start, prefix.len());
            assert_eq!(parsed.byte_end, prefix.len() + dir_line.len());
            assert_eq!(&valid[parsed.byte_start..parsed.byte_end], dir_line);
            assert_eq!(parsed.headers, vec!["emmintrin.h", "immintrin.h"]);
        }

        // (c) Wrong target or language -> Err
        for (target, lang) in [
            ("aarch64-unknown-linux-gnu", "c"),
            ("aarch64-apple-darwin", "c"),
            ("x86_64-unknown-linux-gnu", "objective-c"),
            ("x86_64-unknown-linux-gnu", "objective-c++"),
        ] {
            assert!(
                find_trusted_x86_intrin_splice_directive(target, lang, &valid).is_err(),
                "expected Err for target={target} lang={lang}"
            );
        }

        // (d) Disallowed header, path traversal, empty list, duplicate header, duplicate directive, trailing tokens -> Err
        let bad_inputs: &[&[u8]] = &[
            b"/* shardc:splice-x86-intrin:v1 stdlib.h */\n",
            b"/* shardc:splice-x86-intrin:v1 /etc/passwd */\n",
            b"/* shardc:splice-x86-intrin:v1 */\n",
            b"/* shardc:splice-x86-intrin:v1 emmintrin.h,emmintrin.h */\n",
            b"/* shardc:splice-x86-intrin:v1 emmintrin.h */\nint x;\n/* shardc:splice-x86-intrin:v1 smmintrin.h */\n",
            b"/* shardc:splice-x86-intrin:v1 emmintrin.h */ extra\n",
            b"/* shardc:splice-x86-intrin:v1 emmintrin.h\n",
        ];
        for bad in bad_inputs {
            assert!(
                find_trusted_x86_intrin_splice_directive("x86_64-unknown-linux-gnu", "c", bad)
                    .is_err(),
                "expected Err for {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
