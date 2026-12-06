use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::Context;
use tempfile::{NamedTempFile, TempDir};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::oneshot;

use crate::worker::toolchain::validate_toolchain_spec;

pub const ENV_CGU_MODE: &str = "MANY_RUSTS_CGU_MODE";
pub const ENV_CGU_SHARD: &str = "MANY_RUSTS_CGU_SHARD";
pub const ENV_CGU_SHARD_DIR: &str = "MANY_RUSTS_CGU_SHARD_DIR";
pub const ENV_CGU_IPC_SOCKET: &str = "MANY_RUSTS_CGU_IPC_SOCKET";
pub const ENV_CGU_SENTINEL: &str = "MANY_RUSTS_CGU_SENTINEL";
pub const SHARD_MANIFEST_FILENAME: &str = "shard_manifest.tsv";
pub const IMPORTED_MANIFEST_FILENAME: &str = "imported_manifest.tsv";

pub const PLUGIN_SOURCE: &str = include_str!("codegen_plugin_src.rs");

const MAX_FAILED_MARKER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardManifestModule {
    pub cgu_name: String,
    pub object_filename: String,
    pub global_asm_filename: Option<String>,
    pub dwarf_filename: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardManifest {
    pub shard_index: usize,
    pub shard_total: usize,
    pub all_cgu_names: Vec<String>,
    pub modules: Vec<ShardManifestModule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BarrierDecision {
    Ready,
    Abort(String),
}

pub struct AssembleIpcBarrier {
    listener: UnixListener,
    socket_path: PathBuf,
}

impl AssembleIpcBarrier {
    pub fn bind(socket_path: PathBuf) -> anyhow::Result<Self> {
        match std::fs::remove_file(&socket_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "failed to remove stale IPC barrier socket {}",
                        socket_path.display()
                    )
                });
            }
        }
        let listener = UnixListener::bind(&socket_path).with_context(|| {
            format!(
                "failed to bind assemble IPC barrier socket {}",
                socket_path.display()
            )
        })?;
        Ok(Self {
            listener,
            socket_path,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn wait_and_respond(
        self,
        decision_rx: oneshot::Receiver<BarrierDecision>,
    ) -> anyhow::Result<()> {
        let (stream, _addr) = self
            .listener
            .accept()
            .await
            .context("failed to accept plugin IPC barrier connection")?;
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .context("failed to read WAITING from plugin IPC barrier")?;
        anyhow::ensure!(
            n > 0,
            "plugin IPC barrier connection closed before sending WAITING"
        );
        anyhow::ensure!(
            line.trim() == "WAITING",
            "unexpected plugin IPC barrier message: {:?}",
            line.trim()
        );

        let decision = decision_rx.await.unwrap_or_else(|_| {
            BarrierDecision::Abort("runner dropped barrier".to_string())
        });
        let response = match decision {
            BarrierDecision::Ready => "READY\n".to_string(),
            BarrierDecision::Abort(reason) => {
                let sanitized = reason.replace(['\r', '\n'], " ");
                format!("ABORT:{sanitized}\n")
            }
        };
        write_half
            .write_all(response.as_bytes())
            .await
            .context("failed to write IPC barrier response")?;
        write_half
            .flush()
            .await
            .context("failed to flush IPC barrier response")?;
        write_half
            .shutdown()
            .await
            .context("failed to shutdown IPC barrier socket")?;
        Ok(())
    }
}

impl Drop for AssembleIpcBarrier {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

pub fn plugin_source_hash() -> String {
    let hex = blake3::hash(PLUGIN_SOURCE.as_bytes()).to_hex();
    hex.as_str()[..16].to_string()
}

pub fn plugin_filename() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "libmany_rusts_codegen.dylib"
    }
    #[cfg(not(target_os = "macos"))]
    {
        "libmany_rusts_codegen.so"
    }
}

pub fn is_nightly_release(rustc_release: &str) -> bool {
    rustc_release.contains("-nightly")
}

pub fn sysroot_has_rustc_dev(rustc_bin: &Path, host_triple: &str) -> bool {
    if !validate_toolchain_spec(host_triple) {
        return false;
    }
    let Some(sysroot) = rustc_bin.parent().and_then(Path::parent) else {
        return false;
    };
    let lib_dir = sysroot
        .join("lib")
        .join("rustlib")
        .join(host_triple)
        .join("lib");
    let Ok(entries) = std::fs::read_dir(&lib_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("librustc_codegen_llvm-") && name_str.ends_with(".rmeta") {
            return true;
        }
    }
    false
}

pub fn plugin_cache_key(commit_hash: &str, host_triple: &str) -> String {
    format!("{commit_hash}-{host_triple}-{}", plugin_source_hash())
}

pub fn cached_plugin_path(plugins_dir: &Path, commit_hash: &str, host_triple: &str) -> PathBuf {
    plugins_dir
        .join(plugin_cache_key(commit_hash, host_triple))
        .join(plugin_filename())
}

pub fn failed_marker_path(plugins_dir: &Path, commit_hash: &str, host_triple: &str) -> PathBuf {
    plugins_dir.join(format!(
        "{}.failed",
        plugin_cache_key(commit_hash, host_triple)
    ))
}

fn is_valid_cache_key_parts(commit_hash: &str, host_triple: &str) -> bool {
    !commit_hash.is_empty()
        && commit_hash != "unknown"
        && commit_hash.bytes().all(|b| b.is_ascii_alphanumeric())
        && validate_toolchain_spec(host_triple)
}

pub fn lookup_cached_plugin(
    plugins_dir: &Path,
    rustc_release: &str,
    commit_hash: &str,
    host_triple: &str,
) -> Option<PathBuf> {
    if !is_nightly_release(rustc_release) || !is_valid_cache_key_parts(commit_hash, host_triple) {
        return None;
    }
    let path = cached_plugin_path(plugins_dir, commit_hash, host_triple);
    path.is_file().then_some(path)
}

struct PluginBuildPlan {
    key: String,
    final_path: PathBuf,
    failed_path: PathBuf,
}

enum PreflightResult {
    Done(Option<PathBuf>),
    NeedBuild(PluginBuildPlan),
}

fn check_plugin_preflight(
    plugins_dir: &Path,
    rustc_bin: &Path,
    rustc_release: &str,
    commit_hash: &str,
    host_triple: &str,
) -> PreflightResult {
    if !is_nightly_release(rustc_release) || !is_valid_cache_key_parts(commit_hash, host_triple) {
        return PreflightResult::Done(None);
    }
    let key = plugin_cache_key(commit_hash, host_triple);
    let final_path = cached_plugin_path(plugins_dir, commit_hash, host_triple);
    let failed_path = failed_marker_path(plugins_dir, commit_hash, host_triple);

    if final_path.is_file() {
        return PreflightResult::Done(Some(final_path));
    }
    if failed_path.is_file() {
        return PreflightResult::Done(None);
    }
    if !sysroot_has_rustc_dev(rustc_bin, host_triple) {
        return PreflightResult::Done(None);
    }
    PreflightResult::NeedBuild(PluginBuildPlan {
        key,
        final_path,
        failed_path,
    })
}

fn acquire_plugin_build_lock(plugins_dir: &Path, key: &str) -> anyhow::Result<std::fs::File> {
    std::fs::create_dir_all(plugins_dir).with_context(|| {
        format!(
            "failed to create codegen plugins dir {}",
            plugins_dir.display()
        )
    })?;
    let lock_path = plugins_dir.join(format!("{key}.lock"));
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .with_context(|| format!("failed to open plugin lockfile {}", lock_path.display()))?;
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err)
            .with_context(|| format!("failed to lock plugin lockfile {}", lock_path.display()));
    }
    Ok(file)
}

fn prepare_build_tempdir(plugins_dir: &Path) -> anyhow::Result<(TempDir, PathBuf, PathBuf)> {
    let temp_dir = tempfile::Builder::new()
        .prefix(".build-")
        .tempdir_in(plugins_dir)
        .with_context(|| {
            format!(
                "failed to create temporary plugin build directory in {}",
                plugins_dir.display()
            )
        })?;
    let tmp_src = temp_dir.path().join("lib.rs");
    std::fs::write(&tmp_src, PLUGIN_SOURCE.as_bytes()).with_context(|| {
        format!(
            "failed to write embedded plugin source to {}",
            tmp_src.display()
        )
    })?;
    let tmp_out = temp_dir.path().join(plugin_filename());
    Ok((temp_dir, tmp_src, tmp_out))
}

fn parse_rustc_minor_version(rustc_release: &str) -> Option<u32> {
    let base = rustc_release.split('-').next()?;
    let mut parts = base.split('.');
    let _major = parts.next()?.parse::<u32>().ok()?;
    parts.next()?.parse::<u32>().ok()
}

fn plugin_api_cfg_variants(rustc_release: &str) -> &'static [&'static [&'static str]] {
    if parse_rustc_minor_version(rustc_release).is_some_and(|minor| minor >= 102) {
        &[
            &["many_rusts_rustc_102", "many_rusts_rustc_102_v2"],
            &["many_rusts_rustc_102"],
        ]
    } else {
        &[&[]]
    }
}

fn plugin_rustc_args(
    rustc_bin: &Path,
    cfgs: &[&str],
    tmp_out: &Path,
    tmp_src: &Path,
) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = vec![
        "--edition".into(),
        "2021".into(),
        "--crate-name".into(),
        "many_rusts_codegen".into(),
        "--crate-type".into(),
        "dylib".into(),
        "-C".into(),
        "prefer-dynamic".into(),
        "-O".into(),
    ];
    for cfg in cfgs {
        args.push("--cfg".into());
        args.push((*cfg).into());
    }
    if let Some(sysroot) = rustc_bin.parent().and_then(Path::parent) {
        let mut native_dir = std::ffi::OsString::from("native=");
        native_dir.push(sysroot.join("lib"));
        args.push("-L".into());
        args.push(native_dir);
    }
    args.push("-o".into());
    args.push(tmp_out.as_os_str().to_os_string());
    args.push(tmp_src.as_os_str().to_os_string());
    args
}

fn finalize_plugin_build(
    output: &Output,
    tmp_out: &Path,
    plugins_dir: &Path,
    final_path: &Path,
    failed_path: &Path,
    rustc_bin: &Path,
) -> anyhow::Result<Option<PathBuf>> {
    if output.status.success() {
        let parent = final_path
            .parent()
            .context("cached plugin path has no parent directory")?;
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create plugin cache directory {}",
                parent.display()
            )
        })?;

        let mut src_file = std::fs::File::open(tmp_out).with_context(|| {
            format!(
                "failed to open compiled plugin artifact {}",
                tmp_out.display()
            )
        })?;
        let mut named_tmp = NamedTempFile::new_in(parent).with_context(|| {
            format!(
                "failed to create temp file for plugin in {}",
                parent.display()
            )
        })?;
        std::io::copy(&mut src_file, &mut named_tmp).with_context(|| {
            format!(
                "failed to copy compiled plugin {} into cache dir {}",
                tmp_out.display(),
                parent.display()
            )
        })?;
        named_tmp.as_file().flush()?;
        named_tmp
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("failed to set permissions on {}", final_path.display()))?;
        named_tmp
            .persist(final_path)
            .map_err(|e| e.error)
            .with_context(|| format!("failed to persist plugin to {}", final_path.display()))?;
        Ok(Some(final_path.to_path_buf()))
    } else {
        let stderr_lossy = String::from_utf8_lossy(&output.stderr);
        let trimmed = stderr_lossy.trim();
        let summary_full = if trimmed.is_empty() {
            format!("rustc exited with status {}", output.status)
        } else {
            trimmed.to_string()
        };
        let summary: String = summary_full.chars().take(MAX_FAILED_MARKER_BYTES).collect();

        let mut named_tmp = NamedTempFile::new_in(plugins_dir).with_context(|| {
            format!(
                "failed to create temp file for negative cache marker in {}",
                plugins_dir.display()
            )
        })?;
        named_tmp.write_all(summary.as_bytes())?;
        named_tmp.as_file().flush()?;
        named_tmp
            .persist(failed_path)
            .map_err(|e| e.error)
            .with_context(|| {
                format!(
                    "failed to persist negative cache marker to {}",
                    failed_path.display()
                )
            })?;

        tracing::warn!(
            rustc = %rustc_bin.display(),
            status = %output.status,
            failed_marker = %failed_path.display(),
            stderr = %summary,
            "nightly CGU codegen plugin compilation failed; negative-cached"
        );
        Ok(None)
    }
}

pub fn ensure_plugin_built(
    plugins_dir: &Path,
    rustc_bin: &Path,
    rustc_release: &str,
    commit_hash: &str,
    host_triple: &str,
) -> anyhow::Result<Option<PathBuf>> {
    let plan = match check_plugin_preflight(
        plugins_dir,
        rustc_bin,
        rustc_release,
        commit_hash,
        host_triple,
    ) {
        PreflightResult::Done(res) => return Ok(res),
        PreflightResult::NeedBuild(plan) => plan,
    };

    let _lock_file = acquire_plugin_build_lock(plugins_dir, &plan.key)?;

    if plan.final_path.is_file() {
        return Ok(Some(plan.final_path));
    }
    if plan.failed_path.is_file() {
        return Ok(None);
    }

    let (temp_dir, tmp_src, tmp_out) = prepare_build_tempdir(plugins_dir)?;
    let mut last_output: Option<Output> = None;
    for cfgs in plugin_api_cfg_variants(rustc_release) {
        let args = plugin_rustc_args(rustc_bin, cfgs, &tmp_out, &tmp_src);
        let output = Command::new(rustc_bin)
            .args(&args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", temp_dir.path())
            .output()
            .with_context(|| {
                format!(
                    "failed to spawn {} to compile CGU codegen plugin",
                    rustc_bin.display()
                )
            })?;
        let succeeded = output.status.success();
        last_output = Some(output);
        if succeeded {
            break;
        }
    }
    let output = last_output.expect("plugin_api_cfg_variants is non-empty");

    finalize_plugin_build(
        &output,
        &tmp_out,
        plugins_dir,
        &plan.final_path,
        &plan.failed_path,
        rustc_bin,
    )
}

pub async fn ensure_plugin_built_async(
    plugins_dir: PathBuf,
    rustc_bin: PathBuf,
    rustc_release: String,
    commit_hash: String,
    host_triple: String,
) -> anyhow::Result<Option<PathBuf>> {
    let plan = match check_plugin_preflight(
        &plugins_dir,
        &rustc_bin,
        &rustc_release,
        &commit_hash,
        &host_triple,
    ) {
        PreflightResult::Done(res) => return Ok(res),
        PreflightResult::NeedBuild(plan) => plan,
    };

    let lock_plugins_dir = plugins_dir.clone();
    let lock_key = plan.key.clone();
    let _lock_file = tokio::task::spawn_blocking(move || {
        acquire_plugin_build_lock(&lock_plugins_dir, &lock_key)
    })
    .await
    .context("plugin build lock task panicked")??;

    if plan.final_path.is_file() {
        return Ok(Some(plan.final_path));
    }
    if plan.failed_path.is_file() {
        return Ok(None);
    }

    let (temp_dir, tmp_src, tmp_out) = prepare_build_tempdir(&plugins_dir)?;
    let mut last_output: Option<Output> = None;
    for cfgs in plugin_api_cfg_variants(&rustc_release) {
        let args = plugin_rustc_args(&rustc_bin, cfgs, &tmp_out, &tmp_src);
        let output = tokio::process::Command::new(&rustc_bin)
            .args(&args)
            .kill_on_drop(true)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", temp_dir.path())
            .output()
            .await
            .with_context(|| {
                format!(
                    "failed to spawn {} to compile CGU codegen plugin",
                    rustc_bin.display()
                )
            })?;
        let succeeded = output.status.success();
        last_output = Some(output);
        if succeeded {
            break;
        }
    }
    let output = last_output.expect("plugin_api_cfg_variants is non-empty");

    finalize_plugin_build(
        &output,
        &tmp_out,
        &plugins_dir,
        &plan.final_path,
        &plan.failed_path,
        &rustc_bin,
    )
}

pub fn is_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.bytes().any(|b| b < 0x20)
}

pub fn parse_shard_manifest(contents: &str) -> anyhow::Result<ShardManifest> {
    let mut version_seen = false;
    let mut shard: Option<(usize, usize)> = None;
    let mut all_cgu_names = Vec::new();
    let mut modules = Vec::new();

    for (line_idx, line) in contents.lines().enumerate() {
        let line_no = line_idx + 1;
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.first().copied() {
            Some("VERSION") => {
                anyhow::ensure!(
                    fields.len() == 2,
                    "invalid VERSION record field count at line {line_no}"
                );
                anyhow::ensure!(
                    fields[1] == "1",
                    "unsupported shard manifest version {:?} at line {line_no}",
                    fields[1]
                );
                anyhow::ensure!(!version_seen, "duplicate VERSION record at line {line_no}");
                version_seen = true;
            }
            Some("SHARD") => {
                anyhow::ensure!(
                    fields.len() == 3,
                    "invalid SHARD record field count at line {line_no}"
                );
                anyhow::ensure!(shard.is_none(), "duplicate SHARD record at line {line_no}");
                let idx: usize = fields[1].parse().with_context(|| {
                    format!("invalid shard index {:?} at line {line_no}", fields[1])
                })?;
                let total: usize = fields[2].parse().with_context(|| {
                    format!("invalid shard total {:?} at line {line_no}", fields[2])
                })?;
                anyhow::ensure!(
                    total >= 2,
                    "invalid shard total {total} at line {line_no} (must be >= 2)"
                );
                anyhow::ensure!(
                    idx < total,
                    "invalid shard index {idx} >= total {total} at line {line_no}"
                );
                shard = Some((idx, total));
            }
            Some("ALL_CGU") => {
                anyhow::ensure!(
                    fields.len() == 2,
                    "invalid ALL_CGU record field count at line {line_no}"
                );
                let name = fields[1];
                anyhow::ensure!(!name.is_empty(), "empty ALL_CGU name at line {line_no}");
                all_cgu_names.push(name.to_string());
            }
            Some("MODULE") => {
                anyhow::ensure!(
                    fields.len() == 5,
                    "invalid MODULE record field count ({}) at line {line_no}",
                    fields.len()
                );
                let cgu_name = fields[1];
                let obj = fields[2];
                let asm = fields[3];
                let dwo = fields[4];

                anyhow::ensure!(!cgu_name.is_empty(), "empty cgu_name at line {line_no}");
                anyhow::ensure!(
                    is_safe_filename(obj),
                    "unsafe object filename {obj:?} at line {line_no}"
                );
                let global_asm_filename = if asm.is_empty() {
                    None
                } else {
                    anyhow::ensure!(
                        is_safe_filename(asm),
                        "unsafe global_asm filename {asm:?} at line {line_no}"
                    );
                    Some(asm.to_string())
                };
                let dwarf_filename = if dwo.is_empty() {
                    None
                } else {
                    anyhow::ensure!(
                        is_safe_filename(dwo),
                        "unsafe dwarf filename {dwo:?} at line {line_no}"
                    );
                    Some(dwo.to_string())
                };

                modules.push(ShardManifestModule {
                    cgu_name: cgu_name.to_string(),
                    object_filename: obj.to_string(),
                    global_asm_filename,
                    dwarf_filename,
                });
            }
            other => {
                anyhow::bail!(
                    "unknown manifest record tag {:?} at line {line_no}",
                    other.unwrap_or("")
                );
            }
        }
    }

    anyhow::ensure!(version_seen, "missing VERSION\\t1 header in shard manifest");
    let (shard_index, shard_total) =
        shard.ok_or_else(|| anyhow::anyhow!("missing SHARD header in shard manifest"))?;

    Ok(ShardManifest {
        shard_index,
        shard_total,
        all_cgu_names,
        modules,
    })
}

pub fn format_imported_manifest(modules: &[ShardManifestModule]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("VERSION\t1\n");
    for m in modules {
        let asm = m.global_asm_filename.as_deref().unwrap_or("");
        let dwo = m.dwarf_filename.as_deref().unwrap_or("");
        let _ = writeln!(
            out,
            "MODULE\t{}\t{}\t{asm}\t{dwo}",
            m.cgu_name, m.object_filename
        );
    }
    out
}

pub fn read_plugin_sentinel(sentinel_path: &Path) -> Option<String> {
    let bytes = std::fs::read(sentinel_path).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::toolchain::discover_toolchains;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    #[test]
    fn codegen_plugin_manifest_roundtrip_and_validation() {
        let valid = "VERSION\t1\nSHARD\t1\t3\nALL_CGU\tcgu_a\nALL_CGU\tcgu_b\nALL_CGU\tcgu_c\nMODULE\tcgu_b\tcgu_b.o\t\t\nMODULE\tcgu_c\tcgu_c.o\tcgu_c.asm.o\tcgu_c.dwo\n";
        let parsed = parse_shard_manifest(valid).expect("valid manifest should parse");
        assert_eq!(parsed.shard_index, 1);
        assert_eq!(parsed.shard_total, 3);
        assert_eq!(
            parsed.all_cgu_names,
            vec!["cgu_a".to_string(), "cgu_b".to_string(), "cgu_c".to_string()]
        );
        assert_eq!(
            parsed.modules,
            vec![
                ShardManifestModule {
                    cgu_name: "cgu_b".to_string(),
                    object_filename: "cgu_b.o".to_string(),
                    global_asm_filename: None,
                    dwarf_filename: None,
                },
                ShardManifestModule {
                    cgu_name: "cgu_c".to_string(),
                    object_filename: "cgu_c.o".to_string(),
                    global_asm_filename: Some("cgu_c.asm.o".to_string()),
                    dwarf_filename: Some("cgu_c.dwo".to_string()),
                },
            ]
        );

        let formatted = format_imported_manifest(&parsed.modules);
        assert_eq!(
            formatted,
            "VERSION\t1\nMODULE\tcgu_b\tcgu_b.o\t\t\nMODULE\tcgu_c\tcgu_c.o\tcgu_c.asm.o\tcgu_c.dwo\n"
        );

        // Empty modules list when total_cgus < K.
        let empty_modules = "VERSION\t1\nSHARD\t2\t4\nALL_CGU\tcgu_0\n";
        let parsed_empty =
            parse_shard_manifest(empty_modules).expect("empty modules manifest should parse");
        assert_eq!(parsed_empty.shard_index, 2);
        assert_eq!(parsed_empty.shard_total, 4);
        assert!(parsed_empty.modules.is_empty());
        assert_eq!(format_imported_manifest(&[]), "VERSION\t1\n");

        // Error cases.
        let bad_cases = [
            // Bad version
            "VERSION\t2\nSHARD\t0\t2\n",
            // Missing VERSION
            "SHARD\t0\t2\n",
            // Duplicate VERSION
            "VERSION\t1\nVERSION\t1\nSHARD\t0\t2\n",
            // Missing SHARD
            "VERSION\t1\nALL_CGU\ta\n",
            // Duplicate SHARD
            "VERSION\t1\nSHARD\t0\t2\nSHARD\t1\t2\n",
            // Unknown record tag
            "VERSION\t1\nSHARD\t0\t2\nBOGUS\tfoo\n",
            // Empty cgu_name
            "VERSION\t1\nSHARD\t0\t2\nMODULE\t\tfoo.o\t\t\n",
            // idx >= total
            "VERSION\t1\nSHARD\t2\t2\n",
            // total < 2
            "VERSION\t1\nSHARD\t0\t1\n",
            // Path traversal and invalid object filenames
            "VERSION\t1\nSHARD\t0\t2\nMODULE\tcgu\t../evil.o\t\t\n",
            "VERSION\t1\nSHARD\t0\t2\nMODULE\tcgu\ta/b.o\t\t\n",
            "VERSION\t1\nSHARD\t0\t2\nMODULE\tcgu\ta\\b.o\t\t\n",
            "VERSION\t1\nSHARD\t0\t2\nMODULE\tcgu\t.\t\t\n",
            "VERSION\t1\nSHARD\t0\t2\nMODULE\tcgu\t..\t\t\n",
            "VERSION\t1\nSHARD\t0\t2\nMODULE\tcgu\t\t\t\n",
            // Unsafe optional asm/dwo filenames
            "VERSION\t1\nSHARD\t0\t2\nMODULE\tcgu\tcgu.o\t../bad.asm.o\t\n",
            "VERSION\t1\nSHARD\t0\t2\nMODULE\tcgu\tcgu.o\t\tdir/bad.dwo\n",
        ];
        for bad in bad_cases {
            assert!(
                parse_shard_manifest(bad).is_err(),
                "expected parse error for manifest: {bad:?}"
            );
        }
    }

    #[test]
    fn codegen_plugin_cache_paths_negative_cache_and_sysroot_probe() {
        assert!(is_nightly_release("1.101.0-nightly"));
        assert!(!is_nightly_release("1.88.0"));
        assert!(!is_nightly_release("1.89.0-beta.1"));

        let dir = tempfile::tempdir().unwrap();
        let sysroot = dir.path().join("sysroot");
        let rustc_bin = sysroot.join("bin").join("rustc");
        std::fs::create_dir_all(rustc_bin.parent().unwrap()).unwrap();
        std::fs::write(&rustc_bin, b"").unwrap();

        let host = "x86_64-unknown-linux-gnu";
        let lib_dir = sysroot.join("lib").join("rustlib").join(host).join("lib");
        std::fs::create_dir_all(&lib_dir).unwrap();

        assert!(!sysroot_has_rustc_dev(&rustc_bin, host));
        assert!(!sysroot_has_rustc_dev(&rustc_bin, "../bad-triple"));

        let rmeta_file = lib_dir.join("librustc_codegen_llvm-1234abcd.rmeta");
        std::fs::write(&rmeta_file, b"").unwrap();
        assert!(sysroot_has_rustc_dev(&rustc_bin, host));

        let plugins_dir = dir.path().join("plugins");
        let commit = "1c3a6506966e21845b31de0b075d2527660db132";

        // Stable short-circuits with Ok(None) without creating .failed.
        assert_eq!(
            ensure_plugin_built(&plugins_dir, &rustc_bin, "1.88.0", commit, host).unwrap(),
            None
        );
        assert!(!failed_marker_path(&plugins_dir, commit, host).exists());

        // Missing rustc-dev returns Ok(None) without creating .failed.
        std::fs::remove_file(&rmeta_file).unwrap();
        assert_eq!(
            ensure_plugin_built(&plugins_dir, &rustc_bin, "1.101.0-nightly", commit, host)
                .unwrap(),
            None
        );
        assert!(!failed_marker_path(&plugins_dir, commit, host).exists());

        // Re-add rustc-dev marker, test cached plugin fast-path.
        std::fs::write(&rmeta_file, b"").unwrap();
        let cached = cached_plugin_path(&plugins_dir, commit, host);
        std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
        std::fs::write(&cached, b"fake-so").unwrap();
        assert_eq!(
            lookup_cached_plugin(&plugins_dir, "1.101.0-nightly", commit, host),
            Some(cached.clone())
        );
        assert_eq!(
            lookup_cached_plugin(&plugins_dir, "1.88.0", commit, host),
            None
        );
        assert_eq!(
            ensure_plugin_built(&plugins_dir, &rustc_bin, "1.101.0-nightly", commit, host)
                .unwrap(),
            Some(cached.clone())
        );

        // Remove cached plugin and create .failed marker -> negative-cache fast-path returns Ok(None).
        std::fs::remove_file(&cached).unwrap();
        let failed = failed_marker_path(&plugins_dir, commit, host);
        std::fs::write(&failed, b"compile failed earlier").unwrap();
        assert_eq!(
            ensure_plugin_built(&plugins_dir, &rustc_bin, "1.101.0-nightly", commit, host)
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn codegen_plugin_assemble_ipc_barrier_ready_and_abort() {
        let dir = tempfile::tempdir().unwrap();

        // 1. READY response.
        let sock_ready = dir.path().join("ready.sock");
        let barrier = AssembleIpcBarrier::bind(sock_ready.clone()).unwrap();
        assert_eq!(barrier.socket_path(), sock_ready.as_path());
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(barrier.wait_and_respond(rx));

        let mut client = UnixStream::connect(&sock_ready).await.unwrap();
        client.write_all(b"WAITING\n").await.unwrap();
        client.flush().await.unwrap();
        tx.send(BarrierDecision::Ready).unwrap();
        let mut resp = String::new();
        BufReader::new(client).read_line(&mut resp).await.unwrap();
        assert_eq!(resp, "READY\n");
        server.await.unwrap().unwrap();
        assert!(!sock_ready.exists(), "socket should be removed on drop");

        // 2. ABORT response with newline sanitization.
        let sock_abort = dir.path().join("abort.sock");
        let barrier = AssembleIpcBarrier::bind(sock_abort.clone()).unwrap();
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(barrier.wait_and_respond(rx));

        let mut client = UnixStream::connect(&sock_abort).await.unwrap();
        client.write_all(b"WAITING\n").await.unwrap();
        client.flush().await.unwrap();
        tx.send(BarrierDecision::Abort("line1\r\nline2\nline3".to_string()))
            .unwrap();
        let mut resp = String::new();
        BufReader::new(client).read_line(&mut resp).await.unwrap();
        assert_eq!(resp, "ABORT:line1  line2 line3\n");
        server.await.unwrap().unwrap();

        // 3. Dropped sender -> ABORT.
        let sock_drop = dir.path().join("drop.sock");
        let barrier = AssembleIpcBarrier::bind(sock_drop.clone()).unwrap();
        let (tx, rx) = oneshot::channel::<BarrierDecision>();
        drop(tx);
        let server = tokio::spawn(barrier.wait_and_respond(rx));

        let mut client = UnixStream::connect(&sock_drop).await.unwrap();
        client.write_all(b"WAITING\n").await.unwrap();
        client.flush().await.unwrap();
        let mut resp = String::new();
        BufReader::new(client).read_line(&mut resp).await.unwrap();
        assert_eq!(resp, "ABORT:runner dropped barrier\n");
        server.await.unwrap().unwrap();

        // 4. Unexpected message instead of WAITING.
        let sock_bad = dir.path().join("bad.sock");
        let barrier = AssembleIpcBarrier::bind(sock_bad.clone()).unwrap();
        let (_tx, rx) = oneshot::channel::<BarrierDecision>();
        let server = tokio::spawn(barrier.wait_and_respond(rx));

        let mut client = UnixStream::connect(&sock_bad).await.unwrap();
        client.write_all(b"HELLO\n").await.unwrap();
        client.flush().await.unwrap();
        let res = server.await.unwrap();
        assert!(res.is_err(), "unexpected message must error: {res:?}");
    }

    #[test]
    fn codegen_plugin_builds_embedded_source_on_local_nightly_if_present() {
        let Some(tc) = discover_toolchains().into_iter().find(|tc| {
            is_nightly_release(&tc.info.rustc_release)
                && sysroot_has_rustc_dev(&tc.rustc_bin, &tc.info.host_triple)
        }) else {
            eprintln!(
                "skipping codegen_plugin_builds_embedded_source_on_local_nightly_if_present: no nightly toolchain with rustc-dev found"
            );
            return;
        };

        let dir = tempfile::tempdir().unwrap();
        let built = ensure_plugin_built(
            dir.path(),
            &tc.rustc_bin,
            &tc.info.rustc_release,
            &tc.info.commit_hash,
            &tc.info.host_triple,
        )
        .expect("ensure_plugin_built should not fail");
        let path = built.expect("nightly with rustc-dev should build plugin");
        assert!(path.is_file(), "built plugin must exist at {}", path.display());

        // Second call should hit the cache immediately.
        let cached = ensure_plugin_built(
            dir.path(),
            &tc.rustc_bin,
            &tc.info.rustc_release,
            &tc.info.commit_hash,
            &tc.info.host_triple,
        )
        .expect("cached ensure_plugin_built should succeed");
        assert_eq!(cached.as_ref(), Some(&path));
    }

    #[test]
    fn codegen_plugin_is_safe_filename_rejects_control_chars_and_sentinel_lossy() {
        assert!(is_safe_filename("cgu_0.o"));
        assert!(!is_safe_filename(""));
        assert!(!is_safe_filename("."));
        assert!(!is_safe_filename(".."));
        assert!(!is_safe_filename("a/b.o"));
        assert!(!is_safe_filename("a\\b.o"));
        assert!(!is_safe_filename("bad\0.o"));
        assert!(!is_safe_filename("bad\t.o"));
        assert!(!is_safe_filename("bad\r.o"));
        assert!(!is_safe_filename("bad\n.o"));
        assert!(!is_safe_filename("bad\x1f.o"));

        let dir = tempfile::tempdir().unwrap();
        let sentinel = dir.path().join("cgu_plugin.sentinel");
        assert_eq!(read_plugin_sentinel(&sentinel), None);

        std::fs::write(&sentinel, b"  \n\t ").unwrap();
        assert_eq!(read_plugin_sentinel(&sentinel), None);

        std::fs::write(&sentinel, b"invalid sentinel: \xff\xfe\n").unwrap();
        let read_back = read_plugin_sentinel(&sentinel);
        assert!(
            matches!(read_back.as_deref(), Some(s) if s.starts_with("invalid sentinel:")),
            "expected Some(...) for non-UTF-8 sentinel, got {read_back:?}"
        );
    }
}
