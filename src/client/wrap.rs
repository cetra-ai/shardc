use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use tonic::Code;
use tonic::transport::{Channel, Endpoint};
use walkdir::WalkDir;

use crate::action_key::compute_action_key;
use crate::cas::{CasStore, decompress_chunk, encode_blob_chunks};
use crate::config::Config;
use crate::proto::cas_service_client::CasServiceClient;
use crate::proto::execution_service_client::ExecutionServiceClient;
use crate::proto::{
    ActionResult, CANONICAL_PREFIX, DownloadBlobRequest, ExecuteRequest, FindMissingBlobsRequest,
    GetActionResultRequest, GetClusterStatusRequest, InputFile, InputKind, MAX_GRPC_MESSAGE_BYTES,
    PROTOCOL_VERSION, execute_event,
};
use crate::worker::toolchain::{detect_glibc_version, parse_rustc_vv};

#[derive(Debug)]
pub struct WrapOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

enum MaterializeError {
    NotFound(String),
    Other(anyhow::Error),
}

impl From<anyhow::Error> for MaterializeError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(err)
    }
}

pub async fn run_wrap(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from);
    let out = run_wrap_captured(config, rustc_path, args, cwd, manifest_dir.as_deref()).await?;

    {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&out.stdout)?;
        stdout.flush()?;
    }
    {
        let mut stderr = std::io::stderr().lock();
        stderr.write_all(&out.stderr)?;
        stderr.flush()?;
    }

    Ok(out.exit_code)
}

pub async fn run_wrap_captured(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    manifest_dir: Option<&Path>,
) -> anyhow::Result<WrapOutput> {
    if config.client.disable {
        return run_local_rustc(rustc_path, args, cwd).await;
    }

    let Some(toolchain) = verify_driver_and_probe(rustc_path, cwd).await else {
        return run_local_rustc(rustc_path, args, cwd).await;
    };

    let Some(mut parsed) = parse_standalone_args(args) else {
        return run_local_rustc(rustc_path, args, cwd).await;
    };

    let collected = match collect_inputs(
        &parsed.input_rs,
        parsed.out_dir.as_deref(),
        cwd,
        manifest_dir,
        config.client.max_source_bytes,
    ) {
        Some(c) => c,
        None => return run_local_rustc(rustc_path, args, cwd).await,
    };

    parsed.rewritten_args[parsed.input_rs_arg_idx] =
        format!("{CANONICAL_PREFIX}/src/{}", collected.rel_rs_canonical);

    let target_triple = parsed
        .target_triple
        .unwrap_or_else(|| toolchain.host_triple.clone());

    let req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: toolchain.release,
        rustc_commit_hash: toolchain.commit_hash,
        host_triple: toolchain.host_triple,
        target_triple,
        llvm_version: toolchain.llvm_version,
        normalized_args: parsed.rewritten_args,
        normalized_env: Vec::new(),
        input_manifest: collected.input_manifest,
        no_cache: config.client.no_cache,
        client_glibc: detect_glibc_version(),
        local_idle_slots: 0,
        rustup_toolchain_hint: std::env::var("RUSTUP_TOOLCHAIN")
            .ok()
            .filter(|s| !s.is_empty()),
    };

    let action_key = compute_action_key(&req);

    match try_remote_execute(
        config,
        &req,
        &action_key,
        &collected.blobs,
        &collected.client_src_root,
        &collected.client_out_dir,
    )
    .await
    {
        Ok(Some(out)) => Ok(out),
        Ok(None) => run_local_rustc(rustc_path, args, cwd).await,
        Err(err) => {
            tracing::warn!(error = %err, "remote execution failed; falling back to local rustc");
            run_local_rustc(rustc_path, args, cwd).await
        }
    }
}

pub async fn run_status(config: &Config) -> anyhow::Result<()> {
    let endpoint = Endpoint::from_shared(config.client.coordinator_url.clone())?
        .connect_timeout(Duration::from_secs(5));
    let channel = endpoint
        .connect()
        .await
        .with_context(|| format!("failed to connect to coordinator at {}", config.client.coordinator_url))?;
    let mut client = ExecutionServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let status = client
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await?
        .into_inner();

    println!("Coordinator: {}", config.client.coordinator_url);
    println!("Online workers: {}", status.workers.len());
    println!("Cluster cores: {}", status.cluster_cores);
    println!("Active jobs: {}", status.total_active_jobs);
    println!(
        "CAS: {} blobs ({} bytes)",
        status.cas_blob_count, status.cas_total_bytes
    );
    println!(
        "Action Cache: {} entries (hits: {}, misses: {})",
        status.action_cache_entries, status.action_cache_hits, status.action_cache_misses
    );

    if !status.workers.is_empty() {
        println!("Workers:");
        for w in &status.workers {
            println!(
                "  - {}: {}/{} active jobs, {} cores, {} toolchains",
                w.worker_id,
                w.active_jobs,
                w.max_concurrent_jobs,
                w.cpu_cores,
                w.toolchains.len()
            );
        }
    }

    Ok(())
}

async fn run_local_rustc(
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<WrapOutput> {
    let program = if has_path_separator(rustc_path) && rustc_path.is_relative() {
        cwd.join(rustc_path)
    } else {
        rustc_path.to_path_buf()
    };

    let output = tokio::process::Command::new(&program)
        .args(args)
        .current_dir(cwd)
        .output()
        .await
        .with_context(|| format!("failed to execute local rustc {}", program.display()))?;

    let exit_code = output
        .status
        .code()
        .unwrap_or_else(|| output.status.signal().map(|s| 128 + s).unwrap_or(1));

    Ok(WrapOutput {
        exit_code,
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

struct ProbedToolchain {
    release: String,
    commit_hash: String,
    host_triple: String,
    llvm_version: String,
}

fn has_path_separator(path: &Path) -> bool {
    let mut comps = path.components();
    !(comps.next().is_some_and(|c| matches!(c, Component::Normal(_))) && comps.next().is_none())
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn resolve_driver_path(rustc_path: &Path, cwd: &Path) -> Option<PathBuf> {
    if !has_path_separator(rustc_path) {
        let path_var = std::env::var_os("PATH")?;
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
        }
        None
    } else if rustc_path.is_relative() {
        Some(cwd.join(rustc_path))
    } else {
        Some(rustc_path.to_path_buf())
    }
}

async fn verify_driver_and_probe(rustc_path: &Path, cwd: &Path) -> Option<ProbedToolchain> {
    if rustc_path.file_name().and_then(|n| n.to_str()) != Some("rustc") {
        return None;
    }

    let driver_path = resolve_driver_path(rustc_path, cwd)?;
    let canonical_path = fs::canonicalize(&driver_path).ok()?;
    let canonical_name = canonical_path.file_name().and_then(|n| n.to_str())?;
    if canonical_name != "rustc"
        && canonical_name != "rustup"
        && !canonical_name.starts_with("rustc-")
        && !canonical_name.starts_with("rustup")
    {
        return None;
    }

    // Run `driver_path` (NOT `canonical_path`!) so rustup proxy resolution respects `cwd`.
    let v_out = tokio::process::Command::new(&driver_path)
        .arg("-V")
        .current_dir(cwd)
        .output()
        .await
        .ok()?;
    if !v_out.status.success() {
        return None;
    }
    let v_str = String::from_utf8_lossy(&v_out.stdout);
    if !v_str.starts_with("rustc ") {
        return None;
    }

    let vv_out = tokio::process::Command::new(&driver_path)
        .arg("-vV")
        .current_dir(cwd)
        .output()
        .await
        .ok()?;
    if !vv_out.status.success() {
        return None;
    }
    let vv_str = String::from_utf8_lossy(&vv_out.stdout);
    let (release, commit_hash, _commit_date, host_triple, llvm_version) =
        parse_rustc_vv(&vv_str)?;

    Some(ProbedToolchain {
        release,
        commit_hash,
        host_triple,
        llvm_version,
    })
}

#[derive(Debug)]
struct ParsedWrapArgs {
    rewritten_args: Vec<String>,
    input_rs: String,
    input_rs_arg_idx: usize,
    out_dir: Option<String>,
    target_triple: Option<String>,
}

fn check_codegen_value(val: &str) -> bool {
    let (key, opt_rhs) = val
        .split_once('=')
        .map(|(k, v)| (k, Some(v)))
        .unwrap_or((val, None));
    let norm_key = key.replace('_', "-");
    match norm_key.as_str() {
        "help" | "incremental" | "save-temps" | "profile-use" | "profile-sample-use" => false,
        "target-cpu" if opt_rhs == Some("native") => false,
        "split-debuginfo" if opt_rhs != Some("off") => false,
        _ => true,
    }
}

fn parse_standalone_args(args: &[String]) -> Option<ParsedWrapArgs> {
    let mut rewritten_args = Vec::with_capacity(args.len() + 2);
    let mut crate_types: Vec<String> = Vec::new();
    let mut out_dir: Option<String> = None;
    let mut target_triple: Option<String> = None;
    let mut input_rs: Option<String> = None;
    let mut input_rs_arg_idx: Option<usize> = None;
    let mut after_double_dash = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];

        if after_double_dash {
            if arg == "-" || arg.starts_with('@') || !arg.ends_with(".rs") || input_rs.is_some() {
                return None;
            }
            input_rs_arg_idx = Some(rewritten_args.len());
            input_rs = Some(arg.clone());
            rewritten_args.push(String::new());
            i += 1;
            continue;
        }

        if arg == "--" {
            after_double_dash = true;
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }

        if matches!(
            arg.as_str(),
            "-vV" | "-Vv" | "-V" | "--version" | "-h" | "--help" | "--test" | "-"
        ) || arg.starts_with('@')
        {
            return None;
        }

        // Rejected flags (both space-separated and attached/equals forms)
        if matches!(
            arg.as_str(),
            "--print" | "--explain" | "--sysroot" | "--extern" | "--remap-path-prefix"
        ) || arg.starts_with("--print=")
            || arg.starts_with("--explain=")
            || arg.starts_with("--sysroot=")
            || arg.starts_with("--extern=")
            || arg.starts_with("--remap-path-prefix=")
            || arg == "-Z"
            || arg.starts_with("-Z")
            || arg == "-o"
            || arg.starts_with("-o")
            || arg == "-L"
            || arg.starts_with("-L")
        {
            return None;
        }

        // --remap-path-scope (only `all` is supported remotely in M1)
        if arg == "--remap-path-scope" || arg.starts_with("--remap-path-scope=") {
            let (val, consumed_two) = if arg == "--remap-path-scope" {
                (args.get(i + 1)?.as_str(), true)
            } else {
                (&arg["--remap-path-scope=".len()..], false)
            };
            if val != "all" {
                return None;
            }
            rewritten_args.push(arg.clone());
            if consumed_two {
                rewritten_args.push(val.to_string());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        // -C / --codegen
        if arg == "-C" || arg == "--codegen" {
            let val = args.get(i + 1)?;
            if !check_codegen_value(val) {
                return None;
            }
            rewritten_args.push(arg.clone());
            rewritten_args.push(val.clone());
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C") {
            if val.is_empty() || !check_codegen_value(val) {
                return None;
            }
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=") {
            if val.is_empty() || !check_codegen_value(val) {
                return None;
            }
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }

        // -W / -A / -D / -F
        if matches!(arg.as_str(), "-W" | "-A" | "-D" | "-F") {
            let val = args.get(i + 1)?;
            if arg == "-W" && val == "help" {
                return None;
            }
            rewritten_args.push(arg.clone());
            rewritten_args.push(val.clone());
            i += 2;
            continue;
        }
        if arg.starts_with("-W")
            || arg.starts_with("-A")
            || arg.starts_with("-D")
            || arg.starts_with("-F")
        {
            let rest = &arg[2..];
            if arg.starts_with("-W") && (rest == "help" || rest == "=help") {
                return None;
            }
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }

        // --allow / --warn / --deny / --forbid / --force-warn
        if matches!(
            arg.as_str(),
            "--allow" | "--warn" | "--deny" | "--forbid" | "--force-warn"
        ) {
            let val = args.get(i + 1)?;
            if arg == "--warn" && val == "help" {
                return None;
            }
            rewritten_args.push(arg.clone());
            rewritten_args.push(val.clone());
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--warn=") {
            if val == "help" {
                return None;
            }
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }
        if arg.starts_with("--allow=")
            || arg.starts_with("--deny=")
            || arg.starts_with("--forbid=")
            || arg.starts_with("--force-warn=")
        {
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }

        // --emit
        if arg == "--emit" || arg.starts_with("--emit=") {
            let (val, consumed_two) = if arg == "--emit" {
                (args.get(i + 1)?.as_str(), true)
            } else {
                (&arg["--emit=".len()..], false)
            };
            if val.is_empty() {
                return None;
            }
            for kind in val.split(',') {
                if kind.contains('=') || !matches!(kind, "dep-info" | "metadata" | "link") {
                    return None;
                }
            }
            rewritten_args.push(arg.clone());
            if consumed_two {
                rewritten_args.push(val.to_string());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        // --crate-type
        if arg == "--crate-type" || arg.starts_with("--crate-type=") {
            let (val, consumed_two) = if arg == "--crate-type" {
                (args.get(i + 1)?.as_str(), true)
            } else {
                (&arg["--crate-type=".len()..], false)
            };
            if val.is_empty() {
                return None;
            }
            for ct in val.split(',') {
                if ct.is_empty() {
                    return None;
                }
                crate_types.push(ct.to_string());
            }
            rewritten_args.push(arg.clone());
            if consumed_two {
                rewritten_args.push(val.to_string());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        // --out-dir
        if arg == "--out-dir" || arg.starts_with("--out-dir=") {
            let (val, consumed_two) = if arg == "--out-dir" {
                (args.get(i + 1)?.as_str(), true)
            } else {
                (&arg["--out-dir=".len()..], false)
            };
            if val.is_empty() {
                return None;
            }
            out_dir = Some(val.to_string());
            rewritten_args.push("--out-dir".to_string());
            rewritten_args.push(format!("{CANONICAL_PREFIX}/emit"));
            i += if consumed_two { 2 } else { 1 };
            continue;
        }

        // --target
        if arg == "--target" || arg.starts_with("--target=") {
            let (val, consumed_two) = if arg == "--target" {
                (args.get(i + 1)?.as_str(), true)
            } else {
                (&arg["--target=".len()..], false)
            };
            if val.is_empty() || val.ends_with(".json") {
                return None;
            }
            target_triple = Some(val.to_string());
            rewritten_args.push(arg.clone());
            if consumed_two {
                rewritten_args.push(val.to_string());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        // -l
        if arg == "-l" {
            let val = args.get(i + 1)?;
            rewritten_args.push(arg.clone());
            rewritten_args.push(val.clone());
            i += 2;
            continue;
        }
        if arg.starts_with("-l") {
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }

        // Other space-separated or `=`-attached flags whose values must not look positional
        if matches!(
            arg.as_str(),
            "--crate-name"
                | "--edition"
                | "--cfg"
                | "--check-cfg"
                | "--error-format"
                | "--json"
                | "--color"
                | "--cap-lints"
        ) {
            let val = args.get(i + 1)?;
            rewritten_args.push(arg.clone());
            rewritten_args.push(val.clone());
            i += 2;
            continue;
        }
        if arg.starts_with("--crate-name=")
            || arg.starts_with("--edition=")
            || arg.starts_with("--cfg=")
            || arg.starts_with("--check-cfg=")
            || arg.starts_with("--error-format=")
            || arg.starts_with("--json=")
            || arg.starts_with("--color=")
            || arg.starts_with("--cap-lints=")
        {
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }

        if arg.starts_with('-') {
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }

        // Positional argument
        if input_rs.is_some() || !arg.ends_with(".rs") {
            return None;
        }
        input_rs_arg_idx = Some(rewritten_args.len());
        input_rs = Some(arg.clone());
        rewritten_args.push(String::new());
        i += 1;
    }

    if crate_types.is_empty() || !crate_types.iter().all(|ct| ct == "lib" || ct == "rlib") {
        return None;
    }

    let input_rs = input_rs?;
    let mut input_rs_arg_idx = input_rs_arg_idx?;

    if out_dir.is_none() {
        rewritten_args.splice(
            0..0,
            ["--out-dir".to_string(), format!("{CANONICAL_PREFIX}/emit")],
        );
        input_rs_arg_idx += 2;
    }

    Some(ParsedWrapArgs {
        rewritten_args,
        input_rs,
        input_rs_arg_idx,
        out_dir,
        target_triple,
    })
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                None | Some(Component::ParentDir) => {
                    out.push("..");
                }
                Some(Component::CurDir) => unreachable!(),
            },
            Component::Normal(s) => out.push(s),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn all_normal_components(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => {
                let s_str = s.to_str()?;
                if s_str.contains('\0') {
                    return None;
                }
                parts.push(s_str);
            }
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn relative_path_from_to(base_rel: &Path, target_rel: &Path) -> String {
    let base_comps: Vec<_> = base_rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    let target_comps: Vec<_> = target_rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();

    let mut common = 0;
    while common < base_comps.len()
        && common < target_comps.len()
        && base_comps[common] == target_comps[common]
    {
        common += 1;
    }

    let mut out = PathBuf::new();
    for _ in 0..(base_comps.len() - common) {
        out.push("..");
    }
    for comp in &target_comps[common..] {
        out.push(comp);
    }
    if out.as_os_str().is_empty() {
        ".".to_string()
    } else {
        out.to_string_lossy().into_owned()
    }
}

struct CollectedInputs {
    input_manifest: Vec<InputFile>,
    blobs: HashMap<String, Vec<u8>>,
    client_src_root: PathBuf,
    client_out_dir: PathBuf,
    rel_rs_canonical: String,
}

fn collect_inputs(
    input_rs: &str,
    out_dir: Option<&str>,
    cwd: &Path,
    manifest_dir: Option<&Path>,
    max_source_bytes: u64,
) -> Option<CollectedInputs> {
    let input_rs_abs = lexical_normalize(&cwd.join(input_rs));
    let client_out_dir = lexical_normalize(&cwd.join(out_dir.unwrap_or(".")));

    let mut input_manifest = Vec::new();
    let mut blobs = HashMap::new();
    let mut total_bytes = 0u64;

    if let Some(mdir) = manifest_dir {
        let mdir_norm = lexical_normalize(&cwd.join(mdir));
        let rel_rs = input_rs_abs.strip_prefix(&mdir_norm).ok()?;
        let rel_rs_canonical = all_normal_components(rel_rs)?;
        let mut saw_input_rs = false;

        let walker = WalkDir::new(&mdir_norm)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() > 0 && e.file_type().is_dir() {
                    let name = e.file_name();
                    return name != ".git" && !(e.depth() == 1 && name == "target");
                }
                true
            });

        for entry_res in walker {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    tracing::warn!(error = %err, "failed walking manifest_dir; falling back");
                    return None;
                }
            };
            let ft = entry.file_type();
            if ft.is_dir() {
                continue;
            }
            let rel_path = entry.path().strip_prefix(&mdir_norm).ok()?;
            let Some(rel_str) = all_normal_components(rel_path) else {
                continue;
            };
            let canonical_path = format!("src/{rel_str}");

            if ft.is_file() {
                let meta = match entry.metadata() {
                    Ok(m) => m,
                    Err(_) => return None,
                };
                if total_bytes.checked_add(meta.len())? > max_source_bytes {
                    return None;
                }
                let data = match fs::read(entry.path()) {
                    Ok(d) => d,
                    Err(_) => return None,
                };
                total_bytes = total_bytes.checked_add(data.len() as u64)?;
                if total_bytes > max_source_bytes {
                    return None;
                }
                let digest = blake3::hash(&data).to_hex().to_string();
                let is_executable = (meta.permissions().mode() & 0o111) != 0;
                blobs.entry(digest.clone()).or_insert(data);
                input_manifest.push(InputFile {
                    canonical_path,
                    kind: InputKind::Regular as i32,
                    is_executable,
                    digest,
                    symlink_target: String::new(),
                });
                if rel_str == rel_rs_canonical {
                    saw_input_rs = true;
                }
            } else if ft.is_symlink() {
                let Ok(raw_target) = fs::read_link(entry.path()) else {
                    continue;
                };
                let base_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
                let resolved_rel: PathBuf = if raw_target.is_absolute() {
                    let resolved = lexical_normalize(&raw_target);
                    let Ok(stripped) = resolved.strip_prefix(&mdir_norm) else {
                        continue;
                    };
                    if all_normal_components(stripped).is_none() {
                        continue;
                    }
                    stripped.to_path_buf()
                } else {
                    let mut stack: Vec<std::ffi::OsString> = base_rel
                        .components()
                        .filter_map(|c| match c {
                            Component::Normal(s) => Some(s.to_os_string()),
                            _ => None,
                        })
                        .collect();
                    let mut escaped = false;
                    for comp in raw_target.components() {
                        match comp {
                            Component::CurDir => {}
                            Component::ParentDir => {
                                if stack.pop().is_none() {
                                    escaped = true;
                                    break;
                                }
                            }
                            Component::Normal(s) => {
                                if s.to_str().is_none_or(|st| st.contains('\0')) {
                                    escaped = true;
                                    break;
                                }
                                stack.push(s.to_os_string());
                            }
                            Component::RootDir | Component::Prefix(_) => {
                                escaped = true;
                                break;
                            }
                        }
                    }
                    if escaped || stack.is_empty() {
                        continue;
                    }
                    let mut p = PathBuf::new();
                    for s in stack {
                        p.push(s);
                    }
                    p
                };

                let target_str = relative_path_from_to(base_rel, &resolved_rel);
                if target_str.is_empty() || target_str == "." || target_str.contains('\0') {
                    continue;
                }
                input_manifest.push(InputFile {
                    canonical_path,
                    kind: InputKind::Symlink as i32,
                    is_executable: false,
                    digest: String::new(),
                    symlink_target: target_str,
                });
                if rel_str == rel_rs_canonical {
                    saw_input_rs = true;
                }
            }
        }

        if !saw_input_rs {
            return None;
        }

        input_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));

        Some(CollectedInputs {
            input_manifest,
            blobs,
            client_src_root: mdir_norm,
            client_out_dir,
            rel_rs_canonical,
        })
    } else {
        let meta = fs::metadata(&input_rs_abs).ok()?;
        if !meta.is_file() {
            return None;
        }
        if meta.len() > max_source_bytes {
            return None;
        }
        let data = fs::read(&input_rs_abs).ok()?;
        if (data.len() as u64) > max_source_bytes {
            return None;
        }
        let filename = input_rs_abs.file_name()?.to_str()?;
        if filename.contains('\0') {
            return None;
        }
        let client_src_root = input_rs_abs
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();
        let digest = blake3::hash(&data).to_hex().to_string();
        let is_executable = (meta.permissions().mode() & 0o111) != 0;
        blobs.insert(digest.clone(), data);
        input_manifest.push(InputFile {
            canonical_path: format!("src/{filename}"),
            kind: InputKind::Regular as i32,
            is_executable,
            digest,
            symlink_target: String::new(),
        });

        Some(CollectedInputs {
            input_manifest,
            blobs,
            client_src_root,
            client_out_dir,
            rel_rs_canonical: filename.to_string(),
        })
    }
}

async fn try_remote_execute(
    config: &Config,
    req: &ExecuteRequest,
    action_key: &str,
    blobs: &HashMap<String, Vec<u8>>,
    client_src_root: &Path,
    client_out_dir: &Path,
) -> anyhow::Result<Option<WrapOutput>> {
    let endpoint = Endpoint::from_shared(config.client.coordinator_url.clone())?
        .connect_timeout(Duration::from_secs(2));
    let channel = endpoint.connect().await?;

    let mut cas_client = CasServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut exec_client = ExecutionServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    if !req.no_cache {
        let resp = exec_client
            .get_action_result(GetActionResultRequest {
                action_key: action_key.to_string(),
            })
            .await?
            .into_inner();
        if resp.hit
            && let Some(result) = resp.result
            && result.exit_code == 0
        {
            match materialize_and_rewrite(&cas_client, &result, client_src_root, client_out_dir)
                .await
            {
                Ok(out) => return Ok(Some(out)),
                Err(MaterializeError::NotFound(digest)) => {
                    tracing::warn!(
                        %digest,
                        "action cache output missing from CAS; falling through to Execute"
                    );
                }
                Err(MaterializeError::Other(err)) => return Err(err),
            }
        }
    }

    let all_digests: Vec<String> = blobs.keys().cloned().collect();
    if !all_digests.is_empty() {
        let missing = cas_client
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: all_digests,
            })
            .await?
            .into_inner()
            .missing_digests;
        upload_missing_blobs(&mut cas_client, blobs, &missing).await?;
    }

    for attempt in 0..2 {
        let mut stream = exec_client.execute(req.clone()).await?.into_inner();
        let mut retry_missing: Option<Vec<String>> = None;

        while let Some(ev) = stream.message().await? {
            match ev.event {
                Some(execute_event::Event::AcceptedJobId(_)) => {}
                Some(execute_event::Event::MissingBlobs(missing)) => {
                    retry_missing = Some(missing.digests);
                    break;
                }
                Some(execute_event::Event::Completed(result)) => {
                    if result.exit_code == 0 {
                        match materialize_and_rewrite(
                            &cas_client,
                            &result,
                            client_src_root,
                            client_out_dir,
                        )
                        .await
                        {
                            Ok(out) => return Ok(Some(out)),
                            Err(MaterializeError::NotFound(digest)) => {
                                tracing::warn!(
                                    %digest,
                                    "executed output missing from CAS; falling back locally"
                                );
                                return Ok(None);
                            }
                            Err(MaterializeError::Other(err)) => return Err(err),
                        }
                    } else {
                        let stderr =
                            rewrite_stderr_paths(&result.stderr, client_src_root, client_out_dir);
                        return Ok(Some(WrapOutput {
                            exit_code: result.exit_code,
                            stdout: result.stdout,
                            stderr,
                        }));
                    }
                }
                Some(execute_event::Event::TryLocalReason(reason)) => {
                    tracing::warn!(%reason, "coordinator advised TryLocal");
                    return Ok(None);
                }
                Some(execute_event::Event::UnavailableReason(reason)) => {
                    tracing::warn!(%reason, "coordinator unavailable for job");
                    return Ok(None);
                }
                None => {}
            }
        }

        if let Some(missing_digests) = retry_missing
            && attempt == 0
        {
            upload_missing_blobs(&mut cas_client, blobs, &missing_digests).await?;
            continue;
        }

        return Ok(None);
    }

    Ok(None)
}

async fn upload_missing_blobs(
    cas_client: &mut CasServiceClient<Channel>,
    blobs: &HashMap<String, Vec<u8>>,
    missing_digests: &[String],
) -> anyhow::Result<()> {
    for digest in missing_digests {
        let data = blobs
            .get(digest)
            .with_context(|| format!("missing local blob for digest {digest}"))?;
        let chunks = encode_blob_chunks(digest, data)?;
        cas_client.upload_blob(tokio_stream::iter(chunks)).await?;
    }
    Ok(())
}

async fn download_verified_blob(
    cas_client: &CasServiceClient<Channel>,
    digest: &str,
    expected_size: u64,
) -> Result<Vec<u8>, MaterializeError> {
    CasStore::validate_digest(digest).map_err(|e| MaterializeError::Other(e.into()))?;

    let mut client = cas_client.clone();
    let mut stream = match client
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
        })
        .await
    {
        Ok(resp) => resp.into_inner(),
        Err(status) if status.code() == Code::NotFound => {
            return Err(MaterializeError::NotFound(digest.to_string()));
        }
        Err(status) => return Err(MaterializeError::Other(status.into())),
    };

    let initial_cap = usize::try_from(expected_size)
        .unwrap_or(usize::MAX)
        .min(16 * 1024 * 1024);
    let mut buf = Vec::with_capacity(initial_cap);
    let mut chunk_idx = 0usize;
    let mut declared_total = 0u64;
    let mut expected_offset = 0u64;

    loop {
        let maybe_chunk = match stream.message().await {
            Ok(c) => c,
            Err(status) if status.code() == Code::NotFound => {
                return Err(MaterializeError::NotFound(digest.to_string()));
            }
            Err(status) => return Err(MaterializeError::Other(status.into())),
        };
        let Some(chunk) = maybe_chunk else {
            break;
        };

        if chunk_idx == 0 {
            if chunk.digest != digest {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk 0 digest mismatch: expected {}, got {}",
                    digest,
                    chunk.digest
                )));
            }
            if chunk.offset != 0 {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk 0 offset must be 0, got {}",
                    chunk.offset
                )));
            }
            declared_total = chunk.total_size;
        } else {
            if !chunk.digest.is_empty() && chunk.digest != digest {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk {chunk_idx} digest mismatch: expected {}, got {}",
                    digest,
                    chunk.digest
                )));
            }
            if chunk.total_size != 0 && chunk.total_size != declared_total {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk {chunk_idx} total_size mismatch: expected {}, got {}",
                    declared_total,
                    chunk.total_size
                )));
            }
            if declared_total == 0 || chunk.raw_len == 0 {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "DownloadBlob unexpected empty or trailing chunk {chunk_idx} for {digest}"
                )));
            }
        }

        if chunk.offset != expected_offset {
            return Err(MaterializeError::Other(anyhow::anyhow!(
                "DownloadBlob non-contiguous offset: expected {}, got {}",
                expected_offset,
                chunk.offset
            )));
        }

        let raw_len = usize::try_from(chunk.raw_len).map_err(|_| {
            MaterializeError::Other(anyhow::anyhow!("DownloadBlob chunk raw_len overflow"))
        })?;
        let raw = decompress_chunk(&chunk.zstd_data, raw_len)
            .map_err(|e| MaterializeError::Other(e.into()))?;
        let next_offset = expected_offset
            .checked_add(raw.len() as u64)
            .ok_or_else(|| {
                MaterializeError::Other(anyhow::anyhow!("DownloadBlob size overflow for {digest}"))
            })?;
        if next_offset > declared_total {
            return Err(MaterializeError::Other(anyhow::anyhow!(
                "DownloadBlob exceeded declared total_size for {digest}: {next_offset} > {declared_total}"
            )));
        }
        buf.extend_from_slice(&raw);
        expected_offset = next_offset;
        chunk_idx += 1;
    }

    if chunk_idx == 0 {
        return Err(MaterializeError::Other(anyhow::anyhow!(
            "empty DownloadBlob stream for {digest}"
        )));
    }
    if expected_offset != declared_total || expected_offset != expected_size {
        return Err(MaterializeError::Other(anyhow::anyhow!(
            "DownloadBlob size mismatch for {digest}: got {expected_offset}, declared {declared_total}, expected {expected_size}"
        )));
    }

    let actual_digest = blake3::hash(&buf).to_hex().to_string();
    if actual_digest != digest {
        return Err(MaterializeError::Other(anyhow::anyhow!(
            "DownloadBlob BLAKE3 mismatch: expected {digest}, got {actual_digest}"
        )));
    }

    Ok(buf)
}

fn validate_output_rel_path(rel_path: &str) -> anyhow::Result<PathBuf> {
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

async fn materialize_and_rewrite(
    cas_client: &CasServiceClient<Channel>,
    result: &ActionResult,
    client_src_root: &Path,
    client_out_dir: &Path,
) -> Result<WrapOutput, MaterializeError> {
    let mut staged: Vec<(PathBuf, Vec<u8>, bool)> = Vec::with_capacity(result.outputs.len());

    for output in &result.outputs {
        let rel_path = validate_output_rel_path(&output.rel_path)?;
        let mut data = download_verified_blob(cas_client, &output.digest, output.size_bytes).await?;
        if output.rel_path.ends_with(".d") {
            data = rewrite_dep_info_paths(&data, client_src_root, client_out_dir);
        }
        staged.push((rel_path, data, output.is_executable));
    }

    for (rel_path, data, is_executable) in staged {
        let dest = client_out_dir.join(&rel_path);
        let dest_parent = dest
            .parent()
            .ok_or_else(|| anyhow::anyhow!("output path {} has no parent", dest.display()))?;
        fs::create_dir_all(dest_parent).map_err(|e| MaterializeError::Other(e.into()))?;

        let mut tmp = tempfile::NamedTempFile::new_in(dest_parent)
            .map_err(|e| MaterializeError::Other(e.into()))?;
        tmp.write_all(&data)
            .map_err(|e| MaterializeError::Other(e.into()))?;
        tmp.as_file()
            .flush()
            .map_err(|e| MaterializeError::Other(e.into()))?;
        let mode = if is_executable { 0o755 } else { 0o644 };
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| MaterializeError::Other(e.into()))?;
        tmp.persist(&dest)
            .map_err(|e| MaterializeError::Other(e.error.into()))?;
    }

    let stderr = rewrite_stderr_paths(&result.stderr, client_src_root, client_out_dir);
    Ok(WrapOutput {
        exit_code: result.exit_code,
        stdout: result.stdout.clone(),
        stderr,
    })
}

fn is_path_segment_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn ends_with_ansi_csi(bytes: &[u8]) -> bool {
    let Some((&final_byte, rest)) = bytes.split_last() else {
        return false;
    };
    if !(0x40..=0x7e).contains(&final_byte) {
        return false;
    }
    let mut idx = rest.len();
    while idx > 0 && (0x20..=0x2f).contains(&rest[idx - 1]) {
        idx -= 1;
    }
    while idx > 0 && (0x30..=0x3f).contains(&rest[idx - 1]) {
        idx -= 1;
    }
    idx >= 2 && rest[idx - 2] == 0x1b && rest[idx - 1] == b'['
}

fn rewrite_prefixes_boundary_safe(input: &[u8], rules: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut sorted: Vec<(&[u8], &[u8])> = rules.to_vec();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let before_ok =
            i == 0 || !is_path_segment_char(input[i - 1]) || ends_with_ansi_csi(&input[..i]);
        let mut matched = None;
        if before_ok {
            for &(prefix, replacement) in &sorted {
                if prefix.is_empty() || !input[i..].starts_with(prefix) {
                    continue;
                }
                let after = i + prefix.len();
                let after_ok = after == input.len() || !is_path_segment_char(input[after]);
                if after_ok {
                    matched = Some((prefix.len(), replacement, after));
                    break;
                }
            }
        }
        if let Some((plen, replacement, after)) = matched {
            if !(replacement == b"/" && input.get(after) == Some(&b'/')) {
                out.extend_from_slice(replacement);
            }
            i += plen;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

fn escape_makefile_spaces(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        if b == b' ' {
            out.extend_from_slice(b"\\ ");
        } else {
            out.push(b);
        }
    }
    out
}

pub(crate) fn rewrite_stderr_paths(
    stderr: &[u8],
    client_src_root: &Path,
    client_out_dir: &Path,
) -> Vec<u8> {
    let src_prefix = format!("{CANONICAL_PREFIX}/src");
    let emit_prefix = format!("{CANONICAL_PREFIX}/emit");
    let rules = [
        (
            emit_prefix.as_bytes(),
            client_out_dir.as_os_str().as_encoded_bytes(),
        ),
        (
            src_prefix.as_bytes(),
            client_src_root.as_os_str().as_encoded_bytes(),
        ),
    ];
    rewrite_prefixes_boundary_safe(stderr, &rules)
}

pub(crate) fn rewrite_dep_info_paths(
    data: &[u8],
    client_src_root: &Path,
    client_out_dir: &Path,
) -> Vec<u8> {
    let src_prefix = format!("{CANONICAL_PREFIX}/src");
    let emit_prefix = format!("{CANONICAL_PREFIX}/emit");

    let raw_src = client_src_root.as_os_str().as_encoded_bytes();
    let raw_emit = client_out_dir.as_os_str().as_encoded_bytes();
    let esc_src = escape_makefile_spaces(raw_src);
    let esc_emit = escape_makefile_spaces(raw_emit);

    let unescaped_rules = [
        (emit_prefix.as_bytes(), raw_emit),
        (src_prefix.as_bytes(), raw_src),
    ];
    let escaped_rules = [
        (emit_prefix.as_bytes(), esc_emit.as_slice()),
        (src_prefix.as_bytes(), esc_src.as_slice()),
    ];

    let mut out = Vec::with_capacity(data.len());
    for line in data.split_inclusive(|&b| b == b'\n') {
        let rules = if line.starts_with(b"#") {
            &unescaped_rules
        } else {
            &escaped_rules
        };
        let rewritten = rewrite_prefixes_boundary_safe(line, rules);
        out.extend_from_slice(&rewritten);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn wrap_eligibility_accepts_rlib_forms_and_rejects_local_flags() {
        let ok1 = parse_standalone_args(&vec_args(&[
            "--crate-name",
            "foo",
            "--crate-type=rlib",
            "--out-dir=/tmp/x",
            "src/lib.rs",
        ]))
        .expect("crate-type=rlib and out-dir=/tmp/x must be accepted");
        assert_eq!(ok1.out_dir.as_deref(), Some("/tmp/x"));
        assert_eq!(ok1.input_rs, "src/lib.rs");
        assert!(
            ok1.rewritten_args
                .windows(2)
                .any(|w| w == ["--out-dir", "/__many_rusts__/emit"])
        );

        let ok2 = parse_standalone_args(&vec_args(&[
            "--crate-type",
            "lib",
            "--emit=dep-info,link",
            "-C",
            "split_debuginfo=off",
            "lib.rs",
        ]))
        .expect("crate-type lib must be accepted");
        assert!(ok2.out_dir.is_none());
        assert!(
            ok2.rewritten_args
                .starts_with(&["--out-dir".to_string(), "/__many_rusts__/emit".to_string()])
        );
        assert_eq!(ok2.rewritten_args[ok2.input_rs_arg_idx], "");

        // `--` with omitted `--out-dir` must place `--out-dir` before `--` and shift input_rs_arg_idx.
        let ok_dd = parse_standalone_args(&vec_args(&["--crate-type", "rlib", "--", "lib.rs"]))
            .expect("-- with lib.rs must be accepted");
        assert!(
            ok_dd
                .rewritten_args
                .starts_with(&["--out-dir".to_string(), "/__many_rusts__/emit".to_string()])
        );
        let dd_pos = ok_dd
            .rewritten_args
            .iter()
            .position(|a| a == "--")
            .expect("-- present");
        assert!(dd_pos > 1);
        assert_eq!(ok_dd.input_rs_arg_idx, dd_pos + 1);

        // --remap-path-prefix, --remap-path-scope != all, -C profile-use, -C profile-sample-use -> None
        assert!(
            parse_standalone_args(&vec_args(&[
                "--crate-type=rlib",
                "--remap-path-prefix=/a=/b",
                "lib.rs"
            ]))
            .is_none()
        );
        assert!(
            parse_standalone_args(&vec_args(&[
                "--crate-type=rlib",
                "--remap-path-scope=macro",
                "lib.rs"
            ]))
            .is_none()
        );
        assert!(
            parse_standalone_args(&vec_args(&[
                "--crate-type=rlib",
                "--remap-path-scope",
                "all",
                "lib.rs"
            ]))
            .is_some()
        );
        assert!(
            parse_standalone_args(&vec_args(&[
                "--crate-type=rlib",
                "-C",
                "profile-use=prof.data",
                "lib.rs"
            ]))
            .is_none()
        );
        assert!(
            parse_standalone_args(&vec_args(&[
                "--crate-type=rlib",
                "-Cprofile_sample_use=sample.data",
                "lib.rs"
            ]))
            .is_none()
        );

        assert!(
            parse_standalone_args(&vec_args(&[
                "--crate-type=rlib",
                "-Cincremental=/tmp/inc",
                "lib.rs"
            ]))
            .is_none()
        );
        assert!(
            parse_standalone_args(&vec_args(&[
                "--crate-type=rlib",
                "-o/tmp/a",
                "lib.rs"
            ]))
            .is_none()
        );
        assert!(
            parse_standalone_args(&vec_args(&["--crate-type=rlib", "--test", "lib.rs"]))
                .is_none()
        );
        assert!(
            parse_standalone_args(&vec_args(&[
                "--crate-type=rlib",
                "--extern=foo",
                "lib.rs"
            ]))
            .is_none()
        );
        assert!(
            parse_standalone_args(&vec_args(&[
                "--crate-type=rlib",
                "-Zthreads=2",
                "lib.rs"
            ]))
            .is_none()
        );
        assert!(
            parse_standalone_args(&vec_args(&[
                "--crate-type=rlib",
                "--emit=asm",
                "lib.rs"
            ]))
            .is_none()
        );
        assert!(
            parse_standalone_args(&vec_args(&[
                "--crate-type=bin",
                "main.rs"
            ]))
            .is_none()
        );
    }

    #[test]
    fn wrap_rewrites_canonical_paths_in_stderr_and_dep_info() {
        let src_root = Path::new("/tmp/my proj/src");
        let out_dir = Path::new("/tmp/my out");

        let stderr_in = b"error: mismatch\n --> /__many_rusts__/src/lib.rs:2:5\n  note: /__many_rusts__/src2/other.rs /__many_rusts__/emit/libfoo.rlib\n";
        let stderr_out = rewrite_stderr_paths(stderr_in, src_root, out_dir);
        let stderr_str = String::from_utf8(stderr_out).unwrap();
        assert!(stderr_str.contains("/tmp/my proj/src/lib.rs:2:5"));
        assert!(stderr_str.contains("/tmp/my out/libfoo.rlib"));
        assert!(stderr_str.contains("/__many_rusts__/src2/other.rs"));

        let dep_in = b"/__many_rusts__/emit/libfoo.rlib: /__many_rusts__/src/lib.rs /__many_rusts__/src2/keep.rs\n\n/__many_rusts__/src/lib.rs:\n# env-dep:SRC=/__many_rusts__/src\n";
        let dep_out = rewrite_dep_info_paths(dep_in, src_root, out_dir);
        let dep_str = String::from_utf8(dep_out).unwrap();
        assert!(dep_str.contains("/tmp/my\\ out/libfoo.rlib: /tmp/my\\ proj/src/lib.rs"));
        assert!(dep_str.contains("/__many_rusts__/src2/keep.rs"));
        assert!(dep_str.contains("# env-dep:SRC=/tmp/my proj/src\n"));

        let ansi_stderr = b"\x1b[0m/__many_rusts__/src/lib.rs:3:1\n";
        let ansi_out = rewrite_stderr_paths(ansi_stderr, src_root, out_dir);
        assert_eq!(
            String::from_utf8(ansi_out).unwrap(),
            "\x1b[0m/tmp/my proj/src/lib.rs:3:1\n"
        );
    }

    #[test]
    fn wrap_collect_inputs_normalizes_symlinks_and_skips_ignored_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let mdir = dir.path().join("crate");
        let outside = dir.path().join("outside.rs");
        fs::write(&outside, "// outside\n").unwrap();

        fs::create_dir_all(mdir.join("src/sub")).unwrap();
        fs::create_dir_all(mdir.join("src/target")).unwrap();
        fs::create_dir_all(mdir.join(".git")).unwrap();
        fs::create_dir_all(mdir.join("target")).unwrap();

        let lib_rs = mdir.join("src/lib.rs");
        let mod_rs = mdir.join("src/mod.rs");
        let target_mod_rs = mdir.join("src/target/mod.rs");
        fs::write(&lib_rs, "mod helper;\n").unwrap();
        fs::write(&mod_rs, "pub fn ok() {}\n").unwrap();
        fs::write(&target_mod_rs, "pub fn target_mod() {}\n").unwrap();
        fs::write(mdir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(mdir.join("target/stale.rlib"), "junk").unwrap();

        // Internal absolute symlink -> must become relative "../mod.rs"
        std::os::unix::fs::symlink(&mod_rs, mdir.join("src/sub/abs_link.rs")).unwrap();
        // Relative symlink that bounces above mdir_norm ("../../../crate/src/mod.rs") -> must be skipped
        std::os::unix::fs::symlink("../../../crate/src/mod.rs", mdir.join("src/sub/bounce.rs"))
            .unwrap();
        // Escaping symlink -> must be skipped
        std::os::unix::fs::symlink(&outside, mdir.join("src/escape.rs")).unwrap();

        let collected = collect_inputs(
            "src/../src/lib.rs",
            None,
            &mdir,
            Some(&mdir),
            1024 * 1024,
        )
        .expect("collect_inputs should succeed");

        assert_eq!(collected.rel_rs_canonical, "src/lib.rs");
        assert_eq!(collected.client_src_root, mdir);

        let paths: Vec<&str> = collected
            .input_manifest
            .iter()
            .map(|f| f.canonical_path.as_str())
            .collect();
        assert!(paths.contains(&"src/src/lib.rs"));
        assert!(paths.contains(&"src/src/mod.rs"));
        assert!(paths.contains(&"src/src/target/mod.rs"));
        assert!(!paths.iter().any(|p| p.contains(".git") || *p == "src/target/stale.rlib"));
        assert!(!paths.iter().any(|p| p.contains("escape.rs")));
        assert!(!paths.iter().any(|p| p.contains("bounce.rs")));

        let abs_sym = collected
            .input_manifest
            .iter()
            .find(|f| f.canonical_path == "src/src/sub/abs_link.rs")
            .expect("internal absolute symlink must be collected");
        assert_eq!(abs_sym.kind, InputKind::Symlink as i32);
        assert_eq!(abs_sym.symlink_target, "../mod.rs");

        // Input outside manifest_dir -> None
        assert!(collect_inputs("../outside.rs", None, &mdir, Some(&mdir), 1024 * 1024).is_none());
        // Exceeding max_source_bytes -> None
        assert!(collect_inputs("src/lib.rs", None, &mdir, Some(&mdir), 4).is_none());
    }
}
