use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Context;
use tonic::Code;

use crate::action_key::compute_action_key;
use crate::cas::{
    CasStore, decode_inline_blobs_bounded, decompress_chunk, encode_blob_chunks,
};
use crate::client::classify::{SearchDir, lexical_normalize};
use crate::client::collect::{
    WorkspaceExtraFile, WorkspaceRootManifest, append_in_target_native_so_stubs_sync,
    attach_ws_extra_entries, attach_ws_manifest_entry, discover_workspace_root_manifest,
    remove_ws_extra_entries, remove_ws_manifest_entry,
};
use crate::client::daemon::{
    ClusterCapabilities, PipelinedMetadataDelivery, RemoteDaemonOutcome,
};
use crate::client::dag::{
    ArtifactKind, BuildRecipe, DAG_BUNDLE_VERSION, DagBundle, DagStore, DepEntry, NativeLibSpec,
    RlibPair, RmetaPair, ShadowTaintRecord,
};
use crate::client::env::{
    ClippyEnvOptions, EnvDiscoveryOptions, collect_normalized_env_with_clippy_options,
    real_manifest_and_out_dir_mounts_overlap,
};
use crate::client::remote_link::{
    SysrootManifestDigests, build_augmented_sysroot_direct, insert_sysroot_bundle_blobs,
    merge_reactive_lib_requests, select_remote_link_mode, should_allow_cgu_sharding,
    should_prepare_base_sysroot, should_set_no_cache_for_remote_link,
    upsert_sysroot_manifest_entries,
};
use crate::client::rewrite::{
    EnvDepMismatch, PathMapping, extract_missing_compile_env_keys, find_manifest_path_env_dep,
    rewrite_dep_info_and_verify_env_collecting_mismatches, rewrite_stderr,
    should_fallback_on_compile_error,
};
use crate::client::sysroot::{
    BaseSysrootCacheData, ElfStubCache, ExternalLibRequest, SysrootFlavor,
    build_client_base_sysroot_with_data,
};
use crate::client::trace::TraceSession;
use crate::client::wrap_common::{
    MaterializeError, WrapOutput, copy_staged_to_dest_atomic, maybe_codesign_staged_macho,
    missing_stub_wrap_output, stderr_indicates_crate_svh_mismatch, validate_output_rel_path,
};
use crate::config::Config;
use crate::proto::cas_service_client::CasServiceClient;
use crate::proto::execution_service_client::ExecutionServiceClient;
use crate::proto::{
    ActionResult, BlobChunk, CANONICAL_PREFIX, DownloadBlobRequest, ExecuteRequest,
    FindMissingBlobsRequest, GetActionResultRequest, GetClusterStatusRequest,
    GetPresignedDownloadUrlsRequest, HTTP2_CONN_WINDOW_BYTES, HTTP2_STREAM_WINDOW_BYTES,
    InlineBlob, InputFile, LinkMode, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_TOTAL_BYTES,
    MAX_PRESIGNED_RPC_ITEMS, execute_event,
};
use crate::stub::{
    ExecStubMetadata, ExecStubTarget, StubArtifactKind, StubMetadata, is_exec_stub_eligible_output,
    is_stub_eligible_output, write_exec_stub_atomic, write_pe_exec_stub_atomic, write_stub_atomic,
};
use crate::transport::{CoordinatorChannel, CoordinatorClientTransport};

/// Connects a Coordinator gRPC channel using `config` transport settings.
/// Preserves exact timeout behavior from `wrap.rs:4347-4359` & `8036-8048`:
/// HTTPS URLs (`crate::transport::is_https_url(&config.client.coordinator_url)`) always use
/// `Duration::from_secs(10)`, while HTTP URLs use `http_connect_timeout`
/// (`5s` in `run_status` and `try_remote_execute`).
pub(crate) async fn connect_coordinator_channel(
    config: &Config,
    http_connect_timeout: Duration,
) -> anyhow::Result<CoordinatorChannel> {
    let transport = CoordinatorClientTransport::from_client_config(&config.client)?;
    let connect_timeout = if crate::transport::is_https_url(&config.client.coordinator_url) {
        Duration::from_secs(10)
    } else {
        http_connect_timeout
    };
    transport
        .connect_channel(
            &config.client.coordinator_url,
            connect_timeout,
            Some((HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES)),
        )
        .await
}

pub(crate) async fn upload_missing_blobs(
    cas_client: &mut CasServiceClient<CoordinatorChannel>,
    blobs: &HashMap<String, Vec<u8>>,
    missing_digests: &[String],
) -> anyhow::Result<()> {
    const MAX_BATCH_BLOBS: usize = 64;
    const MAX_BATCH_BYTES: u64 = 32 * 1024 * 1024;

    if missing_digests.is_empty() {
        return Ok(());
    }

    let mut seen = HashSet::with_capacity(missing_digests.len());
    let mut batches: Vec<Vec<Vec<BlobChunk>>> = Vec::new();
    let mut current_batch: Vec<Vec<BlobChunk>> = Vec::new();
    let mut current_bytes: u64 = 0;

    for digest in missing_digests {
        if !seen.insert(digest.as_str()) {
            continue;
        }
        let data = blobs
            .get(digest)
            .with_context(|| format!("missing local blob for digest {digest}"))?;
        let est_bytes = data.len() as u64;
        let chunks = encode_blob_chunks(digest, data)?;
        if !current_batch.is_empty()
            && (current_batch.len() >= MAX_BATCH_BLOBS
                || current_bytes.saturating_add(est_bytes) > MAX_BATCH_BYTES)
        {
            batches.push(std::mem::take(&mut current_batch));
            current_bytes = 0;
        }
        current_bytes = current_bytes.saturating_add(est_bytes);
        current_batch.push(chunks);
    }
    if !current_batch.is_empty() {
        batches.push(current_batch);
    }

    let mut batch_supported = true;
    for batch in batches {
        if batch_supported {
            let all_chunks: Vec<BlobChunk> = batch.iter().flatten().cloned().collect();
            match cas_client
                .batch_upload_blobs(tokio_stream::iter(all_chunks))
                .await
            {
                Ok(_) => continue,
                Err(status) if status.code() == Code::Unimplemented => {
                    batch_supported = false;
                }
                Err(status) => return Err(status.into()),
            }
        }
        for chunks in batch {
            cas_client.upload_blob(tokio_stream::iter(chunks)).await?;
        }
    }
    Ok(())
}

pub(crate) async fn download_verified_blob(
    cas_client: &CasServiceClient<CoordinatorChannel>,
    digest: &str,
    expected_size: u64,
) -> Result<Vec<u8>, MaterializeError> {
    CasStore::validate_digest(digest).map_err(|e| MaterializeError::Other(e.into()))?;

    let mut client = cas_client.clone();
    let mut stream = match client
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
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

pub(crate) fn find_missing_stubs_direct(
    missing: &[String],
    blobs: &HashMap<String, Vec<u8>>,
    stub_input_paths: &HashMap<String, PathBuf>,
) -> Vec<(String, PathBuf)> {
    let mut by_digest: std::collections::BTreeMap<String, PathBuf> =
        std::collections::BTreeMap::new();
    for digest in missing {
        if !blobs.contains_key(digest)
            && let Some(path) = stub_input_paths.get(digest)
        {
            by_digest
                .entry(digest.clone())
                .or_insert_with(|| path.clone());
        }
    }
    by_digest.into_iter().collect()
}

pub(crate) fn record_emitted_rmeta_pairs(
    dag_store: &DagStore,
    emitted: &[(PathBuf, ArtifactKind, String)],
) {
    let mut rmetas: HashMap<(Option<PathBuf>, std::ffi::OsString), (String, String)> =
        HashMap::new();
    for (path, kind, digest) in emitted {
        if *kind == ArtifactKind::Rmeta
            && let Some(stem) = path.file_stem()
            && let Some(filename) = path.file_name().and_then(|f| f.to_str())
        {
            rmetas.insert(
                (path.parent().map(Path::to_path_buf), stem.to_os_string()),
                (filename.to_string(), digest.clone()),
            );
        }
    }
    if rmetas.is_empty() {
        return;
    }
    for (path, kind, rlib_digest) in emitted {
        if *kind == ArtifactKind::Rlib
            && let Some(stem) = path.file_stem()
            && let Some(rlib_filename) = path.file_name().and_then(|f| f.to_str())
            && let Some((rmeta_filename, rmeta_digest)) =
                rmetas.get(&(path.parent().map(Path::to_path_buf), stem.to_os_string()))
            && let Err(err) = dag_store.record_bidirectional_pair(
                rlib_filename,
                rlib_digest,
                rmeta_filename,
                rmeta_digest,
            )
        {
            tracing::warn!(
                error = %err,
                rlib = %path.display(),
                %rlib_digest,
                %rmeta_filename,
                %rmeta_digest,
                "failed to record bidirectional .rlib <-> .rmeta pair in DAG store"
            );
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct EmittedPipelinedMetadata {
    pub(crate) rel_path: PathBuf,
    pub(crate) digest: String,
    pub(crate) rewritten_artifact_path: String,
    pub(crate) local_fallback_remap_args: Vec<String>,
    pub(crate) forced_split_debuginfo: Option<&'static str>,
    pub(crate) stripped_user_remap_prefixes: Vec<String>,
}

/// Translates canonical remote `--remap-path-prefix` flags (`/__shardc__/ws=...`,
/// `/__shardc__/src=...`, `/__shardc__/out=...`) into host-equivalent `--remap-path-prefix`
/// flags so a local `staged_fallback` build produces the exact same SVH as the pipelined
/// remote `.rmeta`.
pub(crate) fn host_equivalent_remap_args(
    remote_remap_args: &[String],
    mapping: &PathMapping,
    cwd: &Path,
) -> Vec<String> {
    let cwd_norm = lexical_normalize(cwd);
    let mut main_out = Vec::new();
    let mut out_dir_out = Vec::new();
    let mut seen_main: HashSet<(String, String)> = HashSet::new();
    let mut seen_out_dir: HashSet<(String, String)> = HashSet::new();

    let push_pair = |buf: &mut Vec<String>,
                     seen: &mut HashSet<(String, String)>,
                     from: &Path,
                     to: &str| {
        let from_str = from.display().to_string();
        if seen.insert((from_str.clone(), to.to_string())) {
            buf.push("--remap-path-prefix".to_string());
            buf.push(format!("{from_str}={to}"));
        }
        if let Ok(canon) = std::fs::canonicalize(from)
            && canon != from
        {
            let canon_str = canon.display().to_string();
            if seen.insert((canon_str.clone(), to.to_string())) {
                buf.push("--remap-path-prefix".to_string());
                buf.push(format!("{canon_str}={to}"));
            }
        }
    };

    let mut i = 0usize;
    while i < remote_remap_args.len() {
        if remote_remap_args[i] == "--remap-path-prefix"
            && let Some(spec) = remote_remap_args.get(i + 1)
        {
            if let Some(to) = spec.strip_prefix("/__shardc__/ws=") {
                let host_root = mapping.canonical_ws_root.as_deref().unwrap_or(&cwd_norm);
                // Emit local cwd first so working_directory matches remote `/__shardc__/ws=<to>`,
                // then host_root=<to> last-match-wins (deduplicated when host_root == cwd_norm).
                push_pair(&mut main_out, &mut seen_main, &cwd_norm, to);
                push_pair(&mut main_out, &mut seen_main, host_root, to);
            } else if let Some(to) = spec.strip_prefix("/__shardc__/src=") {
                // Remap local cwd to <to> first so working_directory matches remote
                // `/__shardc__/src=<to>`, then remap src_root=<to> last-match-wins.
                push_pair(&mut main_out, &mut seen_main, &cwd_norm, to);
                push_pair(&mut main_out, &mut seen_main, &mapping.src_root, to);
            } else if let Some(to) = spec.strip_prefix("/__shardc__/out=")
                && let Some(out_root) = mapping.out_dir_root.as_deref()
            {
                // Emit out_dir_root last so OUT_DIR under cwd wins over cwd=<to>.
                push_pair(&mut out_dir_out, &mut seen_out_dir, out_root, to);
            }
            i += 2;
            continue;
        }
        i += 1;
    }

    main_out.extend(out_dir_out);
    main_out
}

pub(crate) fn strip_emitted_metadata_json_line(
    stderr: &[u8],
    emitted_artifact_path: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(stderr.len());
    for line in stderr.split_inclusive(|&b| b == b'\n') {
        let trimmed = line.trim_ascii();
        if trimmed.starts_with(b"{")
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(trimmed)
            && val.get("$message_type").and_then(|v| v.as_str()) == Some("artifact")
            && val.get("emit").and_then(|v| v.as_str()) == Some("metadata")
            && val.get("artifact").and_then(|v| v.as_str()) == Some(emitted_artifact_path)
        {
            continue;
        }
        out.extend_from_slice(line);
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_pipelined_metadata(
    delivery: PipelinedMetadataDelivery,
    mapping: &PathMapping,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
    stream_stdio: bool,
    local_fallback_remap_args: Vec<String>,
) -> Option<EmittedPipelinedMetadata> {
    let rel_path = mapping.remap_emit_rel_path(&validate_output_rel_path(&delivery.rel_path).ok()?);
    let rewritten_line = rewrite_stderr(&delivery.json_artifact_line, mapping);
    let val = serde_json::from_slice::<serde_json::Value>(rewritten_line.trim_ascii()).ok()?;
    if val.get("$message_type").and_then(|v| v.as_str()) != Some("artifact")
        || val.get("emit").and_then(|v| v.as_str()) != Some("metadata")
    {
        return None;
    }
    let rewritten_artifact_path = val.get("artifact")?.as_str()?.to_string();
    if rewritten_artifact_path.is_empty() {
        return None;
    }

    let dest = mapping.emit_root.join(&rel_path);
    let dest_parent = dest.parent()?;
    fs::create_dir_all(dest_parent).ok()?;

    if let Some(taint) = shadow_taint_record
        && let Err(err) = dag_store.record_shadow_taint(&delivery.digest, taint)
    {
        tracing::warn!(
            error = %err,
            output = %rel_path.display(),
            digest = %delivery.digest,
            "failed to record pipelined remote shadow taint"
        );
    }

    if delivery.is_stub {
        let meta = StubMetadata {
            digest: delivery.digest.clone(),
            size_bytes: delivery.size_bytes,
            is_executable: false,
            artifact_kind: StubArtifactKind::from_path(&rel_path),
            linked_glibc: None,
        };
        write_stub_atomic(&dest, &meta).ok()?;
    } else {
        let mut tmp = tempfile::NamedTempFile::new_in(dest_parent).ok()?;
        tmp.write_all(&delivery.data).ok()?;
        tmp.as_file().flush().ok()?;
        crate::platform::set_file_unix_mode(tmp.as_file(), 0o644).ok()?;
        tmp.into_temp_path().persist(&dest).ok()?;
    }

    if let Err(err) = dag_store.record_bundle(
        &delivery.digest,
        &DagBundle {
            v: DAG_BUNDLE_VERSION,
            deps: direct_dep_entries.to_vec(),
            native_libs: dag_native_libs.to_vec(),
            rmeta_pair: None,
            rlib_pair: None,
            linked_glibc: None,
        },
    ) {
        tracing::warn!(
            error = %err,
            output = %rel_path.display(),
            digest = %delivery.digest,
            "failed to record pipelined remote DAG bundle"
        );
    }
    if let Some(recipe) = host_build_recipe
        && let Err(err) = dag_store.record_build_recipe(&delivery.digest, recipe)
    {
        tracing::warn!(
            error = %err,
            output = %rel_path.display(),
            digest = %delivery.digest,
            "failed to record pipelined remote host BuildRecipe"
        );
    }

    if stream_stdio {
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(&rewritten_line);
        if !rewritten_line.ends_with(b"\n") {
            let _ = stderr.write_all(b"\n");
        }
        let _ = stderr.flush();
    }

    Some(EmittedPipelinedMetadata {
        rel_path,
        digest: delivery.digest,
        rewritten_artifact_path,
        local_fallback_remap_args,
        forced_split_debuginfo: None,
        stripped_user_remap_prefixes: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn materialize_remote_outputs(
    result: &ActionResult,
    output_blobs: &HashMap<String, Vec<u8>>,
    staged_output_files: &HashMap<String, PathBuf>,
    mapping: &PathMapping,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    pipelined_emitted: Option<&EmittedPipelinedMetadata>,
    stream_stdio: bool,
    emit_stubs: bool,
    is_proc_macro_crate: bool,
    reject_manifest_path_env_dep: bool,
    reject_canonical_src_path_leak: bool,
    reject_canonical_out_path_leak: bool,
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
) -> Result<WrapOutput, MaterializeError> {
    let empty_cas_pins = HashSet::new();
    materialize_remote_outputs_with_cas_pins(
        result,
        output_blobs,
        staged_output_files,
        &empty_cas_pins,
        mapping,
        client_env,
        dag_store,
        direct_dep_entries,
        pipelined_emitted,
        stream_stdio,
        emit_stubs,
        None,
        is_proc_macro_crate,
        reject_manifest_path_env_dep,
        reject_canonical_src_path_leak,
        reject_canonical_out_path_leak,
        dag_native_libs,
        host_build_recipe,
        shadow_taint_record,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializedOutputInfo {
    pub dest_path: PathBuf,
    pub digest: String,
    pub size_bytes: u64,
    pub is_executable: bool,
    pub mutated_by_postprocess: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn materialize_remote_outputs_with_cas_pins(
    result: &ActionResult,
    output_blobs: &HashMap<String, Vec<u8>>,
    staged_output_files: &HashMap<String, PathBuf>,
    cas_pinned_digests: &HashSet<String>,
    mapping: &PathMapping,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    pipelined_emitted: Option<&EmittedPipelinedMetadata>,
    stream_stdio: bool,
    emit_stubs: bool,
    exec_stub_target: Option<ExecStubTarget<'_>>,
    is_proc_macro_crate: bool,
    reject_manifest_path_env_dep: bool,
    reject_canonical_src_path_leak: bool,
    reject_canonical_out_path_leak: bool,
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
) -> Result<WrapOutput, MaterializeError> {
    materialize_remote_outputs_with_cas_pins_inner(
        result,
        output_blobs,
        staged_output_files,
        cas_pinned_digests,
        &HashSet::new(),
        mapping,
        client_env,
        dag_store,
        direct_dep_entries,
        pipelined_emitted,
        stream_stdio,
        emit_stubs,
        exec_stub_target,
        is_proc_macro_crate,
        reject_manifest_path_env_dep,
        reject_canonical_src_path_leak,
        reject_canonical_out_path_leak,
        dag_native_libs,
        host_build_recipe,
        shadow_taint_record,
        None,
    )
    .map(|(out, _)| out)
}

const PARALLEL_MATERIALIZE_MIN_ENTRIES: usize = 8;
const PARALLEL_MATERIALIZE_MAX_WORKERS: usize = 16;

fn materialize_real_entry(
    data: &[u8],
    dest: &Path,
    digest: &str,
    size_bytes: u64,
    is_executable: bool,
) -> Result<MaterializedOutputInfo, MaterializeError> {
    let dest_parent = dest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("output path {} has no parent", dest.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(dest_parent)
        .map_err(|e| MaterializeError::Other(e.into()))?;
    tmp.write_all(data)
        .map_err(|e| MaterializeError::Other(e.into()))?;
    tmp.as_file()
        .flush()
        .map_err(|e| MaterializeError::Other(e.into()))?;
    let mode = if is_executable { 0o755 } else { 0o644 };
    crate::platform::set_file_unix_mode(tmp.as_file(), mode)
        .map_err(|e| MaterializeError::Other(e.into()))?;
    let tmp_path = tmp.into_temp_path();
    let mutated_by_postprocess =
        maybe_codesign_staged_macho(&tmp_path, is_executable).map_err(MaterializeError::Other)?;
    tmp_path
        .persist(dest)
        .map_err(|e| MaterializeError::Other(e.error.into()))?;
    Ok(MaterializedOutputInfo {
        dest_path: dest.to_path_buf(),
        digest: digest.to_string(),
        size_bytes,
        is_executable,
        mutated_by_postprocess,
    })
}

fn materialize_cas_pinned_staged_entry(
    src_path: &Path,
    dest: &Path,
    digest: &str,
    size_bytes: u64,
    is_executable: bool,
) -> Result<MaterializedOutputInfo, MaterializeError> {
    let mutated_by_postprocess = crate::client::materialize::reflink_or_copy_to_dest_atomic(
        src_path,
        dest,
        is_executable,
        None,
    )
    .map_err(MaterializeError::Other)?;
    Ok(MaterializedOutputInfo {
        dest_path: dest.to_path_buf(),
        digest: digest.to_string(),
        size_bytes,
        is_executable,
        mutated_by_postprocess,
    })
}

fn materialize_non_pinned_staged_entry(
    src_path: &Path,
    dest: &Path,
    digest: &str,
    size_bytes: u64,
    is_executable: bool,
    staged_digest_uses: &mut HashMap<&str, usize>,
) -> Result<MaterializedOutputInfo, MaterializeError> {
    let rem = staged_digest_uses
        .get_mut(digest)
        .ok_or_else(|| anyhow::anyhow!("missing staged digest count for {digest}"))?;
    let mutated_by_postprocess = if *rem > 1 {
        *rem -= 1;
        copy_staged_to_dest_atomic(src_path, dest, is_executable, false)
            .map_err(MaterializeError::Other)?
    } else {
        let mode = if is_executable { 0o755 } else { 0o644 };
        crate::platform::set_unix_mode(src_path, mode)
            .map_err(|e| MaterializeError::Other(e.into()))?;
        let mut mutated = maybe_codesign_staged_macho(src_path, is_executable)
            .map_err(MaterializeError::Other)?;
        match fs::rename(src_path, dest) {
            Ok(()) => {}
            Err(e) if crate::platform::is_cross_device_link_error(&e) => {
                mutated |= copy_staged_to_dest_atomic(src_path, dest, is_executable, true)
                    .map_err(MaterializeError::Other)?;
            }
            Err(e) => return Err(MaterializeError::Other(e.into())),
        }
        mutated
    };
    Ok(MaterializedOutputInfo {
        dest_path: dest.to_path_buf(),
        digest: digest.to_string(),
        size_bytes,
        is_executable,
        mutated_by_postprocess,
    })
}

fn materialize_exec_stub_entry(
    dest: &Path,
    meta: &ExecStubMetadata,
    exec_stub_target: Option<ExecStubTarget<'_>>,
) -> Result<(), MaterializeError> {
    let target = exec_stub_target.expect("ExecStub content requires exec_stub_target");
    match target {
        ExecStubTarget::UnixShebang { shebang, .. } => {
            write_exec_stub_atomic(dest, shebang, meta).map_err(MaterializeError::Other)
        }
        ExecStubTarget::WindowsPe {
            trampoline,
            target_hint,
            ..
        } => write_pe_exec_stub_atomic(dest, trampoline, meta, target_hint)
            .map_err(MaterializeError::Other),
    }
}

#[allow(clippy::too_many_arguments)]
fn materialize_remote_outputs_with_cas_pins_inner(
    result: &ActionResult,
    output_blobs: &HashMap<String, Vec<u8>>,
    staged_output_files: &HashMap<String, PathBuf>,
    cas_pinned_digests: &HashSet<String>,
    disk_skipped_rel_paths: &HashSet<String>,
    mapping: &PathMapping,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    pipelined_emitted: Option<&EmittedPipelinedMetadata>,
    stream_stdio: bool,
    emit_stubs: bool,
    exec_stub_target: Option<ExecStubTarget<'_>>,
    is_proc_macro_crate: bool,
    reject_manifest_path_env_dep: bool,
    reject_canonical_src_path_leak: bool,
    reject_canonical_out_path_leak: bool,
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
    mut env_dep_mismatches_out: Option<&mut Vec<EnvDepMismatch>>,
) -> Result<(WrapOutput, Vec<MaterializedOutputInfo>), MaterializeError> {
    enum StagedContent<'a> {
        Stub(StubMetadata),
        ExecStub(ExecStubMetadata),
        Omitted,
        AlreadyOnDisk,
        Real {
            data: std::borrow::Cow<'a, [u8]>,
            is_executable: bool,
        },
        StagedFile {
            path: &'a Path,
            is_executable: bool,
        },
    }

    struct StagedOutput<'a> {
        rel_path: PathBuf,
        content: StagedContent<'a>,
        digest: &'a str,
        size_bytes: u64,
        kind: ArtifactKind,
    }

    let mut staged: Vec<StagedOutput<'_>> = Vec::with_capacity(result.outputs.len());
    let mut staged_digest_uses: HashMap<&str, usize> = HashMap::new();

    // Validate digests and rewrite every `.d` `# env-dep:` BEFORE persisting any file or stub.
    for output in &result.outputs {
        let rel_path = mapping.remap_emit_rel_path(&validate_output_rel_path(&output.rel_path)?);
        let kind = ArtifactKind::from_path(&rel_path);
        let is_pipelined = pipelined_emitted
            .is_some_and(|pm| rel_path == pm.rel_path && output.digest == pm.digest);
        let content = if emit_stubs && is_stub_eligible_output(&output.rel_path) {
            CasStore::validate_digest(&output.digest)
                .map_err(|e| MaterializeError::Other(e.into()))?;
            let linked_glibc = if kind == ArtifactKind::So {
                result.linked_glibc.map(|g| (g.major, g.minor))
            } else {
                None
            };
            StagedContent::Stub(StubMetadata {
                digest: output.digest.clone(),
                size_bytes: output.size_bytes,
                is_executable: output.is_executable,
                artifact_kind: StubArtifactKind::from_path(&rel_path),
                linked_glibc,
            })
        } else if let Some(target) = exec_stub_target
            && is_exec_stub_eligible_output(&output.rel_path, output.is_executable)
        {
            CasStore::validate_digest(&output.digest)
                .map_err(|e| MaterializeError::Other(e.into()))?;
            StagedContent::ExecStub(ExecStubMetadata {
                digest: output.digest.clone(),
                size_bytes: output.size_bytes,
                coordinator_url: target.coordinator_url().to_string(),
            })
        } else if exec_stub_target.is_some() && crate::stub::is_dwo_output(&output.rel_path) {
            StagedContent::Omitted
        } else if disk_skipped_rel_paths.contains(&output.rel_path)
            && crate::stub::is_dwo_output(&output.rel_path)
        {
            StagedContent::AlreadyOnDisk
        } else if let Some(raw) = output_blobs.get(&output.digest) {
            if raw.len() as u64 != output.size_bytes {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "output blob {} size mismatch: expected {}, got {}",
                    output.digest,
                    output.size_bytes,
                    raw.len()
                )));
            }
            let data = if output.rel_path.ends_with(".d") {
                if reject_manifest_path_env_dep
                    && let Some(key) = find_manifest_path_env_dep(raw)
                {
                    return Err(MaterializeError::ManifestEnvDep(key));
                }
                let (rewritten, mismatches) =
                    rewrite_dep_info_and_verify_env_collecting_mismatches(
                        raw,
                        mapping,
                        client_env,
                        env_dep_mismatches_out.is_some(),
                    )
                    .map_err(MaterializeError::EnvDepMismatch)?;
                if let Some(out_vec) = env_dep_mismatches_out.as_deref_mut() {
                    out_vec.extend(mismatches);
                }
                std::borrow::Cow::Owned(rewritten)
            } else {
                std::borrow::Cow::Borrowed(raw.as_slice())
            };
            StagedContent::Real {
                data,
                is_executable: output.is_executable,
            }
        } else if let Some(staged_path) = staged_output_files.get(&output.digest) {
            let meta = fs::symlink_metadata(staged_path)
                .map_err(|e| MaterializeError::Other(e.into()))?;
            if !meta.file_type().is_file() {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "staged output {} is not a regular file",
                    staged_path.display()
                )));
            }
            if meta.len() != output.size_bytes {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "staged output {} size mismatch: expected {}, got {}",
                    output.digest,
                    output.size_bytes,
                    meta.len()
                )));
            }
            if output.rel_path.ends_with(".d") {
                let raw = fs::read(staged_path).map_err(|e| MaterializeError::Other(e.into()))?;
                if reject_manifest_path_env_dep
                    && let Some(key) = find_manifest_path_env_dep(&raw)
                {
                    return Err(MaterializeError::ManifestEnvDep(key));
                }
                let (rewritten, mismatches) =
                    rewrite_dep_info_and_verify_env_collecting_mismatches(
                        &raw,
                        mapping,
                        client_env,
                        env_dep_mismatches_out.is_some(),
                    )
                    .map_err(MaterializeError::EnvDepMismatch)?;
                if let Some(out_vec) = env_dep_mismatches_out.as_deref_mut() {
                    out_vec.extend(mismatches);
                }
                StagedContent::Real {
                    data: std::borrow::Cow::Owned(rewritten),
                    is_executable: output.is_executable,
                }
            } else {
                if !is_pipelined && !cas_pinned_digests.contains(output.digest.as_str()) {
                    *staged_digest_uses.entry(output.digest.as_str()).or_insert(0) += 1;
                }
                StagedContent::StagedFile {
                    path: staged_path.as_path(),
                    is_executable: output.is_executable,
                }
            }
        } else {
            return Err(MaterializeError::NotFound(output.digest.clone()));
        };
        staged.push(StagedOutput {
            rel_path,
            content,
            digest: &output.digest,
            size_bytes: output.size_bytes,
            kind,
        });
    }

    if result.embeds_canonical_out_path && reject_canonical_out_path_leak {
        return Err(MaterializeError::CanonicalOutPathLeak);
    }
    if result.embeds_canonical_src_path && reject_canonical_src_path_leak {
        return Err(MaterializeError::CanonicalSrcPathLeak);
    }

    let _taint_lock = if let (Some(taint), Some(pm)) = (shadow_taint_record, pipelined_emitted) {
        let lock_key = crate::client::hydrate::shadow_taint_lock_key(
            taint,
            &mapping.emit_root.join(&pm.rel_path),
        );
        let lock_path = dag_store
            .shadow_taint_lock_path(&lock_key)
            .map_err(MaterializeError::Other)?;
        Some(
            crate::client::shadow::ShadowFileLock::acquire(&lock_path)
                .map_err(MaterializeError::Other)?,
        )
    } else {
        None
    };

    let skip_tainted_rlib_rmeta_overwrite =
        if let (Some(_taint), Some(pm)) = (shadow_taint_record, pipelined_emitted) {
            let pm_path = mapping.emit_root.join(&pm.rel_path);
            match crate::client::cache::inspect_dep_file_uncached(&pm_path) {
                Ok(cur) => cur.digest != pm.digest && !dag_store.is_shadow_tainted(&cur.digest),
                Err(_) => false,
            }
        } else {
            false
        };

    if let Some(taint) = shadow_taint_record
        && !skip_tainted_rlib_rmeta_overwrite
    {
        for entry in &staged {
            if matches!(entry.kind, ArtifactKind::Rlib | ArtifactKind::Rmeta)
                && let Err(err) = dag_store.record_shadow_taint(entry.digest, taint)
            {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote shadow taint"
                );
            }
        }
    }

    let mut active_entries: Vec<(usize, PathBuf)> = Vec::with_capacity(staged.len());
    let mut seen_dests: HashSet<PathBuf> = HashSet::with_capacity(staged.len());
    let mut has_duplicate_dest = false;
    let mut parallel_eligible_count: usize = 0;

    for (idx, entry) in staged.iter().enumerate() {
        if skip_tainted_rlib_rmeta_overwrite
            && matches!(entry.kind, ArtifactKind::Rlib | ArtifactKind::Rmeta)
        {
            continue;
        }
        if let Some(pm) = pipelined_emitted
            && entry.rel_path == pm.rel_path
            && entry.digest == pm.digest
        {
            continue;
        }
        if matches!(
            entry.content,
            StagedContent::Omitted | StagedContent::AlreadyOnDisk
        ) {
            continue;
        }
        let dest = mapping.emit_root.join(&entry.rel_path);
        if !seen_dests.insert(lexical_normalize(&dest)) {
            has_duplicate_dest = true;
        }
        let is_parallel_eligible = match &entry.content {
            StagedContent::Real { .. } => true,
            StagedContent::StagedFile { .. } => cas_pinned_digests.contains(entry.digest),
            StagedContent::Stub(_)
            | StagedContent::ExecStub(_)
            | StagedContent::Omitted
            | StagedContent::AlreadyOnDisk => false,
        };
        if is_parallel_eligible {
            parallel_eligible_count += 1;
        }
        active_entries.push((idx, dest));
    }

    let mut materialized_outputs: Vec<MaterializedOutputInfo> = Vec::with_capacity(staged.len());
    if parallel_eligible_count < PARALLEL_MATERIALIZE_MIN_ENTRIES || has_duplicate_dest {
        for (idx, dest) in active_entries {
            let entry = &staged[idx];
            match &entry.content {
                StagedContent::Omitted | StagedContent::AlreadyOnDisk => {}
                StagedContent::Stub(meta) => {
                    write_stub_atomic(&dest, meta).map_err(MaterializeError::Other)?;
                }
                StagedContent::ExecStub(meta) => {
                    materialize_exec_stub_entry(&dest, meta, exec_stub_target)?;
                }
                StagedContent::Real {
                    data,
                    is_executable,
                } => {
                    let dest_parent = dest.parent().ok_or_else(|| {
                        anyhow::anyhow!("output path {} has no parent", dest.display())
                    })?;
                    fs::create_dir_all(dest_parent)
                        .map_err(|e| MaterializeError::Other(e.into()))?;
                    materialized_outputs.push(materialize_real_entry(
                        data,
                        &dest,
                        entry.digest,
                        entry.size_bytes,
                        *is_executable,
                    )?);
                }
                StagedContent::StagedFile {
                    path,
                    is_executable,
                } => {
                    let dest_parent = dest.parent().ok_or_else(|| {
                        anyhow::anyhow!("output path {} has no parent", dest.display())
                    })?;
                    fs::create_dir_all(dest_parent)
                        .map_err(|e| MaterializeError::Other(e.into()))?;
                    let info = if cas_pinned_digests.contains(entry.digest) {
                        materialize_cas_pinned_staged_entry(
                            path,
                            &dest,
                            entry.digest,
                            entry.size_bytes,
                            *is_executable,
                        )?
                    } else {
                        materialize_non_pinned_staged_entry(
                            path,
                            &dest,
                            entry.digest,
                            entry.size_bytes,
                            *is_executable,
                            &mut staged_digest_uses,
                        )?
                    };
                    materialized_outputs.push(info);
                }
            }
        }
    } else {
        let mut seen_parents: HashSet<PathBuf> = HashSet::new();
        for (idx, dest) in &active_entries {
            if matches!(
                staged[*idx].content,
                StagedContent::Real { .. } | StagedContent::StagedFile { .. }
            ) {
                let dest_parent = dest.parent().ok_or_else(|| {
                    anyhow::anyhow!("output path {} has no parent", dest.display())
                })?;
                if seen_parents.insert(dest_parent.to_path_buf()) {
                    fs::create_dir_all(dest_parent)
                        .map_err(|e| MaterializeError::Other(e.into()))?;
                }
            }
        }

        let slots: Vec<std::sync::Mutex<Option<Result<MaterializedOutputInfo, MaterializeError>>>> =
            (0..staged.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect();
        let mut parallel_jobs: Vec<(usize, PathBuf)> = Vec::with_capacity(parallel_eligible_count);

        for (idx, dest) in active_entries {
            let entry = &staged[idx];
            match &entry.content {
                StagedContent::Omitted | StagedContent::AlreadyOnDisk => {}
                StagedContent::Stub(meta) => {
                    write_stub_atomic(&dest, meta).map_err(MaterializeError::Other)?;
                }
                StagedContent::ExecStub(meta) => {
                    materialize_exec_stub_entry(&dest, meta, exec_stub_target)?;
                }
                StagedContent::StagedFile {
                    path,
                    is_executable,
                } if !cas_pinned_digests.contains(entry.digest) => {
                    let info = materialize_non_pinned_staged_entry(
                        path,
                        &dest,
                        entry.digest,
                        entry.size_bytes,
                        *is_executable,
                        &mut staged_digest_uses,
                    )?;
                    *slots[idx].lock().expect("materialization slot mutex poisoned") =
                        Some(Ok(info));
                }
                StagedContent::Real { .. } | StagedContent::StagedFile { .. } => {
                    parallel_jobs.push((idx, dest));
                }
            }
        }

        let worker_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, PARALLEL_MATERIALIZE_MAX_WORKERS)
            .min(parallel_jobs.len());
        let next = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);

        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| loop {
                    if abort.load(Ordering::Acquire) {
                        break;
                    }
                    let pos = next.fetch_add(1, Ordering::Relaxed);
                    if pos >= parallel_jobs.len() {
                        break;
                    }
                    let (idx, ref dest) = parallel_jobs[pos];
                    let entry = &staged[idx];
                    let res = match &entry.content {
                        StagedContent::Real {
                            data,
                            is_executable,
                        } => materialize_real_entry(
                            data,
                            dest,
                            entry.digest,
                            entry.size_bytes,
                            *is_executable,
                        ),
                        StagedContent::StagedFile {
                            path,
                            is_executable,
                        } => materialize_cas_pinned_staged_entry(
                            path,
                            dest,
                            entry.digest,
                            entry.size_bytes,
                            *is_executable,
                        ),
                        _ => unreachable!("only Real and cas_pinned StagedFile enter parallel_jobs"),
                    };
                    if res.is_err() {
                        abort.store(true, Ordering::Release);
                    }
                    *slots[idx].lock().expect("materialization slot mutex poisoned") = Some(res);
                });
            }
        });

        for slot in slots {
            match slot
                .into_inner()
                .expect("materialization slot mutex poisoned")
            {
                None => {}
                Some(Err(err)) => return Err(err),
                Some(Ok(info)) => materialized_outputs.push(info),
            }
        }
    }

    // Best-effort DAG recording before returning stdout/stderr to Cargo.
    let pair_key = |path: &Path| -> Option<(Option<PathBuf>, std::ffi::OsString)> {
        let stem = path.file_stem()?;
        path.file_name().and_then(|f| f.to_str())?;
        Some((path.parent().map(Path::to_path_buf), stem.to_os_string()))
    };
    let mut rmeta_by_stem: HashMap<(Option<PathBuf>, std::ffi::OsString), RmetaPair> =
        HashMap::new();
    let mut rlib_by_stem: HashMap<(Option<PathBuf>, std::ffi::OsString), RlibPair> = HashMap::new();
    if !skip_tainted_rlib_rmeta_overwrite {
        for entry in &staged {
            let Some(key) = pair_key(&entry.rel_path) else {
                continue;
            };
            let Some(filename) = entry.rel_path.file_name().and_then(|f| f.to_str()) else {
                continue;
            };
            match entry.kind {
                ArtifactKind::Rmeta => {
                    rmeta_by_stem.insert(
                        key,
                        RmetaPair {
                            filename: filename.to_string(),
                            digest: entry.digest.to_string(),
                        },
                    );
                }
                ArtifactKind::Rlib => {
                    rlib_by_stem.insert(
                        key,
                        RlibPair {
                            filename: filename.to_string(),
                            digest: entry.digest.to_string(),
                        },
                    );
                }
                _ => {}
            }
        }
    }
    for entry in &staged {
        if skip_tainted_rlib_rmeta_overwrite
            && matches!(entry.kind, ArtifactKind::Rlib | ArtifactKind::Rmeta)
        {
            continue;
        }
        let is_pipelined_match = pipelined_emitted
            .is_some_and(|pm| entry.rel_path == pm.rel_path && entry.digest == pm.digest);
        if matches!(entry.kind, ArtifactKind::Rmeta | ArtifactKind::Rlib) {
            let key = pair_key(&entry.rel_path);
            let rmeta_pair = if entry.kind == ArtifactKind::Rlib {
                key.as_ref().and_then(|k| rmeta_by_stem.get(k).cloned())
            } else {
                None
            };
            let rlib_pair = if entry.kind == ArtifactKind::Rmeta {
                key.as_ref().and_then(|k| rlib_by_stem.get(k).cloned())
            } else {
                None
            };
            if is_pipelined_match && rlib_pair.is_none() {
                continue;
            }
            if let Err(err) = dag_store.record_bundle(
                entry.digest,
                &DagBundle {
                    v: DAG_BUNDLE_VERSION,
                    deps: direct_dep_entries.to_vec(),
                    native_libs: dag_native_libs.to_vec(),
                    rmeta_pair,
                    rlib_pair,
                    linked_glibc: None,
                },
            ) {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote DAG bundle"
                );
            }
        } else if is_pipelined_match {
            continue;
        } else if is_proc_macro_crate && entry.kind.is_host_dylib() {
            let linked_glibc = if entry.kind == ArtifactKind::So {
                result.linked_glibc.map(|g| (g.major, g.minor))
            } else {
                None
            };
            if let Err(err) = dag_store.record_bundle(
                entry.digest,
                &DagBundle {
                    v: DAG_BUNDLE_VERSION,
                    deps: Vec::new(),
                    native_libs: Vec::new(),
                    rmeta_pair: None,
                    rlib_pair: None,
                    linked_glibc,
                },
            ) {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote proc-macro DAG bundle"
                );
            }
        }
    }
    if let Some(recipe) = host_build_recipe {
        for entry in &staged {
            if skip_tainted_rlib_rmeta_overwrite
                && matches!(entry.kind, ArtifactKind::Rlib | ArtifactKind::Rmeta)
            {
                continue;
            }
            if matches!(
                entry.kind,
                ArtifactKind::Rlib | ArtifactKind::Rmeta | ArtifactKind::Dylib | ArtifactKind::Dll
            ) && let Err(err) = dag_store.record_build_recipe(entry.digest, recipe)
            {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote host BuildRecipe"
                );
            }
        }
    }
    drop(_taint_lock);

    let mut stderr = rewrite_stderr(&result.stderr, mapping);
    if stream_stdio
        && let Some(pm) = pipelined_emitted
    {
        stderr = strip_emitted_metadata_json_line(&stderr, &pm.rewritten_artifact_path);
    }
    Ok((
        WrapOutput {
            exit_code: result.exit_code,
            stdout: result.stdout.clone(),
            stderr,
        },
        materialized_outputs,
    ))
}

const DIRECT_DOWNLOAD_STAGE_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_remote_success(
    cas_client: &CasServiceClient<CoordinatorChannel>,
    result: &ActionResult,
    inline_blobs: &[InlineBlob],
    mapping: &PathMapping,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    omit_stub_eligible: bool,
    is_proc_macro_crate: bool,
    reject_manifest_path_env_dep: bool,
    reject_canonical_src_path_leak: bool,
    reject_canonical_out_path_leak: bool,
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
) -> Result<WrapOutput, MaterializeError> {
    if inline_blobs.len() > crate::proto::MAX_INLINE_OUTPUT_BLOBS {
        return Err(MaterializeError::Other(anyhow::anyhow!(
            "inline_blobs count {} exceeds MAX_INLINE_OUTPUT_BLOBS ({})",
            inline_blobs.len(),
            crate::proto::MAX_INLINE_OUTPUT_BLOBS
        )));
    }
    let mut preloaded: HashMap<String, Vec<u8>> = decode_inline_blobs_bounded(
        inline_blobs.to_vec(),
        crate::proto::MAX_INLINE_OUTPUT_BLOBS,
        crate::proto::MAX_INLINE_OUTPUT_FILE_BYTES,
        MAX_INLINE_OUTPUT_TOTAL_BYTES,
    )
    .map_err(MaterializeError::Other)?
    .into_iter()
    .collect();

    let mut requested: HashSet<&str> = HashSet::new();
    let mut missing_remote_digests: Vec<String> = Vec::new();
    for output in &result.outputs {
        if omit_stub_eligible && is_stub_eligible_output(&output.rel_path) {
            continue;
        }
        if preloaded.contains_key(&output.digest) {
            continue;
        }
        if requested.insert(output.digest.as_str()) {
            missing_remote_digests.push(output.digest.clone());
        }
    }

    let mut presigned_urls: HashMap<String, String> = HashMap::new();
    if !missing_remote_digests.is_empty() {
        for chunk in missing_remote_digests.chunks(MAX_PRESIGNED_RPC_ITEMS) {
            let mut client = cas_client.clone();
            match client
                .get_presigned_download_urls(GetPresignedDownloadUrlsRequest {
                    digests: chunk.to_vec(),
                })
                .await
            {
                Ok(resp) => {
                    for entry in resp.into_inner().urls {
                        if !requested.contains(entry.digest.as_str()) {
                            continue;
                        }
                        if let Err(err) =
                            crate::client::daemon::validate_presigned_download_url(&entry.url)
                        {
                            tracing::debug!(
                                digest = %entry.digest,
                                error = %err,
                                "ignoring invalid presigned download URL"
                            );
                            continue;
                        }
                        presigned_urls.insert(entry.digest, entry.url);
                    }
                }
                Err(status) if status.code() == Code::Unimplemented => {
                    tracing::debug!(
                        "GetPresignedDownloadUrls unimplemented; falling back to gRPC CAS"
                    );
                    break;
                }
                Err(status) => {
                    tracing::debug!(
                        code = ?status.code(),
                        message = %status.message(),
                        "GetPresignedDownloadUrls failed; falling back to gRPC CAS"
                    );
                    break;
                }
            }
        }
    }

    let mut output_blobs: HashMap<String, Vec<u8>> = HashMap::new();
    let mut staged_output_files: HashMap<String, PathBuf> = HashMap::new();
    let mut seen_sizes: HashMap<String, u64> = HashMap::new();
    let mut staging_dir: Option<tempfile::TempDir> = None;
    let mut http_client: Option<reqwest::Client> = None;

    for output in &result.outputs {
        if omit_stub_eligible && is_stub_eligible_output(&output.rel_path) {
            continue;
        }
        if let Some(&existing_size) = seen_sizes.get(&output.digest) {
            if existing_size != output.size_bytes {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "duplicate output digest {} size mismatch: cached {} vs {}",
                    output.digest,
                    existing_size,
                    output.size_bytes
                )));
            }
            continue;
        }
        if let Some(inlined) = preloaded.remove(&output.digest) {
            if inlined.len() as u64 != output.size_bytes {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "inline output digest {} size mismatch: expected {}, got {}",
                    output.digest,
                    output.size_bytes,
                    inlined.len()
                )));
            }
            seen_sizes.insert(output.digest.clone(), output.size_bytes);
            output_blobs.insert(output.digest.clone(), inlined);
            continue;
        }

        let presigned_url: Option<&str> = presigned_urls.get(&output.digest).map(String::as_str);
        let use_staged =
            presigned_url.is_some() || output.size_bytes > DIRECT_DOWNLOAD_STAGE_THRESHOLD_BYTES;

        if use_staged {
            let stage_dir_path = match staging_dir.as_ref() {
                Some(dir) => dir.path(),
                None => {
                    fs::create_dir_all(&mapping.emit_root)
                        .map_err(|e| MaterializeError::Other(e.into()))?;
                    let dir = tempfile::Builder::new()
                        .prefix(".mr-direct-stage-")
                        .tempdir_in(&mapping.emit_root)
                        .map_err(|e| MaterializeError::Other(e.into()))?;
                    staging_dir.insert(dir).path()
                }
            };

            let mut staged_path: Option<PathBuf> = None;
            if let Some(url) = presigned_url {
                let http = http_client
                    .get_or_insert_with(crate::client::daemon::build_presigned_http_client);
                match crate::client::daemon::download_verified_blob_from_presigned_url_to_staging(
                    http,
                    url,
                    &output.digest,
                    output.size_bytes,
                    stage_dir_path,
                    None,
                )
                .await
                {
                    Ok(path) => {
                        staged_path = Some(path);
                    }
                    Err(err) => {
                        tracing::debug!(
                            digest = %output.digest,
                            error = %err,
                            "presigned download failed; falling back to gRPC CAS"
                        );
                    }
                }
            }

            let staged_path = match staged_path {
                Some(path) => path,
                None => {
                    crate::client::daemon::download_verified_blob_to_file_with_options(
                        cas_client,
                        &output.digest,
                        output.size_bytes,
                        stage_dir_path,
                        None,
                        None,
                        None,
                        0,
                    )
                    .await
                    .map_err(|err| match err {
                        crate::client::daemon::OutputDownloadError::NotFound(d) => {
                            MaterializeError::NotFound(d)
                        }
                        crate::client::daemon::OutputDownloadError::Transport(s) => {
                            MaterializeError::Other(s.into())
                        }
                        crate::client::daemon::OutputDownloadError::Other(e) => {
                            MaterializeError::Other(e)
                        }
                    })?
                }
            };

            seen_sizes.insert(output.digest.clone(), output.size_bytes);
            staged_output_files.insert(output.digest.clone(), staged_path);
        } else {
            let data =
                download_verified_blob(cas_client, &output.digest, output.size_bytes).await?;
            seen_sizes.insert(output.digest.clone(), output.size_bytes);
            output_blobs.insert(output.digest.clone(), data);
        }
    }

    let out = materialize_remote_outputs(
        result,
        &output_blobs,
        &staged_output_files,
        mapping,
        client_env,
        dag_store,
        direct_dep_entries,
        None,
        false,
        omit_stub_eligible,
        is_proc_macro_crate,
        reject_manifest_path_env_dep,
        reject_canonical_src_path_leak,
        reject_canonical_out_path_leak,
        dag_native_libs,
        host_build_recipe,
        shadow_taint_record,
    );
    drop(staging_dir);
    out
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PipelinedLearnedHints {
    pub manifest_env_key: Option<&'static str>,
    pub canonical_src_path_leak: bool,
    pub canonical_out_path_leak: bool,
    /// Sorted, deduplicated env keys that hit `EnvDepMismatch` after pipelined `.rmeta`
    /// had already been emitted (kept SVH-consistent remote `.rlib` for this build;
    /// recorded in daemon `learned_env` so subsequent builds forward or defer pipelining).
    pub env_dep_mismatch_keys: Vec<String>,
}

pub(crate) enum FinalizeRemoteOutcome {
    Completed {
        output: WrapOutput,
        pipelined_learned_hints: PipelinedLearnedHints,
        materialized_outputs: Vec<MaterializedOutputInfo>,
        fast_rmeta_mismatch: bool,
    },
    RetryWithoutTreeBundles,
    Fallback {
        missing_native_libs: Vec<String>,
        missing_env_keys: Vec<String>,
        manifest_env_key: Option<&'static str>,
        disable_shardable_fallback: bool,
        canonical_src_path_leak: bool,
        canonical_out_path_leak: bool,
        reason: Option<String>,
        user_notice: Option<String>,
    },
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_finalize_remote(
    remote_res: anyhow::Result<RemoteDaemonOutcome>,
    mapping: &PathMapping,
    manifest_dir: Option<&Path>,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    dag_native_libs: &[NativeLibSpec],
    pipelined_emitted: Option<&EmittedPipelinedMetadata>,
    stream_stdio: bool,
    emit_stubs: bool,
    exec_stub_target: Option<ExecStubTarget<'_>>,
    is_proc_macro_crate: bool,
    is_test_crate: bool,
    reject_manifest_path_env_dep: bool,
    reject_canonical_src_path_leak: bool,
    reject_canonical_out_path_leak: bool,
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
    has_shadow_tainted_inputs: bool,
    shadow_so_to_macos: &HashMap<String, String>,
    shadow_worker_host: Option<&str>,
    mut trace: Option<&mut TraceSession>,
) -> FinalizeRemoteOutcome {
    let mut fallback_missing_env_keys = Vec::new();
    let mut fallback_disable_shardable = false;
    let fallback_reason: Option<String>;
    match remote_res {
        Ok(RemoteDaemonOutcome::Completed {
            result,
            output_blobs,
            staged_output_files,
            cas_pinned_digests,
            uds_claim_guard,
            from_action_cache,
            was_sharded,
            cas_retained,
            stats,
            disk_skipped_rel_paths,
            fast_rmeta_mismatch,
        }) => {
            if let Some(t) = trace.as_deref_mut() {
                t.merge_remote_stats(&stats);
                t.set_cgu_sharded(was_sharded);
                t.set_from_action_cache(from_action_cache);
            }
            if result.exit_code == 0 {
                let pipelined_already_emitted = pipelined_emitted.is_some();
                let effective_reject_manifest =
                    reject_manifest_path_env_dep && !pipelined_already_emitted;
                let effective_reject_src_leak =
                    reject_canonical_src_path_leak && !pipelined_already_emitted;
                let effective_reject_out_leak =
                    reject_canonical_out_path_leak && !pipelined_already_emitted;
                let effective_exec_stub = if cas_retained { exec_stub_target } else { None };
                let mut env_dep_mismatches: Vec<EnvDepMismatch> = Vec::new();
                let mat_res = materialize_remote_outputs_with_cas_pins_inner(
                    &result,
                    &output_blobs,
                    &staged_output_files,
                    &cas_pinned_digests,
                    &disk_skipped_rel_paths,
                    mapping,
                    client_env,
                    dag_store,
                    direct_dep_entries,
                    pipelined_emitted,
                    stream_stdio,
                    emit_stubs,
                    effective_exec_stub,
                    is_proc_macro_crate,
                    effective_reject_manifest,
                    effective_reject_src_leak,
                    effective_reject_out_leak,
                    dag_native_libs,
                    host_build_recipe,
                    shadow_taint_record,
                    if pipelined_already_emitted {
                        Some(&mut env_dep_mismatches)
                    } else {
                        None
                    },
                );
                let pipelined_learned_hints = if mat_res.is_ok() && pipelined_already_emitted {
                    let manifest_env_key = if reject_manifest_path_env_dep {
                        result.outputs.iter().find_map(|output| {
                            if !output.rel_path.ends_with(".d") {
                                return None;
                            }
                            if let Some(raw) = output_blobs.get(&output.digest) {
                                find_manifest_path_env_dep(raw)
                            } else if let Some(staged_path) =
                                staged_output_files.get(&output.digest)
                            {
                                fs::read(staged_path)
                                    .ok()
                                    .and_then(|raw| find_manifest_path_env_dep(&raw))
                            } else {
                                None
                            }
                        })
                    } else {
                        None
                    };
                    let mut env_dep_mismatch_keys: Vec<String> =
                        env_dep_mismatches.into_iter().map(|m| m.key).collect();
                    env_dep_mismatch_keys.sort();
                    env_dep_mismatch_keys.dedup();
                    let hints = PipelinedLearnedHints {
                        manifest_env_key,
                        canonical_src_path_leak: reject_canonical_src_path_leak
                            && result.embeds_canonical_src_path,
                        canonical_out_path_leak: reject_canonical_out_path_leak
                            && result.embeds_canonical_out_path,
                        env_dep_mismatch_keys,
                    };
                    if hints.manifest_env_key.is_some()
                        || hints.canonical_src_path_leak
                        || hints.canonical_out_path_leak
                        || !hints.env_dep_mismatch_keys.is_empty()
                    {
                        tracing::warn!(
                            manifest_env_key = ?hints.manifest_env_key,
                            canonical_src_path_leak = hints.canonical_src_path_leak,
                            canonical_out_path_leak = hints.canonical_out_path_leak,
                            env_dep_mismatch_keys = ?hints.env_dep_mismatch_keys,
                            "pipelined .rmeta was already emitted; keeping SVH-consistent remote .rlib and recording learned env keys for subsequent builds"
                        );
                    }
                    hints
                } else {
                    PipelinedLearnedHints::default()
                };
                drop(uds_claim_guard);
                match mat_res {
                    Ok((out, materialized_outputs)) => {
                        if let Some(t) = trace {
                            let outcome = if from_action_cache {
                                "remote_hit"
                            } else if was_sharded {
                                "sharded"
                            } else {
                                "remote_miss"
                            };
                            t.set_outcome(outcome, None);
                        }
                        return FinalizeRemoteOutcome::Completed {
                            output: out,
                            pipelined_learned_hints,
                            materialized_outputs,
                            fast_rmeta_mismatch: fast_rmeta_mismatch
                                && pipelined_emitted.is_some(),
                        };
                    }
                    Err(MaterializeError::EnvDepMismatch(mismatch)) => {
                        tracing::warn!(
                            key = %mismatch.key,
                            "remote output failed # env-dep verification; falling back locally"
                        );
                        if mismatch.expected_local != mismatch.observed_remote
                            && crate::client::env::get_env_for_platform(client_env, &mismatch.key)
                                .is_some()
                        {
                            fallback_missing_env_keys = vec![mismatch.key.clone()];
                        }
                        let reason = "materialize_env_dep_mismatch".to_string();
                        if let Some(t) = trace {
                            t.set_fallback(reason.clone());
                        }
                        fallback_reason = Some(reason);
                    }
                    Err(MaterializeError::ManifestEnvDep(key)) => {
                        let reason = if is_test_crate {
                            format!("test_manifest_env_dep:{key}")
                        } else {
                            format!("manifest_env_dep:{key}")
                        };
                        tracing::warn!(
                            key,
                            is_test_crate,
                            "remote output depends on compile-time manifest path env var; falling back"
                        );
                        if let Some(t) = trace {
                            t.set_fallback(reason.clone());
                        }
                        return FinalizeRemoteOutcome::Fallback {
                            missing_native_libs: Vec::new(),
                            missing_env_keys: Vec::new(),
                            manifest_env_key: Some(key),
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: false,
                            canonical_out_path_leak: false,
                            reason: Some(reason),
                            user_notice: None,
                        };
                    }
                    Err(MaterializeError::CanonicalOutPathLeak) => {
                        let reason = "out_dir_path_baked_in_output".to_string();
                        tracing::warn!(
                            "remote output embeds canonical OUT_DIR path; falling back locally"
                        );
                        if let Some(t) = trace {
                            t.set_fallback(reason.clone());
                        }
                        return FinalizeRemoteOutcome::Fallback {
                            missing_native_libs: Vec::new(),
                            missing_env_keys: Vec::new(),
                            manifest_env_key: None,
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: false,
                            canonical_out_path_leak: true,
                            reason: Some(reason),
                            user_notice: None,
                        };
                    }
                    Err(MaterializeError::CanonicalSrcPathLeak) => {
                        let reason = "src_dir_path_baked_in_output".to_string();
                        tracing::warn!(
                            "remote output embeds canonical source path; falling back"
                        );
                        if let Some(t) = trace {
                            t.set_fallback(reason.clone());
                        }
                        return FinalizeRemoteOutcome::Fallback {
                            missing_native_libs: Vec::new(),
                            missing_env_keys: Vec::new(),
                            manifest_env_key: None,
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: true,
                            canonical_out_path_leak: false,
                            reason: Some(reason),
                            user_notice: None,
                        };
                    }
                    Err(MaterializeError::NotFound(digest)) => {
                        tracing::warn!(
                            %digest,
                            "remote output missing from daemon payload; falling back locally"
                        );
                        let reason = "materialize_blob_not_found".to_string();
                        if let Some(t) = trace {
                            t.set_fallback(reason.clone());
                        }
                        fallback_reason = Some(reason);
                    }
                    Err(MaterializeError::Other(err)) => {
                        tracing::warn!(
                            error = %err,
                            "failed to materialize remote outputs; falling back locally"
                        );
                        let reason = "materialize_failed".to_string();
                        if let Some(t) = trace {
                            t.set_fallback(reason.clone());
                        }
                        fallback_reason = Some(reason);
                    }
                }
            } else {
                drop(uds_claim_guard);
                if crate::coordinator::admin_events::is_rust_oom_completion(
                    result.exit_code,
                    &result.stderr,
                ) {
                    tracing::warn!(
                        exit_code = result.exit_code,
                        "remote worker exceeded memory limit; falling back to local rustc"
                    );
                    if let Some(t) = trace {
                        t.set_fallback("worker_oom".to_string());
                    }
                    return FinalizeRemoteOutcome::Fallback {
                        missing_native_libs: Vec::new(),
                        missing_env_keys: Vec::new(),
                        manifest_env_key: None,
                        disable_shardable_fallback: true,
                        canonical_src_path_leak: false,
                        canonical_out_path_leak: false,
                        reason: Some("worker_oom".to_string()),
                        user_notice: Some(
                            "remote worker ran out of memory; falling back to local rustc"
                                .to_string(),
                        ),
                    };
                }
                let mut stderr = rewrite_stderr(&result.stderr, mapping);
                if should_fallback_on_compile_error(&stderr, manifest_dir, cwd, client_env) {
                    tracing::debug!(
                        exit_code = result.exit_code,
                        "remote compile error matched local fallback heuristic; falling back"
                    );
                    fallback_missing_env_keys =
                        extract_missing_compile_env_keys(&stderr, client_env);
                    let reason = "compile_error_local_fallback".to_string();
                    if let Some(t) = trace {
                        t.set_fallback(reason.clone());
                    }
                    fallback_reason = Some(reason);
                } else if (!shadow_so_to_macos.is_empty() || has_shadow_tainted_inputs)
                    && stderr_indicates_crate_svh_mismatch(&stderr)
                {
                    tracing::debug!(
                        exit_code = result.exit_code,
                        "remote shadow-tainted compile failed with crate SVH mismatch; falling back locally"
                    );
                    fallback_disable_shardable = true;
                    let reason = "shadow_svh_mismatch_local_fallback".to_string();
                    if let Some(t) = trace {
                        t.set_fallback(reason.clone());
                    }
                    fallback_reason = Some(reason);
                } else {
                    if stream_stdio
                        && let Some(pm) = pipelined_emitted
                    {
                        stderr = strip_emitted_metadata_json_line(
                            &stderr,
                            &pm.rewritten_artifact_path,
                        );
                    }
                    if let Some(t) = trace {
                        let outcome = if from_action_cache {
                            "remote_hit"
                        } else if was_sharded {
                            "sharded"
                        } else {
                            "remote_miss"
                        };
                        t.set_outcome(outcome, None);
                        if !stderr.is_empty() {
                            t.set_telemetry_stderr(stderr.clone());
                        }
                    }
                    return FinalizeRemoteOutcome::Completed {
                        output: WrapOutput {
                            exit_code: result.exit_code,
                            stdout: result.stdout,
                            stderr,
                        },
                        pipelined_learned_hints: PipelinedLearnedHints::default(),
                        materialized_outputs: Vec::new(),
                        fast_rmeta_mismatch: false,
                    };
                }
            }
        }
        Ok(RemoteDaemonOutcome::Fallback {
            reason,
            retry_without_tree_bundles,
            missing_native_libs,
            stats,
            user_notice,
            disable_shardable_fallback,
        }) => {
            tracing::debug!(
                %reason,
                retry_without_tree_bundles,
                ?missing_native_libs,
                "daemon remote execution advised local fallback"
            );
            if let Some(t) = trace {
                t.merge_remote_stats(&stats);
                t.set_fallback(reason.clone());
            }
            if retry_without_tree_bundles {
                return FinalizeRemoteOutcome::RetryWithoutTreeBundles;
            }
            return FinalizeRemoteOutcome::Fallback {
                missing_native_libs,
                missing_env_keys: Vec::new(),
                manifest_env_key: None,
                disable_shardable_fallback,
                canonical_src_path_leak: false,
                canonical_out_path_leak: false,
                reason: Some(reason),
                user_notice,
            };
        }
        Ok(RemoteDaemonOutcome::MissingStubs {
            missing_stubs,
            stats,
        }) => {
            let mut evicted_shadow = false;
            for (digest, _) in &missing_stubs {
                if let Some(macos_digest) = shadow_so_to_macos.get(digest) {
                    evicted_shadow = true;
                    if let Some(worker_host) = shadow_worker_host {
                        let _ = dag_store.remove_shadow_mapping(macos_digest, worker_host);
                    }
                }
            }
            if evicted_shadow {
                if let Some(t) = trace {
                    t.merge_remote_stats(&stats);
                    t.set_fallback("shadow_proc_macro_cas_evicted");
                }
                return FinalizeRemoteOutcome::Fallback {
                    missing_native_libs: Vec::new(),
                    missing_env_keys: Vec::new(),
                    manifest_env_key: None,
                    disable_shardable_fallback: false,
                    canonical_src_path_leak: false,
                    canonical_out_path_leak: false,
                    reason: Some("shadow_proc_macro_cas_evicted".to_string()),
                    user_notice: None,
                };
            }
            if let Some(t) = trace {
                t.merge_remote_stats(&stats);
                t.set_outcome("error", Some("missing_stubs".to_string()));
            }
            return FinalizeRemoteOutcome::Completed {
                output: missing_stub_wrap_output(&missing_stubs, dag_store, stream_stdio),
                pipelined_learned_hints: PipelinedLearnedHints::default(),
                materialized_outputs: Vec::new(),
                fast_rmeta_mismatch: false,
            };
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "daemon ExecuteRemote failed; falling back to local rustc"
            );
            let reason = format!("daemon_execute_remote_error: {err}");
            if let Some(t) = trace {
                t.set_fallback(reason.clone());
            }
            fallback_reason = Some(reason);
        }
    }
    FinalizeRemoteOutcome::Fallback {
        missing_native_libs: Vec::new(),
        missing_env_keys: fallback_missing_env_keys,
        manifest_env_key: None,
        disable_shardable_fallback: fallback_disable_shardable,
        canonical_src_path_leak: false,
        canonical_out_path_leak: false,
        reason: fallback_reason,
        user_notice: None,
    }
}

/// Returns validated workspace-relative directory (`""` for workspace root, `"testing"` for
/// `<cwd>/testing`) when `manifest_dir` is present, `input_rs_is_relative == true`, and
/// `client_src_root` is under `cwd` with safe UTF-8 segments (rejecting `=`, `\`, any
/// ASCII control char `c.is_ascii_control()`, `..`, or `"__shardc__"`), AND the resulting
/// `/__shardc__/ws[/<rel>]` path passes `crate::coordinator::validate::validate_canonical_ws_manifest_dir`.
pub(crate) fn workspace_relative_subdir(
    manifest_dir: Option<&Path>,
    input_rs_is_relative: bool,
    client_src_root: &Path,
    cwd: &Path,
) -> Option<String> {
    if manifest_dir.is_none() || !input_rs_is_relative {
        return None;
    }
    let src_norm = lexical_normalize(client_src_root);
    let cwd_norm = lexical_normalize(cwd);
    let rel = src_norm.strip_prefix(&cwd_norm).ok()?;
    let mut components = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                let s = seg.to_str()?;
                if s.contains(['=', '\\'])
                    || s.chars().any(|c| c.is_ascii_control())
                    || s.contains("__shardc__")
                {
                    return None;
                }
                components.push(s);
            }
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    let rel_str = components.join("/");
    let ws_dest = if rel_str.is_empty() {
        crate::action_key::CANONICAL_WS_DIR.to_string()
    } else {
        format!("{}/{rel_str}", crate::action_key::CANONICAL_WS_DIR)
    };
    if crate::coordinator::validate::validate_canonical_ws_manifest_dir(&ws_dest).is_err() {
        return None;
    }
    Some(rel_str)
}

pub(crate) fn canonical_manifest_dir_for_ws_rel(ws_rel: Option<&str>) -> Option<String> {
    match ws_rel {
        Some("") => Some(crate::action_key::CANONICAL_WS_DIR.to_string()),
        Some(rel) => Some(format!("{}/{rel}", crate::action_key::CANONICAL_WS_DIR)),
        None => None,
    }
}

/// Computes the deterministic, cross-user-cacheable `--remap-path-prefix` args to prepend
/// BEFORE user `--remap-path-prefix` flags on every remote compile:
/// - `use_ws_layout == true`: `["--remap-path-prefix", "/__shardc__/ws="]`
/// - else if `manifest_dir.is_some() && input_rs_is_relative`:
///   `["--remap-path-prefix", "/__shardc__/src=<rel>"]` (where `<rel>` is from
///   `workspace_relative_subdir`, falling back to `""` if outside `cwd` or unsafe)
/// - else if `manifest_dir.is_some() && is_workspace_crate` (absolute local path dep, e.g. trybuild):
///   `["--remap-path-prefix", "/__shardc__/src="]`
/// - else if `manifest_dir.is_some() && !is_workspace_crate` (crates.io / git registry dep):
///   `["--remap-path-prefix", "/__shardc__/src=<sanitized_dir_name>"]`
///   (using `lexical_normalize(mdir).file_name()`, falling back to `"crate"` if empty or containing
///   `=`, `/`, `\`, control chars, or `"__shardc__"`)
/// - else (`manifest_dir.is_none()`, raw non-Cargo `rustc`):
///   `["--remap-path-prefix", "/__shardc__/src="]`
///
/// Plus, whenever `has_canonical_out_dir == true`:
/// - `["--remap-path-prefix", "/__shardc__/out=out"]`.
pub(crate) fn portable_canonical_remap_args(
    manifest_dir: Option<&Path>,
    input_rs_is_relative: bool,
    is_workspace_crate: bool,
    client_src_root: &Path,
    cwd: &Path,
    use_ws_layout: bool,
    has_canonical_out_dir: bool,
) -> Vec<String> {
    let mut args = Vec::with_capacity(if has_canonical_out_dir { 4 } else { 2 });
    if use_ws_layout {
        args.push("--remap-path-prefix".to_string());
        args.push(format!("{CANONICAL_PREFIX}/ws="));
    } else if manifest_dir.is_some() && input_rs_is_relative {
        let rel = workspace_relative_subdir(
            manifest_dir,
            input_rs_is_relative,
            client_src_root,
            cwd,
        )
        .unwrap_or_default();
        args.push("--remap-path-prefix".to_string());
        args.push(format!("{CANONICAL_PREFIX}/src={rel}"));
    } else if manifest_dir.is_some() && is_workspace_crate {
        args.push("--remap-path-prefix".to_string());
        args.push(format!("{CANONICAL_PREFIX}/src="));
    } else if let Some(mdir) = manifest_dir {
        let mdir_norm = lexical_normalize(mdir);
        let sanitized = mdir_norm
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| {
                !s.is_empty()
                    && !s.contains(['=', '/', '\\'])
                    && !s.chars().any(|c| c.is_ascii_control())
                    && !s.contains("__shardc__")
            })
            .unwrap_or("crate");
        args.push("--remap-path-prefix".to_string());
        args.push(format!("{CANONICAL_PREFIX}/src={sanitized}"));
    } else {
        args.push("--remap-path-prefix".to_string());
        args.push(format!("{CANONICAL_PREFIX}/src="));
    }
    if has_canonical_out_dir {
        args.push("--remap-path-prefix".to_string());
        args.push(format!("{CANONICAL_PREFIX}/out=out"));
    }
    args
}

pub(crate) fn append_emit_dir_remap_arg(
    remap_args: &mut Vec<String>,
    emit_remap_target: Option<&str>,
) {
    if let Some(target) = emit_remap_target {
        remap_args.push("--remap-path-prefix".to_string());
        remap_args.push(format!("{CANONICAL_PREFIX}/emit={target}"));
    }
}

fn is_split_debuginfo_codegen_kv(val: &str) -> bool {
    let key = match val.split_once('=') {
        Some((k, _)) => k,
        None => val,
    };
    key.replace('_', "-") == "split-debuginfo"
}

pub(crate) fn ensure_split_debuginfo_mode(args: &mut Vec<String>, mode: &str) {
    let mut cleaned = Vec::with_capacity(args.len() + 2);
    let mut i = 0;
    let mut dashdash_pos: Option<usize> = None;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            dashdash_pos = Some(cleaned.len());
            cleaned.extend(args[i..].iter().cloned());
            break;
        }
        if (arg == "-C" || arg == "--codegen")
            && let Some(val) = args.get(i + 1)
            && is_split_debuginfo_codegen_kv(val)
        {
            i += 2;
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--codegen=")
            .or_else(|| arg.strip_prefix("-C"))
            && !val.is_empty()
            && is_split_debuginfo_codegen_kv(val)
        {
            i += 1;
            continue;
        }
        cleaned.push(args[i].clone());
        i += 1;
    }
    let insert_at = dashdash_pos.unwrap_or(cleaned.len());
    cleaned.splice(
        insert_at..insert_at,
        ["-C".to_string(), format!("split-debuginfo={mode}")],
    );
    *args = cleaned;
}

/// Builds remote `normalized_args` in the required index order:
/// 1. Rewrite `input_rs_arg_idx` to:
///    - If `ws_layout_rel == Some("")` and `input_rs_is_relative`: `rel_rs_canonical.to_string()`
///    - If `ws_layout_rel == Some(rel)` (non-empty) and `input_rs_is_relative`: `format!("{rel}/{rel_rs_canonical}")`
///    - If `ws_layout_rel == Some("")` and `!input_rs_is_relative`: `format!("{CANONICAL_PREFIX}/ws/{rel_rs_canonical}")`
///    - If `ws_layout_rel == Some(rel)` (non-empty) and `!input_rs_is_relative`: `format!("{CANONICAL_PREFIX}/ws/{rel}/{rel_rs_canonical}")`
///    - If `ws_layout_rel == None`: `format!("{CANONICAL_PREFIX}/src/{rel_rs_canonical}")`
/// 2. Prepend `remap_args` at index `0` (before user `--remap-path-prefix` flags).
/// 3. Splice `extra_dep_args` before `--` (or at `0`).
/// 4. When `forced_split_debuginfo` is `Some(mode)`, strip any `split-debuginfo` codegen
///    flags before `--` and insert `-C split-debuginfo=<mode>` immediately before `--` (or at end).
#[allow(clippy::too_many_arguments)]
pub(crate) fn finalize_remote_normalized_args(
    mut normalized_args: Vec<String>,
    input_rs_arg_idx: usize,
    rel_rs_canonical: &str,
    ws_layout_rel: Option<&str>,
    input_rs_is_relative: bool,
    remap_args: &[String],
    extra_dep_args: &[String],
    forced_split_debuginfo: Option<&'static str>,
) -> Vec<String> {
    normalized_args[input_rs_arg_idx] = match (ws_layout_rel, input_rs_is_relative) {
        (Some(""), true) => rel_rs_canonical.to_string(),
        (Some(rel), true) => format!("{rel}/{rel_rs_canonical}"),
        (Some(""), false) => format!("{CANONICAL_PREFIX}/ws/{rel_rs_canonical}"),
        (Some(rel), false) => format!("{CANONICAL_PREFIX}/ws/{rel}/{rel_rs_canonical}"),
        (None, _) => format!("{CANONICAL_PREFIX}/src/{rel_rs_canonical}"),
    };
    if !remap_args.is_empty() {
        normalized_args.splice(0..0, remap_args.iter().cloned());
    }
    if !extra_dep_args.is_empty() {
        let insert_at = normalized_args
            .iter()
            .position(|a| a == "--")
            .unwrap_or(0);
        normalized_args.splice(insert_at..insert_at, extra_dep_args.iter().cloned());
    }
    if let Some(mode) = forced_split_debuginfo {
        ensure_split_debuginfo_mode(&mut normalized_args, mode);
    }
    normalized_args
}

pub(crate) enum RemoteExecuteOutcome {
    Completed(WrapOutput),
    MissingStubs(Vec<(String, PathBuf)>),
    Fallback {
        disable_shardable_fallback: bool,
        reason: Option<String>,
    },
}

pub(crate) struct DirectManifestEnvCtx<'a> {
    pub(crate) real_manifest_mount_eligible: bool,
    pub(crate) real_manifest_mount_any_crate_eligible: bool,
    pub(crate) real_out_dir_mount_eligible: bool,
    pub(crate) proactive_manifest_env_key: Option<&'static str>,
    pub(crate) out_dir_env: Option<&'a Path>,
    pub(crate) input_rs_abs: &'a Path,
    pub(crate) direct_extern_crates: &'a [&'a str],
    pub(crate) base_normalized_args: &'a [String],
    pub(crate) input_rs_arg_idx: usize,
    pub(crate) rel_rs_canonical: &'a str,
    pub(crate) extra_dep_args: &'a [String],
    pub(crate) input_rs_is_relative: bool,
    pub(crate) is_workspace_crate: bool,
    pub(crate) has_user_src_remap: bool,
    pub(crate) forced_split_debuginfo: Option<&'static str>,
    pub(crate) clippy_env_options: Option<ClippyEnvOptions<'a>>,
    pub(crate) ws_manifest: Option<&'a WorkspaceRootManifest>,
    pub(crate) ws_extra_files: &'a [WorkspaceExtraFile],
    pub(crate) git_checkout_ws_layout: Option<(&'a Path, &'a str)>,
    pub(crate) transparent_thinlto_eligible_args: bool,
    pub(crate) stripped_linker_plugin_lto: bool,
    pub(crate) emit_remap_target: Option<&'a str>,
}

/// Returns `Some(real_ws_root_string)` iff `wm.host_path.parent()` is a valid strict
/// ancestor of `real_manifest_dir` (passing `validate_real_ws_manifest_root` against
/// optional `real_out_dir`). Returns `None` conservatively if `real_out_dir` is `Some(p)`
/// whose normalized path is non-UTF-8.
pub(crate) fn eligible_real_ws_manifest_root(
    wm: &WorkspaceRootManifest,
    manifest_dir: &Path,
    cwd: &Path,
    real_out_dir: Option<&Path>,
) -> Option<String> {
    let ws_root_dir = wm.host_path.parent()?;
    let ws_root_norm = lexical_normalize(ws_root_dir);
    let ws_root_str = ws_root_norm.to_str()?;

    let cwd_norm = lexical_normalize(cwd);
    let mdir_norm = lexical_normalize(&cwd_norm.join(manifest_dir));
    let mdir_str = mdir_norm.to_str()?;

    let out_dir_norm = real_out_dir.map(|p| lexical_normalize(&cwd_norm.join(p)));
    let out_dir_str = match out_dir_norm.as_ref() {
        Some(p) => Some(p.to_str()?),
        None => None,
    };

    crate::coordinator::validate::validate_real_ws_manifest_root(
        ws_root_str,
        mdir_str,
        out_dir_str,
    )
    .ok()?;
    Some(ws_root_str.to_string())
}

/// Attaches or strips `ws_manifest/Cargo.toml` and `real_ws_manifest_root` when
/// `preserve_manifest_env_paths` is active, keeping `blob_paths` and `source_bytes` in sync.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_preserved_real_ws_manifest(
    input_manifest: &mut Vec<InputFile>,
    source_bytes: &mut u64,
    real_ws_manifest_root: &mut String,
    blob_paths: &mut HashMap<String, PathBuf>,
    ws_manifest_host_path: &mut Option<PathBuf>,
    ws_manifest_bytes_len: &mut Option<u64>,
    cached_ws_manifest: &mut Option<Option<WorkspaceRootManifest>>,
    has_real_ws_manifest_worker: bool,
    is_workspace_crate: bool,
    has_user_src_remap: bool,
    manifest_dir: Option<&Path>,
    cwd: &Path,
    out_dir_env: Option<&Path>,
    preserve_out_dir_env_path: bool,
    max_source_bytes: u64,
    trace: Option<&mut TraceSession>,
) {
    let had_ws_manifest = input_manifest
        .iter()
        .any(|f| f.canonical_path == crate::action_key::WS_MANIFEST_CANONICAL_PATH);
    if has_real_ws_manifest_worker
        && is_workspace_crate
        && !has_user_src_remap
        && let Some(mdir) = manifest_dir
        && let Some(wm) = cached_ws_manifest
            .get_or_insert_with(|| discover_workspace_root_manifest(mdir, cwd, max_source_bytes))
            .as_ref()
        && let Some(real_ws_root) = eligible_real_ws_manifest_root(
            wm,
            mdir,
            cwd,
            preserve_out_dir_env_path.then_some(out_dir_env).flatten(),
        )
        && (had_ws_manifest || source_bytes.saturating_add(wm.bytes.len() as u64) <= max_source_bytes)
    {
        blob_paths.insert(wm.digest.clone(), wm.host_path.clone());
        attach_ws_manifest_entry(input_manifest, wm);
        if !had_ws_manifest {
            *source_bytes = source_bytes.saturating_add(wm.bytes.len() as u64);
        }
        *ws_manifest_bytes_len = Some(wm.bytes.len() as u64);
        if let Some(t) = trace {
            t.set_input_files(input_manifest.len() as u32);
        }
        *real_ws_manifest_root = real_ws_root;
        *ws_manifest_host_path = None;
    } else {
        if had_ws_manifest {
            remove_ws_manifest_entry(input_manifest);
            *source_bytes = source_bytes.saturating_sub(ws_manifest_bytes_len.take().unwrap_or(0));
            if let Some(t) = trace {
                t.set_input_files(input_manifest.len() as u32);
            }
        }
        real_ws_manifest_root.clear();
        *ws_manifest_host_path = None;
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_direct_layout_and_env(
    req: &mut ExecuteRequest,
    mapping: &mut PathMapping,
    config: &Config,
    manifest_env_ctx: &DirectManifestEnvCtx<'_>,
    manifest_dir: Option<&Path>,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    preserve_manifest_env_paths: bool,
    preserve_out_dir_env_path: bool,
    has_workspace_layout_worker: bool,
    has_ws_manifest_worker: bool,
    has_ws_extra_files_worker: bool,
    has_real_ws_manifest_worker: bool,
) {
    let (ws_rel, effective_ws_root) = if preserve_manifest_env_paths
        || !has_workspace_layout_worker
        || manifest_env_ctx.has_user_src_remap
    {
        (None, cwd)
    } else if manifest_env_ctx.is_workspace_crate {
        (
            workspace_relative_subdir(
                manifest_dir,
                manifest_env_ctx.input_rs_is_relative,
                &mapping.src_root,
                cwd,
            ),
            cwd,
        )
    } else if has_ws_extra_files_worker
        && let Some((checkout_root, rel)) = manifest_env_ctx.git_checkout_ws_layout
    {
        (Some(rel.to_string()), checkout_root)
    } else {
        (None, cwd)
    };
    let canon_mdir = canonical_manifest_dir_for_ws_rel(ws_rel.as_deref());
    req.normalized_env = collect_normalized_env_with_clippy_options(
        client_env,
        manifest_dir,
        manifest_env_ctx.out_dir_env,
        &config.client.forward_env,
        &EnvDiscoveryOptions {
            input_rs: Some(manifest_env_ctx.input_rs_abs),
            direct_extern_crates: manifest_env_ctx.direct_extern_crates,
            learned_keys: &[],
            auto_discovery: config.client.auto_env_discovery,
            preserve_manifest_env_paths,
            preserve_out_dir_env_path,
            canonical_manifest_dir: canon_mdir.as_deref(),
            ..Default::default()
        },
        manifest_env_ctx.clippy_env_options,
    )
    .env_vars;
    let mut remap_args = portable_canonical_remap_args(
        manifest_dir,
        manifest_env_ctx.input_rs_is_relative,
        manifest_env_ctx.is_workspace_crate,
        &mapping.src_root,
        cwd,
        ws_rel.is_some(),
        manifest_env_ctx.out_dir_env.is_some() && !preserve_out_dir_env_path,
    );
    append_emit_dir_remap_arg(&mut remap_args, manifest_env_ctx.emit_remap_target);
    req.normalized_args = finalize_remote_normalized_args(
        manifest_env_ctx.base_normalized_args.to_vec(),
        manifest_env_ctx.input_rs_arg_idx,
        manifest_env_ctx.rel_rs_canonical,
        ws_rel.as_deref(),
        manifest_env_ctx.input_rs_is_relative,
        &remap_args,
        manifest_env_ctx.extra_dep_args,
        manifest_env_ctx.forced_split_debuginfo,
    );
    let removed_ws_extra_bytes: u64 = manifest_env_ctx
        .ws_extra_files
        .iter()
        .filter(|f| {
            let canon = format!("{}{}", crate::action_key::WS_EXTRA_PREFIX, f.ws_rel_path);
            req.input_manifest
                .iter()
                .any(|entry| entry.canonical_path == canon)
        })
        .map(|f| f.bytes.len() as u64)
        .sum();
    if remove_ws_extra_entries(&mut req.input_manifest) {
        req.source_bytes = req.source_bytes.saturating_sub(removed_ws_extra_bytes);
    }
    let want_canonical_ws = !preserve_manifest_env_paths
        && has_ws_manifest_worker
        && ws_rel
            .as_deref()
            .is_some_and(crate::action_key::can_stage_ws_manifest_for_rel);
    let real_ws_root = if preserve_manifest_env_paths
        && has_real_ws_manifest_worker
        && manifest_env_ctx.is_workspace_crate
        && !manifest_env_ctx.has_user_src_remap
    {
        manifest_dir.and_then(|mdir| {
            manifest_env_ctx.ws_manifest.and_then(|wm| {
                eligible_real_ws_manifest_root(
                    wm,
                    mdir,
                    cwd,
                    preserve_out_dir_env_path
                        .then_some(manifest_env_ctx.out_dir_env)
                        .flatten(),
                )
            })
        })
    } else {
        None
    };
    let had_ws_manifest = crate::action_key::request_has_ws_manifest(req);
    if let Some(wm) = manifest_env_ctx.ws_manifest
        && (want_canonical_ws || real_ws_root.is_some())
        && (had_ws_manifest
            || req.source_bytes.saturating_add(wm.bytes.len() as u64)
                <= config.client.max_source_bytes)
    {
        attach_ws_manifest_entry(&mut req.input_manifest, wm);
        if !had_ws_manifest {
            req.source_bytes = req.source_bytes.saturating_add(wm.bytes.len() as u64);
        }
        req.real_ws_manifest_root = real_ws_root.unwrap_or_default();
        mapping.ws_manifest_host_path = if want_canonical_ws {
            Some(wm.host_path.clone())
        } else {
            None
        };
    } else {
        if had_ws_manifest {
            remove_ws_manifest_entry(&mut req.input_manifest);
            if let Some(wm) = manifest_env_ctx.ws_manifest {
                req.source_bytes = req.source_bytes.saturating_sub(wm.bytes.len() as u64);
            }
        }
        req.real_ws_manifest_root.clear();
        mapping.ws_manifest_host_path = None;
    }
    if !preserve_manifest_env_paths
        && has_ws_extra_files_worker
        && ws_rel.as_deref().is_some_and(|r| !r.is_empty())
        && !manifest_env_ctx.ws_extra_files.is_empty()
    {
        let mut remaining_budget = config
            .client
            .max_source_bytes
            .saturating_sub(req.source_bytes);
        let mut fitting_count = 0usize;
        let mut added_bytes = 0u64;
        for f in manifest_env_ctx.ws_extra_files {
            let len = f.bytes.len() as u64;
            if len > remaining_budget {
                break;
            }
            remaining_budget -= len;
            added_bytes = added_bytes.saturating_add(len);
            fitting_count += 1;
        }
        if fitting_count > 0 {
            attach_ws_extra_entries(
                &mut req.input_manifest,
                &manifest_env_ctx.ws_extra_files[..fitting_count],
            );
            req.source_bytes = req.source_bytes.saturating_add(added_bytes);
        }
    }
    mapping.canonical_manifest_dir = canon_mdir;
    mapping.canonical_ws_root = ws_rel.map(|_| lexical_normalize(effective_ws_root));
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn try_remote_execute(
    config: &Config,
    mut req: ExecuteRequest,
    blobs: &mut HashMap<String, Vec<u8>>,
    stub_input_paths: &HashMap<String, PathBuf>,
    emit_stubs: bool,
    is_remote_link: bool,
    is_proc_macro_crate: bool,
    is_test_crate: bool,
    debuginfo_enabled: bool,
    manifest_env_ctx: &DirectManifestEnvCtx<'_>,
    external_search_dirs: &[PathBuf],
    external_framework_search_dirs: &[PathBuf],
    in_target_native_dirs: &[SearchDir],
    proactive_libs: &[ExternalLibRequest],
    needs_external_sysroot: bool,
    min_macos_version: Option<&str>,
    dag_native_libs: &[NativeLibSpec],
    mapping: &mut PathMapping,
    manifest_dir: Option<&Path>,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
    has_shadow_tainted_inputs: bool,
) -> anyhow::Result<RemoteExecuteOutcome> {
    let channel = connect_coordinator_channel(config, Duration::from_secs(5)).await?;

    let mut cas_client = CasServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut exec_client = ExecutionServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let in_target_native_paths: Vec<PathBuf> = in_target_native_dirs
        .iter()
        .map(|d| d.path.clone())
        .collect();
    let mut base_data: Option<Arc<BaseSysrootCacheData>> = None;
    let mut stub_cache = ElfStubCache::new();
    let mut effective_libs: Vec<ExternalLibRequest> = proactive_libs.to_vec();
    let mut current_sysroot_digests: Option<SysrootManifestDigests> = None;
    let mut selected_mode: Option<LinkMode> = None;

    let caps = if is_remote_link
        || manifest_env_ctx.real_manifest_mount_eligible
        || manifest_env_ctx.real_manifest_mount_any_crate_eligible
        || manifest_env_ctx.real_out_dir_mount_eligible
        || manifest_env_ctx.proactive_manifest_env_key.is_some()
        || (!manifest_env_ctx.has_user_src_remap
            && manifest_env_ctx.is_workspace_crate
            && manifest_env_ctx.input_rs_is_relative)
        || (!manifest_env_ctx.has_user_src_remap
            && manifest_env_ctx.git_checkout_ws_layout.is_some())
    {
        match tokio::time::timeout(
            Duration::from_secs(5),
            exec_client.get_cluster_status(GetClusterStatusRequest { host_triple: None }),
        )
        .await
        {
            Ok(Ok(resp)) => ClusterCapabilities::from_status(&resp.into_inner()),
            Ok(Err(err)) => {
                if is_remote_link {
                    tracing::debug!(
                        error = %err,
                        "GetClusterStatus failed for remote-link capability check; falling back"
                    );
                    return Ok(RemoteExecuteOutcome::Fallback {
                        disable_shardable_fallback: false,
                        reason: Some("direct_cluster_status_failed".to_string()),
                    });
                }
                tracing::debug!(
                    error = %err,
                    "GetClusterStatus failed for direct manifest-mount check; assuming unavailable"
                );
                ClusterCapabilities::default()
            }
            Err(_) => {
                if is_remote_link {
                    tracing::debug!(
                        "GetClusterStatus timed out for remote-link capability check; falling back"
                    );
                    return Ok(RemoteExecuteOutcome::Fallback {
                        disable_shardable_fallback: false,
                        reason: Some("direct_cluster_status_timeout".to_string()),
                    });
                }
                tracing::debug!(
                    "GetClusterStatus timed out for direct manifest-mount check; assuming unavailable"
                );
                ClusterCapabilities::default()
            }
        }
    } else {
        ClusterCapabilities::default()
    };

    if is_remote_link
        && crate::toolchain::is_darwin_target(&req.target_triple)
        && debuginfo_enabled
        && !caps.has_darwin_dsymutil_worker
    {
        return Ok(RemoteExecuteOutcome::Fallback {
            disable_shardable_fallback: false,
            reason: Some("darwin_debuginfo_local_link".to_string()),
        });
    }

    let can_mount_real_manifest =
        manifest_env_ctx.real_manifest_mount_eligible && caps.has_manifest_dir_mount_worker;
    let can_mount_real_manifest_any_crate =
        manifest_env_ctx.real_manifest_mount_any_crate_eligible
            && caps.has_manifest_dir_mount_worker;
    let can_mount_real_out_dir =
        manifest_env_ctx.real_out_dir_mount_eligible && caps.has_out_dir_mount_worker;
    let mut preserve_manifest_env_paths = false;
    let mut manifest_retry_done = false;
    let mut preserve_out_dir_env_path = false;
    let mut out_dir_retry_done = false;
    if let Some(key) = manifest_env_ctx.proactive_manifest_env_key {
        if can_mount_real_manifest {
            preserve_manifest_env_paths = true;
        } else if is_test_crate {
            return Ok(RemoteExecuteOutcome::Fallback {
                disable_shardable_fallback: true,
                reason: Some(format!("test_manifest_env_dep:{key}")),
            });
        }
    }
    apply_direct_layout_and_env(
        &mut req,
        mapping,
        config,
        manifest_env_ctx,
        manifest_dir,
        cwd,
        client_env,
        preserve_manifest_env_paths,
        preserve_out_dir_env_path,
        caps.has_workspace_layout_worker,
        caps.has_ws_manifest_worker,
        caps.has_ws_extra_files_worker,
        caps.has_real_ws_manifest_worker,
    );

    if is_remote_link {
        let requires_bundled_rust_lld =
            crate::action_key::args_have_linker_plugin_lto(&req.normalized_args)
                || manifest_env_ctx.stripped_linker_plugin_lto;
        base_data = if should_prepare_base_sysroot(
            is_proc_macro_crate,
            &req.target_triple,
            req.client_glibc,
            &caps,
            needs_external_sysroot,
            requires_bundled_rust_lld,
        ) {
            let target = req.target_triple.clone();
            tokio::task::spawn_blocking(move || build_client_base_sysroot_with_data(&target))
                .await
                .ok()
                .and_then(Result::ok)
                .map(Arc::new)
        } else {
            None
        };
        let initial_sysroot_bundle = if let Some(ref bd) = base_data {
            if needs_external_sysroot {
                match build_augmented_sysroot_direct(
                    bd,
                    external_search_dirs,
                    external_framework_search_dirs,
                    &in_target_native_paths,
                    &effective_libs,
                    !is_proc_macro_crate,
                    config.client.thin_target_max_external_static_bytes,
                    min_macos_version,
                    &mut stub_cache,
                )
                .await
                {
                    Ok(Ok(bundle)) => Some(bundle),
                    Ok(Err(err)) => {
                        tracing::debug!(
                            error = %err,
                            "direct proactive build_augmented_sysroot failed; falling back"
                        );
                        None
                    }
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            "direct proactive build_augmented_sysroot task failed; falling back"
                        );
                        None
                    }
                }
            } else if bd.bundle.metadata.flavor == SysrootFlavor::Darwin
                && min_macos_version.is_some()
            {
                match crate::client::sysroot::darwin::build_darwin_metadata_override(
                    bd,
                    min_macos_version,
                ) {
                    Ok((metadata, md, mb)) => {
                        let mut bundle = bd.bundle.clone();
                        bundle.metadata = metadata;
                        bundle.metadata_digest = Some(md);
                        bundle.metadata_bytes = Some(mb);
                        Some(bundle)
                    }
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            ?min_macos_version,
                            "direct Darwin metadata override failed; falling back"
                        );
                        None
                    }
                }
            } else {
                Some(bd.bundle.clone())
            }
        } else {
            None
        };
        let Some(selected) = select_remote_link_mode(
            is_proc_macro_crate,
            &req.target_triple,
            req.client_glibc,
            &caps,
            initial_sysroot_bundle.is_some(),
            needs_external_sysroot,
            requires_bundled_rust_lld,
        ) else {
            tracing::debug!(
                is_proc_macro = is_proc_macro_crate,
                needs_external_sysroot,
                ?caps,
                has_base_sysroot = initial_sysroot_bundle.is_some(),
                "cluster has no compatible remote link worker for target; falling back"
            );
            return Ok(RemoteExecuteOutcome::Fallback {
                disable_shardable_fallback: preserve_manifest_env_paths
                    || preserve_out_dir_env_path,
                reason: Some("no_compatible_link_worker".to_string()),
            });
        };
        selected_mode = Some(selected);
        req.link_mode = selected as i32;
        req.no_cache = should_set_no_cache_for_remote_link(
            true,
            is_proc_macro_crate,
            Some(selected),
            config.client.no_cache,
            config.client.cache_linked_binaries,
        );
        req.max_worker_glibc = if selected == LinkMode::WorkerNativeLibc {
            req.client_glibc
        } else {
            None
        };
        if selected == LinkMode::ClientVirtualSysroot {
            if !is_proc_macro_crate
                && (!crate::toolchain::is_darwin_target(&req.target_triple)
                    || !debuginfo_enabled)
                && manifest_env_ctx.emit_remap_target.is_none()
            {
                req.allow_cgu_sharding =
                    should_allow_cgu_sharding(config.client.cgu_sharding, false);
            }
            if let Some(bundle) = initial_sysroot_bundle {
                let digests = SysrootManifestDigests::from_bundle(&bundle);
                upsert_sysroot_manifest_entries(&mut req.input_manifest, &digests);
                insert_sysroot_bundle_blobs(blobs, bundle);
                current_sysroot_digests = Some(digests);
            }
            if !is_proc_macro_crate
                && !in_target_native_dirs.is_empty()
                && let Err(err) = append_in_target_native_so_stubs_sync(
                    &mut req.input_manifest,
                    blobs,
                    in_target_native_dirs,
                    &mut stub_cache,
                )
            {
                tracing::debug!(
                    error = %err,
                    "direct append_in_target_native_so_stubs_sync failed; falling back locally"
                );
                return Ok(RemoteExecuteOutcome::Fallback {
                    disable_shardable_fallback: preserve_manifest_env_paths
                        || preserve_out_dir_env_path,
                    reason: Some("in_target_native_stubs_failed".to_string()),
                });
            }
            req.thinlto_mode = crate::client::remote_link::select_request_thinlto_mode(
                config.client.transparent_thinlto,
                manifest_env_ctx.transparent_thinlto_eligible_args,
                manifest_env_ctx.stripped_linker_plugin_lto,
                matches!(
                    config.client.thinlto_scope,
                    crate::config::ThinLtoScope::FullLibs
                        | crate::config::ThinLtoScope::WorkspaceLibs
                        | crate::config::ThinLtoScope::Allowlist
                ),
                selected_mode,
                &req.target_triple,
                &req.llvm_version,
                Some(&caps),
            );
            if manifest_env_ctx.stripped_linker_plugin_lto
                && req.thinlto_mode == crate::proto::ThinLtoMode::Default as i32
            {
                return Ok(RemoteExecuteOutcome::Fallback {
                    disable_shardable_fallback: preserve_manifest_env_paths
                        || preserve_out_dir_env_path,
                    reason: Some("stripped_linker_plugin_lto_requires_dtlto_leader".to_string()),
                });
            }
        }
    }

    let mut reactive_retry_count: u8 = 0;
    let mut transparent_dtlto_retry_done = false;
    'reactive: loop {
        let reject_manifest_path_env_dep =
            !preserve_manifest_env_paths && (is_test_crate || can_mount_real_manifest);
        let action_key = compute_action_key(&req);
        if !req.no_cache {
            let secondary_action_key = crate::action_key::compute_sharded_action_key(&req);
            let bitcode_action_key = crate::action_key::compute_bitcode_sharded_action_key(&req);
            let resp = exec_client
                .get_action_result(GetActionResultRequest {
                    action_key,
                    secondary_action_key,
                    omit_output_blobs: emit_stubs,
                    session_id: String::new(),
                    max_worker_glibc: if req.link_mode == LinkMode::WorkerNativeLibc as i32 {
                        req.max_worker_glibc
                    } else {
                        None
                    },
                    bitcode_action_key,
                    is_linked_binary: crate::action_key::request_is_linked_binary(&req),
                })
                .await?
                .into_inner();
            if resp.hit
                && let Some(result) = resp.result
                && result.exit_code == 0
                && crate::client::daemon::linked_glibc_compatible_for_request(&req, &result)
            {
                match finalize_remote_success(
                    &cas_client,
                    &result,
                    &resp.inline_blobs,
                    mapping,
                    client_env,
                    dag_store,
                    direct_dep_entries,
                    emit_stubs,
                    is_proc_macro_crate,
                    reject_manifest_path_env_dep,
                    !preserve_manifest_env_paths,
                    !preserve_out_dir_env_path,
                    dag_native_libs,
                    host_build_recipe,
                    shadow_taint_record,
                )
                .await
                {
                    Ok(out) => return Ok(RemoteExecuteOutcome::Completed(out)),
                    Err(MaterializeError::NotFound(digest)) => {
                        tracing::warn!(
                            %digest,
                            "action cache output missing from CAS; falling through to Execute"
                        );
                    }
                    Err(MaterializeError::EnvDepMismatch(mismatch)) => {
                        tracing::warn!(
                            key = %mismatch.key,
                            "cached remote output failed # env-dep verification; falling back locally"
                        );
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: preserve_manifest_env_paths
                                || preserve_out_dir_env_path,
                            reason: Some("materialize_env_dep_mismatch".to_string()),
                        });
                    }
                    Err(MaterializeError::ManifestEnvDep(key)) => {
                        if can_mount_real_manifest
                            && !preserve_manifest_env_paths
                            && !manifest_retry_done
                            && !(preserve_out_dir_env_path
                                && real_manifest_and_out_dir_mounts_overlap(
                                    manifest_dir,
                                    manifest_env_ctx.out_dir_env,
                                ))
                        {
                            preserve_manifest_env_paths = true;
                            manifest_retry_done = true;
                            apply_direct_layout_and_env(
                                &mut req,
                                mapping,
                                config,
                                manifest_env_ctx,
                                manifest_dir,
                                cwd,
                                client_env,
                                true,
                                preserve_out_dir_env_path,
                                caps.has_workspace_layout_worker,
                                caps.has_ws_manifest_worker,
                                caps.has_ws_extra_files_worker,
                                caps.has_real_ws_manifest_worker,
                            );
                            continue 'reactive;
                        }
                        let reason = if is_test_crate {
                            format!("test_manifest_env_dep:{key}")
                        } else {
                            format!("manifest_env_dep:{key}")
                        };
                        tracing::warn!(
                            key,
                            is_test_crate,
                            "cached remote output depends on compile-time manifest path env var; falling back"
                        );
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: true,
                            reason: Some(reason),
                        });
                    }
                    Err(MaterializeError::CanonicalOutPathLeak) => {
                        if can_mount_real_out_dir
                            && !preserve_out_dir_env_path
                            && !out_dir_retry_done
                            && !(preserve_manifest_env_paths
                                && real_manifest_and_out_dir_mounts_overlap(
                                    manifest_dir,
                                    manifest_env_ctx.out_dir_env,
                                ))
                        {
                            preserve_out_dir_env_path = true;
                            out_dir_retry_done = true;
                            apply_direct_layout_and_env(
                                &mut req,
                                mapping,
                                config,
                                manifest_env_ctx,
                                manifest_dir,
                                cwd,
                                client_env,
                                preserve_manifest_env_paths,
                                true,
                                caps.has_workspace_layout_worker,
                                caps.has_ws_manifest_worker,
                                caps.has_ws_extra_files_worker,
                                caps.has_real_ws_manifest_worker,
                            );
                            continue 'reactive;
                        }
                        tracing::warn!(
                            "cached remote output embeds canonical OUT_DIR path; falling back locally"
                        );
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: true,
                            reason: Some("out_dir_path_baked_in_output".to_string()),
                        });
                    }
                    Err(MaterializeError::CanonicalSrcPathLeak) => {
                        if can_mount_real_manifest_any_crate
                            && !preserve_manifest_env_paths
                            && !manifest_retry_done
                            && !(preserve_out_dir_env_path
                                && real_manifest_and_out_dir_mounts_overlap(
                                    manifest_dir,
                                    manifest_env_ctx.out_dir_env,
                                ))
                        {
                            preserve_manifest_env_paths = true;
                            manifest_retry_done = true;
                            apply_direct_layout_and_env(
                                &mut req,
                                mapping,
                                config,
                                manifest_env_ctx,
                                manifest_dir,
                                cwd,
                                client_env,
                                true,
                                preserve_out_dir_env_path,
                                caps.has_workspace_layout_worker,
                                caps.has_ws_manifest_worker,
                                caps.has_ws_extra_files_worker,
                                caps.has_real_ws_manifest_worker,
                            );
                            continue 'reactive;
                        }
                        tracing::warn!(
                            "cached remote output embeds canonical source path; falling back locally"
                        );
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: true,
                            reason: Some("src_dir_path_baked_in_output".to_string()),
                        });
                    }
                    Err(MaterializeError::Other(err)) => return Err(err),
                }
            }
        }

        if crate::action_key::request_has_ws_manifest(&req)
            && let Some(wm) = manifest_env_ctx.ws_manifest
        {
            blobs.insert(wm.digest.clone(), wm.bytes.clone());
        }
        if crate::action_key::request_has_ws_extra_files(&req) {
            for f in manifest_env_ctx.ws_extra_files {
                let canon = format!("{}{}", crate::action_key::WS_EXTRA_PREFIX, f.ws_rel_path);
                if req
                    .input_manifest
                    .iter()
                    .any(|entry| entry.canonical_path == canon)
                {
                    blobs.insert(f.digest.clone(), f.bytes.clone());
                }
            }
        }

        let mut all_digests: Vec<String> = Vec::with_capacity(blobs.len() + stub_input_paths.len());
        let mut seen_digests: HashSet<&str> =
            HashSet::with_capacity(blobs.len() + stub_input_paths.len());
        for d in blobs.keys() {
            if seen_digests.insert(d.as_str()) {
                all_digests.push(d.clone());
            }
        }
        for d in stub_input_paths.keys() {
            if seen_digests.insert(d.as_str()) {
                all_digests.push(d.clone());
            }
        }
        if !all_digests.is_empty() {
            let missing = cas_client
                .find_missing_blobs(FindMissingBlobsRequest {
                    digests: all_digests,
                    crates_io_hints: req.crates_io_hints.clone(),
                    session_id: String::new(),
                })
                .await?
                .into_inner()
                .missing_digests;
            let missing_stubs = find_missing_stubs_direct(&missing, blobs, stub_input_paths);
            if !missing_stubs.is_empty() {
                return Ok(RemoteExecuteOutcome::MissingStubs(missing_stubs));
            }
            upload_missing_blobs(&mut cas_client, blobs, &missing).await?;
        }

        for attempt in 0..2 {
            let mut stream = exec_client.execute(req.clone()).await?.into_inner();
            let mut retry_missing: Option<Vec<String>> = None;

            while let Some(ev) = stream.message().await? {
                match ev.event {
                    Some(execute_event::Event::InstallingToolchain(inst)) => {
                        tracing::info!(
                            rustc_release = %inst.rustc_release,
                            target = %inst.target_triple,
                            "coordinator is installing toolchain on cluster; waiting"
                        );
                        if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
                            if !inst.target_triple.is_empty()
                                && inst.target_triple != req.host_triple
                            {
                                eprintln!(
                                    "shardc: installing rustc {} ({}) on cluster...",
                                    inst.rustc_release, inst.target_triple
                                );
                            } else {
                                eprintln!(
                                    "shardc: installing rustc {} on cluster...",
                                    inst.rustc_release
                                );
                            }
                        }
                    }
                    Some(execute_event::Event::AcceptedJobId(_)) => {}
                    Some(execute_event::Event::PipelinedMetadata(_)) => {}
                    Some(execute_event::Event::MissingBlobs(missing)) => {
                        let missing_stubs =
                            find_missing_stubs_direct(&missing.digests, blobs, stub_input_paths);
                        if !missing_stubs.is_empty() {
                            return Ok(RemoteExecuteOutcome::MissingStubs(missing_stubs));
                        }
                        retry_missing = Some(missing.digests);
                        break;
                    }
                    Some(execute_event::Event::Completed(result)) => {
                        if result.exit_code == 0 {
                            if !crate::client::daemon::linked_glibc_compatible_for_request(
                                &req, &result,
                            ) {
                                tracing::warn!(
                                    "remote linked_glibc incompatible with client glibc; falling back locally"
                                );
                                return Ok(RemoteExecuteOutcome::Fallback {
                                    disable_shardable_fallback: preserve_manifest_env_paths
                                        || preserve_out_dir_env_path,
                                    reason: Some("linked_glibc_incompatible".to_string()),
                                });
                            }
                            match finalize_remote_success(
                                &cas_client,
                                &result,
                                &ev.inline_blobs,
                                mapping,
                                client_env,
                                dag_store,
                                direct_dep_entries,
                                emit_stubs,
                                is_proc_macro_crate,
                                reject_manifest_path_env_dep,
                                !preserve_manifest_env_paths,
                                !preserve_out_dir_env_path,
                                dag_native_libs,
                                host_build_recipe,
                                shadow_taint_record,
                            )
                            .await
                            {
                                Ok(out) => return Ok(RemoteExecuteOutcome::Completed(out)),
                                Err(MaterializeError::NotFound(digest)) => {
                                    tracing::warn!(
                                        %digest,
                                        "executed output missing from CAS; falling back locally"
                                    );
                                    return Ok(RemoteExecuteOutcome::Fallback {
                                        disable_shardable_fallback: preserve_manifest_env_paths
                                            || preserve_out_dir_env_path,
                                        reason: Some("materialize_blob_not_found".to_string()),
                                    });
                                }
                                Err(MaterializeError::EnvDepMismatch(mismatch)) => {
                                    tracing::warn!(
                                        key = %mismatch.key,
                                        "remote output failed # env-dep verification; falling back locally"
                                    );
                                    return Ok(RemoteExecuteOutcome::Fallback {
                                        disable_shardable_fallback: preserve_manifest_env_paths
                                            || preserve_out_dir_env_path,
                                        reason: Some("materialize_env_dep_mismatch".to_string()),
                                    });
                                }
                                Err(MaterializeError::ManifestEnvDep(key)) => {
                                    if can_mount_real_manifest
                                        && !preserve_manifest_env_paths
                                        && !manifest_retry_done
                                        && !(preserve_out_dir_env_path
                                            && real_manifest_and_out_dir_mounts_overlap(
                                                manifest_dir,
                                                manifest_env_ctx.out_dir_env,
                                            ))
                                    {
                                        preserve_manifest_env_paths = true;
                                        manifest_retry_done = true;
                                        apply_direct_layout_and_env(
                                            &mut req,
                                            mapping,
                                            config,
                                            manifest_env_ctx,
                                            manifest_dir,
                                            cwd,
                                            client_env,
                                            true,
                                            preserve_out_dir_env_path,
                                            caps.has_workspace_layout_worker,
                                            caps.has_ws_manifest_worker,
                                            caps.has_ws_extra_files_worker,
                                            caps.has_real_ws_manifest_worker,
                                        );
                                        continue 'reactive;
                                    }
                                    let reason = if is_test_crate {
                                        format!("test_manifest_env_dep:{key}")
                                    } else {
                                        format!("manifest_env_dep:{key}")
                                    };
                                    tracing::warn!(
                                        key,
                                        is_test_crate,
                                        "remote output depends on compile-time manifest path env var; falling back"
                                    );
                                    return Ok(RemoteExecuteOutcome::Fallback {
                                        disable_shardable_fallback: true,
                                        reason: Some(reason),
                                    });
                                }
                                Err(MaterializeError::CanonicalOutPathLeak) => {
                                    if can_mount_real_out_dir
                                        && !preserve_out_dir_env_path
                                        && !out_dir_retry_done
                                        && !(preserve_manifest_env_paths
                                            && real_manifest_and_out_dir_mounts_overlap(
                                                manifest_dir,
                                                manifest_env_ctx.out_dir_env,
                                            ))
                                    {
                                        preserve_out_dir_env_path = true;
                                        out_dir_retry_done = true;
                                        apply_direct_layout_and_env(
                                            &mut req,
                                            mapping,
                                            config,
                                            manifest_env_ctx,
                                            manifest_dir,
                                            cwd,
                                            client_env,
                                            preserve_manifest_env_paths,
                                            true,
                                            caps.has_workspace_layout_worker,
                                            caps.has_ws_manifest_worker,
                                            caps.has_ws_extra_files_worker,
                                            caps.has_real_ws_manifest_worker,
                                        );
                                        continue 'reactive;
                                    }
                                    tracing::warn!(
                                        "remote output embeds canonical OUT_DIR path; falling back locally"
                                    );
                                    return Ok(RemoteExecuteOutcome::Fallback {
                                        disable_shardable_fallback: true,
                                        reason: Some("out_dir_path_baked_in_output".to_string()),
                                    });
                                }
                                Err(MaterializeError::CanonicalSrcPathLeak) => {
                                    if can_mount_real_manifest_any_crate
                                        && !preserve_manifest_env_paths
                                        && !manifest_retry_done
                                        && !(preserve_out_dir_env_path
                                            && real_manifest_and_out_dir_mounts_overlap(
                                                manifest_dir,
                                                manifest_env_ctx.out_dir_env,
                                            ))
                                    {
                                        preserve_manifest_env_paths = true;
                                        manifest_retry_done = true;
                                        apply_direct_layout_and_env(
                                            &mut req,
                                            mapping,
                                            config,
                                            manifest_env_ctx,
                                            manifest_dir,
                                            cwd,
                                            client_env,
                                            true,
                                            preserve_out_dir_env_path,
                                            caps.has_workspace_layout_worker,
                                            caps.has_ws_manifest_worker,
                                            caps.has_ws_extra_files_worker,
                                            caps.has_real_ws_manifest_worker,
                                        );
                                        continue 'reactive;
                                    }
                                    tracing::warn!(
                                        "remote output embeds canonical source path; falling back locally"
                                    );
                                    return Ok(RemoteExecuteOutcome::Fallback {
                                        disable_shardable_fallback: true,
                                        reason: Some("src_dir_path_baked_in_output".to_string()),
                                    });
                                }
                                Err(MaterializeError::Other(err)) => return Err(err),
                            }
                        } else {
                            if crate::coordinator::admin_events::is_rust_oom_completion(
                                result.exit_code,
                                &result.stderr,
                            ) {
                                tracing::warn!(
                                    exit_code = result.exit_code,
                                    "remote worker exceeded memory limit during direct execution; falling back locally"
                                );
                                return Ok(RemoteExecuteOutcome::Fallback {
                                    disable_shardable_fallback: true,
                                    reason: Some("worker_oom".to_string()),
                                });
                            }
                            let stderr = rewrite_stderr(&result.stderr, mapping);
                            if should_fallback_on_compile_error(
                                &stderr,
                                manifest_dir,
                                cwd,
                                client_env,
                            ) {
                                tracing::debug!(
                                    exit_code = result.exit_code,
                                    "remote compile error matched local fallback heuristic; falling back"
                                );
                                return Ok(RemoteExecuteOutcome::Fallback {
                                    disable_shardable_fallback: preserve_manifest_env_paths
                                        || preserve_out_dir_env_path,
                                    reason: Some("compile_error_local_fallback".to_string()),
                                });
                            } else if has_shadow_tainted_inputs
                                && stderr_indicates_crate_svh_mismatch(&stderr)
                            {
                                tracing::debug!(
                                    exit_code = result.exit_code,
                                    "direct remote shadow-tainted compile failed with crate SVH mismatch; falling back locally"
                                );
                                return Ok(RemoteExecuteOutcome::Fallback {
                                    disable_shardable_fallback: true,
                                    reason: Some("shadow_svh_mismatch_local_fallback".to_string()),
                                });
                            }
                            return Ok(RemoteExecuteOutcome::Completed(WrapOutput {
                                exit_code: result.exit_code,
                                stdout: result.stdout,
                                stderr,
                            }));
                        }
                    }
                    Some(execute_event::Event::TryLocalReason(reason)) => {
                        tracing::warn!(%reason, "coordinator advised TryLocal");
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: preserve_manifest_env_paths
                                || preserve_out_dir_env_path,
                            reason: Some(reason),
                        });
                    }
                    Some(execute_event::Event::UnavailableReason(reason)) => {
                        if matches!(
                            req.thinlto_mode,
                            x if x == crate::proto::ThinLtoMode::TransparentDtlto as i32
                                || x == crate::proto::ThinLtoMode::ScopedRlibDtlto as i32
                        ) && !transparent_dtlto_retry_done
                            && !manifest_env_ctx.stripped_linker_plugin_lto
                            && reason.to_ascii_lowercase().contains("no eligible")
                        {
                            tracing::debug!(
                                %reason,
                                "transparent DTLTO had no eligible worker; retrying once with ThinLtoMode::Default"
                            );
                            req.thinlto_mode = crate::proto::ThinLtoMode::Default as i32;
                            transparent_dtlto_retry_done = true;
                            continue 'reactive;
                        }
                        tracing::warn!(%reason, "coordinator unavailable for job");
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: preserve_manifest_env_paths
                                || preserve_out_dir_env_path,
                            reason: Some(reason),
                        });
                    }
                    Some(execute_event::Event::LinkFallback(fb)) => {
                        if selected_mode == Some(LinkMode::ClientVirtualSysroot)
                            && !fb.missing_native_libs.is_empty()
                            && reactive_retry_count == 0
                            && let Some(ref bd) = base_data
                            && merge_reactive_lib_requests(
                                &mut effective_libs,
                                &fb.missing_native_libs,
                            )
                        {
                            match build_augmented_sysroot_direct(
                                bd,
                                external_search_dirs,
                                external_framework_search_dirs,
                                &in_target_native_paths,
                                &effective_libs,
                                !is_proc_macro_crate,
                                config.client.thin_target_max_external_static_bytes,
                                min_macos_version,
                                &mut stub_cache,
                            )
                            .await
                            {
                                Ok(Ok(new_bundle)) => {
                                    let new_digests =
                                        SysrootManifestDigests::from_bundle(&new_bundle);
                                    if current_sysroot_digests.as_ref() != Some(&new_digests) {
                                        upsert_sysroot_manifest_entries(
                                            &mut req.input_manifest,
                                            &new_digests,
                                        );
                                        if let Some(old_digests) = current_sysroot_digests.take() {
                                            for old_digest in std::iter::once(old_digests.primary)
                                                .chain(old_digests.metadata)
                                                .chain(old_digests.ext)
                                            {
                                                if !req
                                                    .input_manifest
                                                    .iter()
                                                    .any(|e| e.digest == old_digest)
                                                {
                                                    blobs.remove(&old_digest);
                                                }
                                            }
                                        }
                                        insert_sysroot_bundle_blobs(blobs, new_bundle);
                                        current_sysroot_digests = Some(new_digests);
                                        reactive_retry_count = 1;
                                        continue 'reactive;
                                    }
                                    tracing::debug!(
                                        missing_native_libs = ?fb.missing_native_libs,
                                        "direct reactive augmented sysroot digest unchanged; falling back locally"
                                    );
                                }
                                Ok(Err(err)) => {
                                    tracing::debug!(
                                        error = %err,
                                        missing_native_libs = ?fb.missing_native_libs,
                                        "direct reactive augmented sysroot build rejected; falling back locally"
                                    );
                                }
                                Err(err) => {
                                    tracing::debug!(
                                        error = %err,
                                        missing_native_libs = ?fb.missing_native_libs,
                                        "direct reactive augmented sysroot task failed; falling back locally"
                                    );
                                }
                            }
                        }
                        tracing::warn!(
                            reason = %fb.reason,
                            missing_native_libs = ?fb.missing_native_libs,
                            "remote link fallback"
                        );
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: preserve_manifest_env_paths
                                || preserve_out_dir_env_path,
                            reason: Some(fb.reason),
                        });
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

            return Ok(RemoteExecuteOutcome::Fallback {
                disable_shardable_fallback: preserve_manifest_env_paths
                    || preserve_out_dir_env_path,
                reason: Some("direct_remote_fallback".to_string()),
            });
        }

        return Ok(RemoteExecuteOutcome::Fallback {
            disable_shardable_fallback: preserve_manifest_env_paths
                || preserve_out_dir_env_path,
            reason: Some("direct_remote_fallback".to_string()),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::ReceiverStream;
    use tonic::transport::Endpoint;
    use tonic::transport::server::TcpIncoming;

    use crate::proto::cas_service_server::{CasService, CasServiceServer};
    use crate::proto::{
        BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
        ConfirmPresignedUploadsRequest, ConfirmPresignedUploadsResponse, FindMissingBlobsResponse,
        GetPresignedDownloadUrlsResponse, OutputFile, PresignedBlobUrl,
        ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse, RenewSessionLeaseRequest,
        RenewSessionLeaseResponse, RequestPresignedUploadUrlsRequest,
        RequestPresignedUploadUrlsResponse, UploadBlobResponse,
    };

    #[derive(Clone)]
    enum MockHttpRoute {
        Ok(Vec<u8>),
        Status(u16),
    }

    async fn spawn_mock_http_server(
        routes: HashMap<String, MockHttpRoute>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let routes = Arc::new(routes);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let routes = Arc::clone(&routes);
                tokio::spawn(async move {
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                req_buf.extend_from_slice(&tmp[..n]);
                                if req_buf.windows(4).any(|w| w == b"\r\n\r\n")
                                    || req_buf.len() > 16 * 1024
                                {
                                    break;
                                }
                            }
                        }
                    }
                    let req_line = String::from_utf8_lossy(&req_buf);
                    let raw_target = req_line
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let path = raw_target.split('?').next().unwrap_or(raw_target);
                    match routes.get(path) {
                        Some(MockHttpRoute::Ok(body)) => {
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream.write_all(body).await;
                            let _ = stream.shutdown().await;
                        }
                        Some(MockHttpRoute::Status(code)) => {
                            let header = format!(
                                "HTTP/1.1 {code} Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream.shutdown().await;
                        }
                        None => {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = stream.shutdown().await;
                        }
                    }
                });
            }
        });
        (base_url, task)
    }

    struct DirectMockCas {
        blobs: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
        presigned_urls: Arc<std::sync::Mutex<HashMap<String, String>>>,
        presigned_unimplemented: Arc<AtomicBool>,
        download_calls: Arc<AtomicUsize>,
    }

    #[tonic::async_trait]
    impl CasService for DirectMockCas {
        async fn find_missing_blobs(
            &self,
            _request: tonic::Request<FindMissingBlobsRequest>,
        ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        async fn upload_blob(
            &self,
            _request: tonic::Request<tonic::Streaming<BlobChunk>>,
        ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        type UploadBlobLiveStream = ReceiverStream<Result<crate::proto::UploadBlobLiveAck, tonic::Status>>;

        async fn upload_blob_live(
            &self,
            _request: tonic::Request<tonic::Streaming<BlobChunk>>,
        ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        type DownloadBlobStream = ReceiverStream<Result<BlobChunk, tonic::Status>>;

        async fn download_blob(
            &self,
            request: tonic::Request<DownloadBlobRequest>,
        ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
            self.download_calls.fetch_add(1, Ordering::SeqCst);
            let digest = request.into_inner().digest;
            let bytes = {
                let guard = self.blobs.lock().unwrap();
                guard.get(&digest).cloned()
            };
            let Some(bytes) = bytes else {
                return Err(tonic::Status::not_found(digest));
            };
            let chunks = encode_blob_chunks(&digest, &bytes)
                .map_err(|e| tonic::Status::internal(e.to_string()))?;
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            tokio::spawn(async move {
                for c in chunks {
                    let _ = tx.send(Ok(c)).await;
                }
            });
            Ok(tonic::Response::new(ReceiverStream::new(rx)))
        }

        async fn batch_upload_blobs(
            &self,
            _request: tonic::Request<tonic::Streaming<BlobChunk>>,
        ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        type BatchDownloadBlobsStream =
            ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;

        async fn batch_download_blobs(
            &self,
            _request: tonic::Request<BatchDownloadBlobsRequest>,
        ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        async fn renew_session_lease(
            &self,
            _request: tonic::Request<RenewSessionLeaseRequest>,
        ) -> Result<tonic::Response<RenewSessionLeaseResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        async fn release_session_lease(
            &self,
            _request: tonic::Request<ReleaseSessionLeaseRequest>,
        ) -> Result<tonic::Response<ReleaseSessionLeaseResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        async fn get_presigned_download_urls(
            &self,
            request: tonic::Request<GetPresignedDownloadUrlsRequest>,
        ) -> Result<tonic::Response<GetPresignedDownloadUrlsResponse>, tonic::Status> {
            if self.presigned_unimplemented.load(Ordering::SeqCst) {
                return Err(tonic::Status::unimplemented("presigned disabled"));
            }
            let urls_map = self.presigned_urls.lock().unwrap();
            let blobs_map = self.blobs.lock().unwrap();
            let mut urls = Vec::new();
            for digest in request.into_inner().digests {
                if let Some(url) = urls_map.get(&digest) {
                    let raw_size_bytes = blobs_map.get(&digest).map_or(0, |b| b.len() as u64);
                    urls.push(PresignedBlobUrl {
                        digest,
                        url: url.clone(),
                        raw_size_bytes,
                        expires_at_unix_secs: 0,
                    });
                }
            }
            Ok(tonic::Response::new(GetPresignedDownloadUrlsResponse { urls }))
        }

        async fn request_presigned_upload_urls(
            &self,
            _request: tonic::Request<RequestPresignedUploadUrlsRequest>,
        ) -> Result<tonic::Response<RequestPresignedUploadUrlsResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        async fn confirm_presigned_uploads(
            &self,
            _request: tonic::Request<ConfirmPresignedUploadsRequest>,
        ) -> Result<tonic::Response<ConfirmPresignedUploadsResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
    }

    fn assert_no_direct_stage_dirs(emit_root: &Path) {
        if !emit_root.exists() {
            return;
        }
        let leftovers: Vec<_> = fs::read_dir(emit_root)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(".mr-direct-stage-"))
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "expected zero .mr-direct-stage-* dirs in {}, found {:?}",
            emit_root.display(),
            leftovers
        );
    }

    fn make_action_result(outputs: Vec<OutputFile>) -> ActionResult {
        ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs,
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        }
    }

    fn describe_materialize_err(err: &MaterializeError) -> String {
        match err {
            MaterializeError::NotFound(d) => format!("NotFound({d})"),
            MaterializeError::EnvDepMismatch(e) => format!("EnvDepMismatch({})", e.key),
            MaterializeError::ManifestEnvDep(k) => format!("ManifestEnvDep({k})"),
            MaterializeError::CanonicalOutPathLeak => "CanonicalOutPathLeak".to_string(),
            MaterializeError::CanonicalSrcPathLeak => "CanonicalSrcPathLeak".to_string(),
            MaterializeError::Other(e) => format!("Other({e:#})"),
        }
    }

    fn unwrap_materialize(res: Result<WrapOutput, MaterializeError>) -> WrapOutput {
        match res {
            Ok(out) => out,
            Err(err) => panic!("unexpected MaterializeError: {}", describe_materialize_err(&err)),
        }
    }

    fn unwrap_materialize_err(res: Result<WrapOutput, MaterializeError>) -> MaterializeError {
        match res {
            Ok(out) => panic!("expected MaterializeError, got Ok(exit={})", out.exit_code),
            Err(err) => err,
        }
    }

    #[tokio::test]
    async fn finalize_remote_success_streams_presigned_download_and_falls_back_to_grpc() {
        let dir = tempfile::tempdir().unwrap();
        let src_root = dir.path().join("src");
        fs::create_dir_all(&src_root).unwrap();
        let dag_store = DagStore::new(dir.path().join("dag"));
        let env = HashMap::new();

        // Prepare payloads for all sub-cases.
        let ok_bin = b"#!/bin/sh\necho hello-presigned\n".to_vec();
        let ok_bin_digest = blake3::hash(&ok_bin).to_hex().to_string();
        let ok_bin_zstd = zstd::encode_all(ok_bin.as_slice(), 0).unwrap();

        let fallback_bytes = b"fallback-grpc-rlib-payload".to_vec();
        let fallback_digest = blake3::hash(&fallback_bytes).to_hex().to_string();

        let large_len = DIRECT_DOWNLOAD_STAGE_THRESHOLD_BYTES as usize + 4096;
        let large_bytes: Vec<u8> = (0..large_len).map(|i| (i % 251) as u8).collect();
        let large_digest = blake3::hash(&large_bytes).to_hex().to_string();

        let dup_bytes = b"duplicate-staged-payload".to_vec();
        let dup_digest = blake3::hash(&dup_bytes).to_hex().to_string();
        let dup_zstd = zstd::encode_all(dup_bytes.as_slice(), 0).unwrap();

        let env_dep_rlib = b"staged-rlib-for-env-dep".to_vec();
        let env_dep_rlib_digest = blake3::hash(&env_dep_rlib).to_hex().to_string();
        let env_dep_rlib_zstd = zstd::encode_all(env_dep_rlib.as_slice(), 0).unwrap();

        let env_dep_d =
            b"/__shardc__/emit/libenvdep.rlib: /__shardc__/src/lib.rs\n# env-dep:MISSING_UNIT_TEST_ENV_VAR=remote_val\n"
                .to_vec();
        let env_dep_d_digest = blake3::hash(&env_dep_d).to_hex().to_string();
        let env_dep_d_zstd = zstd::encode_all(env_dep_d.as_slice(), 0).unwrap();

        let not_found_digest = blake3::hash(b"missing-blob").to_hex().to_string();

        let mut routes = HashMap::new();
        routes.insert("/ok-bin".to_string(), MockHttpRoute::Ok(ok_bin_zstd));
        routes.insert("/err500".to_string(), MockHttpRoute::Status(500));
        routes.insert("/dup".to_string(), MockHttpRoute::Ok(dup_zstd));
        routes.insert(
            "/envdep-rlib".to_string(),
            MockHttpRoute::Ok(env_dep_rlib_zstd),
        );
        routes.insert("/envdep-d".to_string(), MockHttpRoute::Ok(env_dep_d_zstd));
        let (http_base, http_task) = spawn_mock_http_server(routes).await;

        let blobs = Arc::new(std::sync::Mutex::new(HashMap::from([
            (ok_bin_digest.clone(), ok_bin.clone()),
            (fallback_digest.clone(), fallback_bytes.clone()),
            (large_digest.clone(), large_bytes.clone()),
            (dup_digest.clone(), dup_bytes.clone()),
            (env_dep_rlib_digest.clone(), env_dep_rlib.clone()),
            (env_dep_d_digest.clone(), env_dep_d.clone()),
        ])));
        let presigned_urls = Arc::new(std::sync::Mutex::new(HashMap::from([
            (
                ok_bin_digest.clone(),
                format!("{http_base}/ok-bin?X-Amz-Signature=secret123"),
            ),
            (fallback_digest.clone(), format!("{http_base}/err500")),
            (dup_digest.clone(), format!("{http_base}/dup")),
            (
                env_dep_rlib_digest.clone(),
                format!("{http_base}/envdep-rlib"),
            ),
            (env_dep_d_digest.clone(), format!("{http_base}/envdep-d")),
            (not_found_digest.clone(), format!("{http_base}/err500")),
        ])));
        let presigned_unimplemented = Arc::new(AtomicBool::new(false));
        let download_calls = Arc::new(AtomicUsize::new(0));

        let mock_cas = DirectMockCas {
            blobs: Arc::clone(&blobs),
            presigned_urls: Arc::clone(&presigned_urls),
            presigned_unimplemented: Arc::clone(&presigned_unimplemented),
            download_calls: Arc::clone(&download_calls),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let grpc_task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(
                    CasServiceServer::new(mock_cas)
                        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
                )
                .serve_with_incoming(incoming)
                .await;
        });

        let channel = Endpoint::from_shared(coord_url)
            .unwrap()
            .connect()
            .await
            .unwrap();
        let cas_client =
            CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(channel))
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let make_mapping = |name: &str| PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root: dir.path().join(name),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        // 1. Presigned HTTP download succeeds with 0 gRPC DownloadBlob calls, preserves exec mode,
        //    and leaves zero staging directories.
        let mapping_1 = make_mapping("emit_1");
        let res_1 = make_action_result(vec![OutputFile {
            rel_path: "my_bin".to_string(),
            digest: ok_bin_digest.clone(),
            size_bytes: ok_bin.len() as u64,
            is_executable: true,
        }]);
        unwrap_materialize(
            finalize_remote_success(
                &cas_client,
                &res_1,
                &[],
                &mapping_1,
                &env,
                &dag_store,
                &[],
                false,
                false,
                false,
                false,
                false,
                &[],
                None,
                None,
            )
            .await,
        );
        assert_eq!(download_calls.load(Ordering::SeqCst), 0);
        let bin_path = mapping_1.emit_root.join("my_bin");
        assert_eq!(fs::read(&bin_path).unwrap(), ok_bin);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&bin_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755);
        }
        assert_no_direct_stage_dirs(&mapping_1.emit_root);

        // 2. SigV4 redaction check on closed port + HTTP 500 presigned fallback to streaming gRPC.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let http = crate::client::daemon::build_presigned_http_client();
        let stage_check_dir = tempfile::tempdir_in(dir.path()).unwrap();
        let closed_err = crate::client::daemon::download_verified_blob_from_presigned_url_to_staging(
            &http,
            &format!("http://{closed_addr}/blob?X-Amz-Signature=secret123"),
            &fallback_digest,
            fallback_bytes.len() as u64,
            stage_check_dir.path(),
            None,
        )
        .await
        .unwrap_err();
        let closed_err_msg = format!("{closed_err:#}");
        assert!(
            !closed_err_msg.contains("X-Amz-Signature") && !closed_err_msg.contains("secret123"),
            "presigned download error leaked query credentials: {closed_err_msg}"
        );

        let mapping_2 = make_mapping("emit_2");
        let res_2 = make_action_result(vec![OutputFile {
            rel_path: "fallback.rlib".to_string(),
            digest: fallback_digest.clone(),
            size_bytes: fallback_bytes.len() as u64,
            is_executable: false,
        }]);
        unwrap_materialize(
            finalize_remote_success(
                &cas_client,
                &res_2,
                &[],
                &mapping_2,
                &env,
                &dag_store,
                &[],
                false,
                false,
                false,
                false,
                false,
                &[],
                None,
                None,
            )
            .await,
        );
        assert_eq!(download_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            fs::read(mapping_2.emit_root.join("fallback.rlib")).unwrap(),
            fallback_bytes
        );
        assert_no_direct_stage_dirs(&mapping_2.emit_root);

        // 3. Large output (> DIRECT_DOWNLOAD_STAGE_THRESHOLD_BYTES) with Unimplemented presigned RPC
        //    streams via gRPC staging and cleans up staging dirs.
        presigned_unimplemented.store(true, Ordering::SeqCst);
        let calls_before_3 = download_calls.load(Ordering::SeqCst);
        let mapping_3 = make_mapping("emit_3");
        let res_3 = make_action_result(vec![OutputFile {
            rel_path: "large.bin".to_string(),
            digest: large_digest.clone(),
            size_bytes: large_bytes.len() as u64,
            is_executable: false,
        }]);
        unwrap_materialize(
            finalize_remote_success(
                &cas_client,
                &res_3,
                &[],
                &mapping_3,
                &env,
                &dag_store,
                &[],
                false,
                false,
                false,
                false,
                false,
                &[],
                None,
                None,
            )
            .await,
        );
        assert_eq!(download_calls.load(Ordering::SeqCst), calls_before_3 + 1);
        assert_eq!(
            fs::read(mapping_3.emit_root.join("large.bin")).unwrap(),
            large_bytes
        );
        assert_no_direct_stage_dirs(&mapping_3.emit_root);
        presigned_unimplemented.store(false, Ordering::SeqCst);

        // 4. Duplicate digest across two outputs via staged path: matching sizes succeed,
        //    mismatched sizes error.
        let calls_before_4 = download_calls.load(Ordering::SeqCst);
        let mapping_4_ok = make_mapping("emit_4_ok");
        let res_4_ok = make_action_result(vec![
            OutputFile {
                rel_path: "dup_a.bin".to_string(),
                digest: dup_digest.clone(),
                size_bytes: dup_bytes.len() as u64,
                is_executable: false,
            },
            OutputFile {
                rel_path: "dup_b.bin".to_string(),
                digest: dup_digest.clone(),
                size_bytes: dup_bytes.len() as u64,
                is_executable: true,
            },
        ]);
        unwrap_materialize(
            finalize_remote_success(
                &cas_client,
                &res_4_ok,
                &[],
                &mapping_4_ok,
                &env,
                &dag_store,
                &[],
                false,
                false,
                false,
                false,
                false,
                &[],
                None,
                None,
            )
            .await,
        );
        assert_eq!(download_calls.load(Ordering::SeqCst), calls_before_4);
        let dup_a_path = mapping_4_ok.emit_root.join("dup_a.bin");
        let dup_b_path = mapping_4_ok.emit_root.join("dup_b.bin");
        assert_eq!(fs::read(&dup_a_path).unwrap(), dup_bytes);
        assert_eq!(fs::read(&dup_b_path).unwrap(), dup_bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode_a = fs::metadata(&dup_a_path).unwrap().permissions().mode();
            let mode_b = fs::metadata(&dup_b_path).unwrap().permissions().mode();
            assert_eq!(mode_a & 0o777, 0o644);
            assert_eq!(mode_b & 0o777, 0o755);
        }
        assert_no_direct_stage_dirs(&mapping_4_ok.emit_root);

        let mapping_4_bad = make_mapping("emit_4_bad");
        let res_4_bad = make_action_result(vec![
            OutputFile {
                rel_path: "dup_a.bin".to_string(),
                digest: dup_digest.clone(),
                size_bytes: dup_bytes.len() as u64,
                is_executable: false,
            },
            OutputFile {
                rel_path: "dup_b.bin".to_string(),
                digest: dup_digest.clone(),
                size_bytes: dup_bytes.len() as u64 + 1,
                is_executable: false,
            },
        ]);
        let err_4 = unwrap_materialize_err(
            finalize_remote_success(
                &cas_client,
                &res_4_bad,
                &[],
                &mapping_4_bad,
                &env,
                &dag_store,
                &[],
                false,
                false,
                false,
                false,
                false,
                &[],
                None,
                None,
            )
            .await,
        );
        assert!(matches!(err_4, MaterializeError::Other(_)));
        assert_no_direct_stage_dirs(&mapping_4_bad.emit_root);

        // 5. Staged output paired with a `.d` file failing `# env-dep:` returns EnvDepMismatch
        //    with zero outputs written and zero leftover staging dirs.
        let mapping_5 = make_mapping("emit_5");
        let res_5 = make_action_result(vec![
            OutputFile {
                rel_path: "libenvdep.rlib".to_string(),
                digest: env_dep_rlib_digest.clone(),
                size_bytes: env_dep_rlib.len() as u64,
                is_executable: false,
            },
            OutputFile {
                rel_path: "libenvdep.d".to_string(),
                digest: env_dep_d_digest.clone(),
                size_bytes: env_dep_d.len() as u64,
                is_executable: false,
            },
        ]);
        let err_5 = unwrap_materialize_err(
            finalize_remote_success(
                &cas_client,
                &res_5,
                &[],
                &mapping_5,
                &env,
                &dag_store,
                &[],
                false,
                false,
                false,
                false,
                false,
                &[],
                None,
                None,
            )
            .await,
        );
        assert!(matches!(err_5, MaterializeError::EnvDepMismatch(_)));
        assert!(!mapping_5.emit_root.join("libenvdep.rlib").exists());
        assert!(!mapping_5.emit_root.join("libenvdep.d").exists());
        assert_no_direct_stage_dirs(&mapping_5.emit_root);

        // 6. DownloadBlob returning Code::NotFound on the staged fallback path maps to NotFound.
        let mapping_6 = make_mapping("emit_6");
        let res_6 = make_action_result(vec![OutputFile {
            rel_path: "missing.bin".to_string(),
            digest: not_found_digest.clone(),
            size_bytes: 12,
            is_executable: false,
        }]);
        let err_6 = unwrap_materialize_err(
            finalize_remote_success(
                &cas_client,
                &res_6,
                &[],
                &mapping_6,
                &env,
                &dag_store,
                &[],
                false,
                false,
                false,
                false,
                false,
                &[],
                None,
                None,
            )
            .await,
        );
        assert!(
            matches!(err_6, MaterializeError::NotFound(ref d) if d == &not_found_digest),
            "expected MaterializeError::NotFound({not_found_digest}), got {}",
            describe_materialize_err(&err_6)
        );
        assert_no_direct_stage_dirs(&mapping_6.emit_root);

        http_task.abort();
        grpc_task.abort();
    }

    #[test]
    fn host_equivalent_remap_args_maps_ws_src_and_out_dir() {
        let tmp = tempfile::TempDir::new().unwrap();
        let ws_real = tmp.path().join("ws_real");
        let src_dir = ws_real.join("crates/member");
        let reg_dir = tmp.path().join("cargo_home/registry/src/serde-1.0.0");
        let out_dir = tmp.path().join("target/debug/build/pkg-123/out");
        let emit_dir = tmp.path().join("target/debug/deps");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&reg_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&emit_dir).unwrap();

        let make_mapping = |src_root: PathBuf,
                            canonical_ws_root: Option<PathBuf>,
                            out_dir_root: Option<PathBuf>| PathMapping {
            src_root,
            out_dir_root,
            emit_root: emit_dir.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        // 1. Workspace layout (`/__shardc__/ws=`) emits cwd before canonical_ws_root (deduplicated
        //    when equal, or ordered cwd -> canonical_ws_root -> out_dir when distinct).
        let ws_mapping = make_mapping(src_dir.clone(), Some(ws_real.clone()), Some(out_dir.clone()));
        let ws_remote = vec![
            "--crate-name".to_string(),
            "member".to_string(),
            "--remap-path-prefix".to_string(),
            "/__shardc__/ws=".to_string(),
            "--remap-path-prefix".to_string(),
            "/__shardc__/out=out".to_string(),
            "--remap-path-prefix".to_string(),
            "/unrelated/prefix=/keep".to_string(),
        ];
        assert_eq!(
            host_equivalent_remap_args(&ws_remote, &ws_mapping, &ws_real),
            vec![
                "--remap-path-prefix".to_string(),
                format!("{}=", ws_real.display()),
                "--remap-path-prefix".to_string(),
                format!("{}=out", out_dir.display()),
            ]
        );
        let distinct_ws_mapping =
            make_mapping(reg_dir.clone(), Some(reg_dir.clone()), Some(out_dir.clone()));
        assert_eq!(
            host_equivalent_remap_args(&ws_remote, &distinct_ws_mapping, &ws_real),
            vec![
                "--remap-path-prefix".to_string(),
                format!("{}=", ws_real.display()),
                "--remap-path-prefix".to_string(),
                format!("{}=", reg_dir.display()),
                "--remap-path-prefix".to_string(),
                format!("{}=out", out_dir.display()),
            ]
        );

        // When canonical_ws_root is None, `/__shardc__/ws=` falls back to cwd.
        let ws_fallback_mapping = make_mapping(src_dir.clone(), None, None);
        assert_eq!(
            host_equivalent_remap_args(
                &[
                    "--remap-path-prefix".to_string(),
                    "/__shardc__/ws=".to_string(),
                    "--remap-path-prefix".to_string(),
                    "/__shardc__/out=out".to_string(),
                ],
                &ws_fallback_mapping,
                &ws_real,
            ),
            vec![
                "--remap-path-prefix".to_string(),
                format!("{}=", ws_real.display()),
            ]
        );

        // 2. Relative member (`/__shardc__/src=crates/member`) emits `<cwd>=crates/member` first
        //    so working_directory matches remote `/__shardc__/src`, then `<src_root>=crates/member`,
        //    and `<out_dir>=out` last so OUT_DIR under cwd wins.
        let rel_mapping = make_mapping(src_dir.clone(), None, Some(out_dir.clone()));
        assert_eq!(
            host_equivalent_remap_args(
                &[
                    "--remap-path-prefix".to_string(),
                    "/__shardc__/src=crates/member".to_string(),
                    "--remap-path-prefix".to_string(),
                    "/__shardc__/out=out".to_string(),
                ],
                &rel_mapping,
                &ws_real,
            ),
            vec![
                "--remap-path-prefix".to_string(),
                format!("{}=crates/member", ws_real.display()),
                "--remap-path-prefix".to_string(),
                format!("{}=crates/member", src_dir.display()),
                "--remap-path-prefix".to_string(),
                format!("{}=out", out_dir.display()),
            ]
        );

        // 3. Registry crate (`/__shardc__/src=serde-1.0.0`) emits `<cwd>=serde-1.0.0` before `<reg_dir>=serde-1.0.0`,
        //    and when `src_root == cwd`, identical `(from, to)` pairs are deduplicated.
        let reg_mapping = make_mapping(reg_dir.clone(), None, None);
        assert_eq!(
            host_equivalent_remap_args(
                &[
                    "--remap-path-prefix".to_string(),
                    "/__shardc__/src=serde-1.0.0".to_string(),
                ],
                &reg_mapping,
                &ws_real,
            ),
            vec![
                "--remap-path-prefix".to_string(),
                format!("{}=serde-1.0.0", ws_real.display()),
                "--remap-path-prefix".to_string(),
                format!("{}=serde-1.0.0", reg_dir.display()),
            ]
        );
        let same_root_mapping = make_mapping(ws_real.clone(), None, None);
        assert_eq!(
            host_equivalent_remap_args(
                &[
                    "--remap-path-prefix".to_string(),
                    "/__shardc__/src=.".to_string(),
                ],
                &same_root_mapping,
                &ws_real,
            ),
            vec![
                "--remap-path-prefix".to_string(),
                format!("{}=.", ws_real.display()),
            ]
        );

        // 4. Unrelated args (including trailing `--remap-path-prefix`) are ignored cleanly.
        assert!(
            host_equivalent_remap_args(
                &[
                    "--edition=2021".to_string(),
                    "--remap-path-prefix".to_string(),
                ],
                &reg_mapping,
                &ws_real,
            )
            .is_empty()
        );

        // 5. Symlinked host root emits both lexical and canonicalized `--remap-path-prefix` pairs.
        #[cfg(unix)]
        {
            let ws_link = tmp.path().join("ws_link");
            std::os::unix::fs::symlink(&ws_real, &ws_link).unwrap();
            let sym_mapping = make_mapping(src_dir, Some(ws_link.clone()), None);
            let canon_ws = std::fs::canonicalize(&ws_link).unwrap();
            assert_eq!(
                host_equivalent_remap_args(
                    &[
                        "--remap-path-prefix".to_string(),
                        "/__shardc__/ws=".to_string(),
                    ],
                    &sym_mapping,
                    &ws_link,
                ),
                vec![
                    "--remap-path-prefix".to_string(),
                    format!("{}=", ws_link.display()),
                    "--remap-path-prefix".to_string(),
                    format!("{}=", canon_ws.display()),
                ]
            );
        }
    }

    #[test]
    fn materialize_records_real_and_staged_outputs_skipping_stubs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        let stage_dir = tmp.path().join("stage");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();

        let dag_store = DagStore::new(tmp.path().join("dag"));
        let rlib_bytes = b"stubbed-rlib-content";
        let rlib_digest = blake3::hash(rlib_bytes).to_hex().to_string();
        let real_bin_bytes = b"inline-real-binary-content";
        let real_bin_digest = blake3::hash(real_bin_bytes).to_hex().to_string();
        let staged_bin_bytes = b"staged-binary-content-1234";
        let staged_bin_digest = blake3::hash(staged_bin_bytes).to_hex().to_string();
        let staged_file_path = stage_dir.join("staged_bin.tmp");
        fs::write(&staged_file_path, staged_bin_bytes).unwrap();

        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "libdep.rlib".to_string(),
                    digest: rlib_digest,
                    size_bytes: rlib_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "small_bin".to_string(),
                    digest: real_bin_digest.clone(),
                    size_bytes: real_bin_bytes.len() as u64,
                    is_executable: true,
                },
                OutputFile {
                    rel_path: "big_bin".to_string(),
                    digest: staged_bin_digest.clone(),
                    size_bytes: staged_bin_bytes.len() as u64,
                    is_executable: true,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let mut output_blobs = HashMap::new();
        output_blobs.insert(real_bin_digest.clone(), real_bin_bytes.to_vec());
        let mut staged_output_files = HashMap::new();
        staged_output_files.insert(staged_bin_digest.clone(), staged_file_path);

        let mapping = PathMapping {
            src_root,
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let (out, materialized) = materialize_remote_outputs_with_cas_pins_inner(
            &result,
            &output_blobs,
            &staged_output_files,
            &HashSet::new(),
            &HashSet::new(),
            &mapping,
            &HashMap::new(),
            &dag_store,
            &[],
            None,
            false,
            true,
            None,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("materialization should succeed"));
        assert_eq!(out.exit_code, 0);
        assert_eq!(materialized.len(), 2);
        assert_eq!(materialized[0].dest_path, emit_root.join("small_bin"));
        assert_eq!(materialized[0].digest, real_bin_digest);
        assert_eq!(materialized[0].size_bytes, real_bin_bytes.len() as u64);
        assert!(materialized[0].is_executable);
        assert_eq!(materialized[1].dest_path, emit_root.join("big_bin"));
        assert_eq!(materialized[1].digest, staged_bin_digest);
        assert_eq!(materialized[1].size_bytes, staged_bin_bytes.len() as u64);
        assert!(materialized[1].is_executable);
    }

    #[test]
    fn materialize_remote_outputs_omits_dwo_when_exec_stub_target_is_set() {
        let dir = tempfile::tempdir().unwrap();
        let src_root = dir.path().join("src");
        let emit_root = dir.path().join("emit");
        let dag_store = DagStore::new(dir.path().join("dag"));
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let bin_digest = blake3::hash(b"elf-binary").to_hex().to_string();
        let dwo_digest = blake3::hash(b"dwo-sidecar").to_hex().to_string();
        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "my_bin".to_string(),
                    digest: bin_digest,
                    size_bytes: 10,
                    is_executable: true,
                },
                OutputFile {
                    rel_path: "my_bin.0.dwo".to_string(),
                    digest: dwo_digest,
                    size_bytes: 11,
                    is_executable: false,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let mapping = PathMapping {
            src_root,
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let exec_stub_target = ExecStubTarget::UnixShebang {
            shebang: Path::new("/usr/bin/shardc-exec"),
            coordinator_url: "http://127.0.0.1:50051",
        };
        let (out, materialized) = materialize_remote_outputs_with_cas_pins_inner(
            &result,
            &HashMap::new(),
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &mapping,
            &HashMap::new(),
            &dag_store,
            &[],
            None,
            false,
            false,
            Some(exec_stub_target),
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("materialization should succeed"));
        assert_eq!(out.exit_code, 0);
        assert!(materialized.is_empty());
        assert!(emit_root.join("my_bin").exists());
        assert!(!emit_root.join("my_bin.0.dwo").exists());
    }

    #[test]
    fn materialize_remote_outputs_skips_already_on_disk_dwo_and_preserves_shared_digest_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let src_root = dir.path().join("src");
        let emit_root = dir.path().join("emit");
        let dag_store = DagStore::new(dir.path().join("dag"));
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let shared_bytes = b"shared-dwo-payload";
        let shared_digest = blake3::hash(shared_bytes).to_hex().to_string();
        let unique_bytes = b"unique-dwo-payload";
        let unique_digest = blake3::hash(unique_bytes).to_hex().to_string();

        // Pre-populate a.dwo and unique.dwo on disk with distinct marker content/mtime so we can
        // prove materialize does NOT overwrite or touch them.
        let a_path = emit_root.join("a.dwo");
        let unique_path = emit_root.join("unique.dwo");
        fs::write(&a_path, b"existing-a-marker!").unwrap();
        fs::write(&unique_path, b"existing-unique-mk").unwrap();
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        fs::OpenOptions::new()
            .write(true)
            .open(&a_path)
            .unwrap()
            .set_modified(past)
            .unwrap();
        let a_meta_before = fs::symlink_metadata(&a_path).unwrap();

        let mapping = PathMapping {
            src_root,
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        // Case 1: unique.dwo only, empty output_blobs -> succeeds cleanly with zero I/O.
        let res_unique = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "unique.dwo".to_string(),
                digest: unique_digest,
                size_bytes: unique_bytes.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let skip_unique = HashSet::from(["unique.dwo".to_string()]);
        let (out1, mat1) = materialize_remote_outputs_with_cas_pins_inner(
            &res_unique,
            &HashMap::new(),
            &HashMap::new(),
            &HashSet::new(),
            &skip_unique,
            &mapping,
            &HashMap::new(),
            &dag_store,
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("materialization should succeed"));
        assert_eq!(out1.exit_code, 0);
        assert!(mat1.is_empty());
        assert_eq!(fs::read(&unique_path).unwrap(), b"existing-unique-mk");

        // Case 2: shared-digest siblings a.dwo (already on disk) and b.dwo (downloaded as staged file).
        // Even though shared_digest is in staged_output_files for b.dwo, a.dwo MUST stay untouched
        // (and staged_digest_uses must only count b.dwo once!).
        let staged_b = dir.path().join("staged_b");
        fs::write(&staged_b, shared_bytes).unwrap();
        let res_shared = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "a.dwo".to_string(),
                    digest: shared_digest.clone(),
                    size_bytes: shared_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "b.dwo".to_string(),
                    digest: shared_digest.clone(),
                    size_bytes: shared_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let mut staged_files = HashMap::new();
        staged_files.insert(shared_digest.clone(), staged_b);
        let skip_a = HashSet::from(["a.dwo".to_string()]);
        let (out2, mat2) = materialize_remote_outputs_with_cas_pins_inner(
            &res_shared,
            &HashMap::new(),
            &staged_files,
            &HashSet::new(),
            &skip_a,
            &mapping,
            &HashMap::new(),
            &dag_store,
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("materialization should succeed"));
        assert_eq!(out2.exit_code, 0);
        assert_eq!(mat2.len(), 1);
        assert_eq!(mat2[0].dest_path, emit_root.join("b.dwo"));
        assert_eq!(fs::read(emit_root.join("b.dwo")).unwrap(), shared_bytes);
        assert_eq!(fs::read(&a_path).unwrap(), b"existing-a-marker!");
        assert_eq!(
            fs::symlink_metadata(&a_path).unwrap().modified().unwrap(),
            a_meta_before.modified().unwrap()
        );
    }

    #[test]
    fn materialize_remote_outputs_parallel_cas_pinned_and_real_preserves_order_and_modes() {
        #[cfg(unix)]
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        struct ExpectedOutput {
            rel_path: String,
            bytes: Vec<u8>,
            digest: String,
            is_executable: bool,
            #[cfg(unix)]
            cas_src: Option<(PathBuf, u32, u64)>,
        }

        let dir = tempfile::TempDir::new().unwrap();
        let src_root = dir.path().join("src");
        let emit_root = dir.path().join("emit");
        let cas_dir = dir.path().join("cas");
        let stage_dir = dir.path().join("stage");
        let dag_store = DagStore::new(dir.path().join("dag"));
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();
        fs::create_dir_all(&cas_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();

        struct Fixture {
            cas_dir: PathBuf,
            outputs: Vec<OutputFile>,
            expected: Vec<ExpectedOutput>,
            output_blobs: HashMap<String, Vec<u8>>,
            staged_output_files: HashMap<String, PathBuf>,
            cas_pinned_digests: HashSet<String>,
        }

        impl Fixture {
            fn add_cas_pinned(&mut self, idx: usize, subdir: &str, is_executable: bool) {
                let rel_path = format!("{subdir}/pinned_{idx}.dwo");
                let bytes = format!("cas-pinned-payload-{idx}-exec-{is_executable}").into_bytes();
                let digest = blake3::hash(&bytes).to_hex().to_string();
                let src_path = self.cas_dir.join(format!("cas_{idx}.blob"));
                fs::write(&src_path, &bytes).unwrap();
                #[cfg(unix)]
                let cas_src = {
                    let expected_src_mode = if is_executable { 0o555 } else { 0o444 };
                    fs::set_permissions(&src_path, fs::Permissions::from_mode(expected_src_mode))
                        .unwrap();
                    let src_ino = fs::symlink_metadata(&src_path).unwrap().ino();
                    Some((src_path.clone(), expected_src_mode, src_ino))
                };

                self.cas_pinned_digests.insert(digest.clone());
                self.staged_output_files.insert(digest.clone(), src_path);
                self.outputs.push(OutputFile {
                    rel_path: rel_path.clone(),
                    digest: digest.clone(),
                    size_bytes: bytes.len() as u64,
                    is_executable,
                });
                self.expected.push(ExpectedOutput {
                    rel_path,
                    bytes,
                    digest,
                    is_executable,
                    #[cfg(unix)]
                    cas_src,
                });
            }

            fn add_real(&mut self, rel_path: &str, bytes: Vec<u8>, is_executable: bool) {
                let digest = blake3::hash(&bytes).to_hex().to_string();
                self.output_blobs.insert(digest.clone(), bytes.clone());
                self.outputs.push(OutputFile {
                    rel_path: rel_path.to_string(),
                    digest: digest.clone(),
                    size_bytes: bytes.len() as u64,
                    is_executable,
                });
                self.expected.push(ExpectedOutput {
                    rel_path: rel_path.to_string(),
                    bytes,
                    digest,
                    is_executable,
                    #[cfg(unix)]
                    cas_src: None,
                });
            }
        }

        let mut fx = Fixture {
            cas_dir,
            outputs: Vec::new(),
            expected: Vec::new(),
            output_blobs: HashMap::new(),
            staged_output_files: HashMap::new(),
            cas_pinned_digests: HashSet::new(),
        };

        // Interleave 12 cas_pinned StagedFiles (including executables), 3 Real blobs (including a `.d` file),
        // and 1 non-cas_pinned StagedFile across two subdirectories (`sub_a` and `sub_b`).
        for i in 0..4 {
            fx.add_cas_pinned(i, "sub_a", i % 2 == 0);
        }
        fx.add_real("sub_a/inline_exec", b"#!/bin/sh\necho real\n".to_vec(), true);
        for i in 4..8 {
            fx.add_cas_pinned(i, "sub_b", i % 3 == 0);
        }
        fx.add_real(
            "sub_b/unit.d",
            b"sub_b/unit.d: src/lib.rs\n".to_vec(),
            false,
        );

        let non_pinned_bytes = b"non-pinned-renamed-staging-payload".to_vec();
        let non_pinned_digest = blake3::hash(&non_pinned_bytes).to_hex().to_string();
        let non_pinned_stage_path = stage_dir.join("non_pinned.tmp");
        fs::write(&non_pinned_stage_path, &non_pinned_bytes).unwrap();
        fx.staged_output_files
            .insert(non_pinned_digest.clone(), non_pinned_stage_path.clone());
        fx.outputs.push(OutputFile {
            rel_path: "sub_a/renamed_bin".to_string(),
            digest: non_pinned_digest.clone(),
            size_bytes: non_pinned_bytes.len() as u64,
            is_executable: true,
        });
        fx.expected.push(ExpectedOutput {
            rel_path: "sub_a/renamed_bin".to_string(),
            bytes: non_pinned_bytes,
            digest: non_pinned_digest,
            is_executable: true,
            #[cfg(unix)]
            cas_src: None,
        });

        for i in 8..12 {
            fx.add_cas_pinned(i, if i % 2 == 0 { "sub_a" } else { "sub_b" }, i == 10);
        }
        fx.add_real("sub_b/inline_data.rlib", b"inline-rlib-bytes".to_vec(), false);

        let Fixture {
            outputs,
            expected,
            output_blobs,
            staged_output_files,
            cas_pinned_digests,
            ..
        } = fx;

        assert_eq!(outputs.len(), 16);

        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs,
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let mapping = PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let (out, materialized) = materialize_remote_outputs_with_cas_pins_inner(
            &result,
            &output_blobs,
            &staged_output_files,
            &cas_pinned_digests,
            &HashSet::new(),
            &mapping,
            &HashMap::new(),
            &dag_store,
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
            None,
        )
        .unwrap_or_else(|e| panic!("parallel materialization failed: {}", describe_materialize_err(&e)));

        assert_eq!(out.exit_code, 0);
        assert_eq!(materialized.len(), expected.len());
        assert!(!non_pinned_stage_path.exists());

        for (info, exp) in materialized.iter().zip(expected.iter()) {
            assert_eq!(info.dest_path, emit_root.join(&exp.rel_path));
            assert_eq!(info.digest, exp.digest);
            assert_eq!(info.size_bytes, exp.bytes.len() as u64);
            assert_eq!(info.is_executable, exp.is_executable);
            assert_eq!(fs::read(&info.dest_path).unwrap(), exp.bytes);

            #[cfg(unix)]
            {
                let dest_meta = fs::symlink_metadata(&info.dest_path).unwrap();
                let expected_dest_mode = if exp.is_executable { 0o755 } else { 0o644 };
                assert_eq!(dest_meta.permissions().mode() & 0o777, expected_dest_mode);
                if let Some((ref cas_src, expected_src_mode, src_ino_before)) = exp.cas_src {
                    let src_meta_after = fs::symlink_metadata(cas_src).unwrap();
                    assert_eq!(src_meta_after.ino(), src_ino_before);
                    assert_eq!(
                        src_meta_after.permissions().mode() & 0o777,
                        expected_src_mode
                    );
                    assert_ne!(dest_meta.ino(), src_ino_before);
                }
            }
        }

        // Duplicate destination paths (>= 8 eligible outputs) must safely fall back to
        // sequential execution without racing.
        let emit_root_dup = dir.path().join("emit_dup");
        fs::create_dir_all(&emit_root_dup).unwrap();
        let mut dup_outputs = Vec::new();
        let mut dup_blobs = HashMap::new();
        for i in 0..8 {
            let bytes = format!("unique-dup-check-{i}").into_bytes();
            let digest = blake3::hash(&bytes).to_hex().to_string();
            dup_blobs.insert(digest.clone(), bytes.clone());
            dup_outputs.push(OutputFile {
                rel_path: format!("dup_sub/item_{i}.bin"),
                digest,
                size_bytes: bytes.len() as u64,
                is_executable: false,
            });
        }
        let first_dup_bytes = b"first-duplicate-dest-payload".to_vec();
        let first_dup_digest = blake3::hash(&first_dup_bytes).to_hex().to_string();
        dup_blobs.insert(first_dup_digest.clone(), first_dup_bytes.clone());
        dup_outputs.push(OutputFile {
            rel_path: "dup_sub/shared_dest.bin".to_string(),
            digest: first_dup_digest,
            size_bytes: first_dup_bytes.len() as u64,
            is_executable: false,
        });
        let second_dup_bytes = b"second-duplicate-dest-payload".to_vec();
        let second_dup_digest = blake3::hash(&second_dup_bytes).to_hex().to_string();
        dup_blobs.insert(second_dup_digest.clone(), second_dup_bytes.clone());
        dup_outputs.push(OutputFile {
            rel_path: "dup_sub/shared_dest.bin".to_string(),
            digest: second_dup_digest.clone(),
            size_bytes: second_dup_bytes.len() as u64,
            is_executable: true,
        });
        let dup_result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: dup_outputs,
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let dup_mapping = PathMapping {
            src_root,
            out_dir_root: None,
            emit_root: emit_root_dup.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let (_dup_out, dup_mat) = materialize_remote_outputs_with_cas_pins_inner(
            &dup_result,
            &dup_blobs,
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &dup_mapping,
            &HashMap::new(),
            &dag_store,
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
            None,
        )
        .unwrap_or_else(|e| panic!("duplicate-dest fallback failed: {}", describe_materialize_err(&e)));

        assert_eq!(dup_mat.len(), 10);
        assert_eq!(dup_mat[9].digest, second_dup_digest);
        assert_eq!(
            fs::read(emit_root_dup.join("dup_sub/shared_dest.bin")).unwrap(),
            second_dup_bytes
        );
    }

    #[test]
    fn apply_direct_layout_and_env_supports_git_checkout_ws_extra_and_rewrites_depfile() {
        let tmp = tempfile::TempDir::new().unwrap();
        let checkout_root = tmp
            .path()
            .join("git/checkouts/geozero-0123456789abcdef/bda4d03");
        let crate_dir = checkout_root.join("geozero");
        let crate_src_dir = crate_dir.join("src");
        let cwd = tmp.path().join("ws");
        let emit_root = cwd.join("target/debug/deps");
        fs::create_dir_all(&crate_src_dir).unwrap();
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let input_rs_abs = crate_src_dir.join("lib.rs");
        fs::write(
            &input_rs_abs,
            "#![cfg_attr(feature = \"default\", doc = include_str!(\"../../README.md\"))]\n",
        )
        .unwrap();
        let readme_path = checkout_root.join("README.md");
        let readme_bytes = b"# geozero\n".to_vec();
        fs::write(&readme_path, &readme_bytes).unwrap();
        let readme_digest = blake3::hash(&readme_bytes).to_hex().to_string();

        let ws_extra_files = vec![WorkspaceExtraFile {
            ws_rel_path: "README.md".to_string(),
            host_path: readme_path,
            digest: readme_digest,
            bytes: readme_bytes,
        }];
        let base_normalized_args = vec![
            "--crate-name".to_string(),
            "geozero".to_string(),
            input_rs_abs.to_string_lossy().into_owned(),
        ];
        let manifest_env_ctx = DirectManifestEnvCtx {
            real_manifest_mount_eligible: false,
            real_manifest_mount_any_crate_eligible: false,
            real_out_dir_mount_eligible: false,
            proactive_manifest_env_key: None,
            out_dir_env: None,
            input_rs_abs: &input_rs_abs,
            direct_extern_crates: &[],
            base_normalized_args: &base_normalized_args,
            input_rs_arg_idx: 2,
            rel_rs_canonical: "src/lib.rs",
            extra_dep_args: &[],
            input_rs_is_relative: false,
            is_workspace_crate: false,
            has_user_src_remap: false,
            forced_split_debuginfo: None,
            clippy_env_options: None,
            ws_manifest: None,
            ws_extra_files: &ws_extra_files,
            git_checkout_ws_layout: Some((&checkout_root, "geozero")),
            transparent_thinlto_eligible_args: false,
            stripped_linker_plugin_lto: false,
            emit_remap_target: None,
        };
        let config = Config::default();
        let mut client_env = HashMap::new();
        client_env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            crate_dir.to_string_lossy().into_owned(),
        );

        let make_req = || ExecuteRequest {
            protocol_version: crate::proto::PROTOCOL_VERSION,
            input_manifest: vec![InputFile {
                canonical_path: "src/src/lib.rs".to_string(),
                digest: "src_digest".to_string(),
                kind: crate::proto::InputKind::Regular as i32,
                is_executable: false,
                symlink_target: String::new(),
            }],
            source_bytes: 100,
            ..Default::default()
        };
        let make_mapping = || PathMapping {
            src_root: crate_dir.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        // Case 1: Worker supports ws_extra_files & workspace layout and paths are canonicalized.
        let mut req = make_req();
        let mut mapping = make_mapping();
        apply_direct_layout_and_env(
            &mut req,
            &mut mapping,
            &config,
            &manifest_env_ctx,
            Some(&crate_dir),
            &cwd,
            &client_env,
            false,
            false,
            true,
            true,
            true,
            false,
        );
        assert!(
            req.normalized_env
                .iter()
                .any(|v| v.key == "CARGO_MANIFEST_DIR" && v.value == "/__shardc__/ws/geozero")
        );
        let ws_extra_readme = format!("{}README.md", crate::action_key::WS_EXTRA_PREFIX);
        assert!(
            req.input_manifest
                .iter()
                .any(|f| f.canonical_path == ws_extra_readme)
        );
        assert_eq!(
            req.normalized_args.last().map(String::as_str),
            Some("/__shardc__/ws/geozero/src/lib.rs")
        );
        assert_eq!(
            mapping.canonical_ws_root,
            Some(lexical_normalize(&checkout_root))
        );

        let pairs = mapping.replacement_pairs();
        let rules: Vec<(&[u8], &[u8])> = pairs
            .iter()
            .map(|(from, to)| (from.as_slice(), to.as_slice()))
            .collect();
        let raw_depfile = b"/__shardc__/emit/libgeozero.rlib: /__shardc__/ws/geozero/src/lib.rs /__shardc__/ws/geozero/src/../../README.md\n";
        let rewritten_depfile =
            crate::client::rewrite::rewrite_dep_info_paths(raw_depfile, &rules);
        let expected_lib = checkout_root.join("geozero").join("src").join("lib.rs");
        let expected_readme = checkout_root
            .join("geozero")
            .join("src")
            .join("..")
            .join("..")
            .join("README.md");
        let expected_emit = emit_root.join("libgeozero.rlib");
        let expected_depfile = format!(
            "{}: {} {}\n",
            expected_emit.display(),
            expected_lib.display(),
            expected_readme.display()
        );
        assert_eq!(
            String::from_utf8(rewritten_depfile).unwrap(),
            expected_depfile
        );

        // Case 2: Worker lacks ws_extra_files support -> falls back to /__shardc__/src layout.
        let mut req_no_worker = make_req();
        let mut mapping_no_worker = make_mapping();
        apply_direct_layout_and_env(
            &mut req_no_worker,
            &mut mapping_no_worker,
            &config,
            &manifest_env_ctx,
            Some(&crate_dir),
            &cwd,
            &client_env,
            false,
            false,
            true,
            true,
            false,
            false,
        );
        assert!(
            !req_no_worker
                .input_manifest
                .iter()
                .any(|f| f.canonical_path == ws_extra_readme)
        );
        assert_eq!(mapping_no_worker.canonical_ws_root, None);
        assert_eq!(
            req_no_worker.normalized_args.last().map(String::as_str),
            Some("/__shardc__/src/src/lib.rs")
        );

        // Case 3: preserve_manifest_env_paths == true -> falls back to /__shardc__/src layout.
        let mut req_preserved = make_req();
        let mut mapping_preserved = make_mapping();
        apply_direct_layout_and_env(
            &mut req_preserved,
            &mut mapping_preserved,
            &config,
            &manifest_env_ctx,
            Some(&crate_dir),
            &cwd,
            &client_env,
            true,
            false,
            true,
            true,
            true,
            false,
        );
        assert!(
            !req_preserved
                .input_manifest
                .iter()
                .any(|f| f.canonical_path == ws_extra_readme)
        );
        assert_eq!(mapping_preserved.canonical_ws_root, None);
        assert_eq!(
            req_preserved.normalized_args.last().map(String::as_str),
            Some("/__shardc__/src/src/lib.rs")
        );
    }

    #[test]
    fn materialize_remote_outputs_records_bidirectional_pair_for_pipelined_rmeta_with_rlib() {
        let tmp = tempfile::TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        let dag_root = tmp.path().join("dag");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let dag_store = DagStore::new(dag_root);
        let rmeta_bytes = b"pipelined-rmeta-bytes".to_vec();
        let rmeta_digest = blake3::hash(&rmeta_bytes).to_hex().to_string();
        let rlib_bytes = b"final-rlib-bytes".to_vec();
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();

        let direct_deps = vec![DepEntry {
            filename: "libdep-111.rlib".to_string(),
            digest: blake3::hash(b"dep-rlib").to_hex().to_string(),
            artifact_kind: ArtifactKind::Rlib,
        }];
        let native_libs = vec![NativeLibSpec {
            kind: crate::client::dag::NativeLibKind::Static,
            name: "foo".to_string(),
            verbatim: false,
            bundle: true,
        }];

        let mapping = PathMapping {
            src_root,
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let json_line = serde_json::json!({
            "$message_type": "artifact",
            "emit": "metadata",
            "artifact": "/__shardc__/emit/libfoo-123.rmeta",
        });
        let delivery = PipelinedMetadataDelivery {
            rel_path: "libfoo-123.rmeta".to_string(),
            digest: rmeta_digest.clone(),
            size_bytes: rmeta_bytes.len() as u64,
            is_stub: false,
            data: rmeta_bytes.clone(),
            json_artifact_line: serde_json::to_vec(&json_line).unwrap(),
            is_speculative_fast_rmeta: false,
        };
        let pipelined_emitted = handle_pipelined_metadata(
            delivery,
            &mapping,
            &dag_store,
            &direct_deps,
            &native_libs,
            None,
            None,
            false,
            Vec::new(),
        )
        .expect("pipelined metadata delivery should succeed");

        // Early delivery recorded deps + native_libs via V2 DagBundle, with no rlib_pair yet.
        assert_eq!(dag_store.load(&rmeta_digest).unwrap(), Some(direct_deps.clone()));
        assert_eq!(
            dag_store.load_native_libs(&rmeta_digest).unwrap(),
            Some(native_libs.clone())
        );
        assert_eq!(dag_store.load_rlib_pair(&rmeta_digest).unwrap(), None);

        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                crate::proto::OutputFile {
                    rel_path: "libfoo-123.rmeta".to_string(),
                    digest: rmeta_digest.clone(),
                    size_bytes: rmeta_bytes.len() as u64,
                    is_executable: false,
                },
                crate::proto::OutputFile {
                    rel_path: "libfoo-123.rlib".to_string(),
                    digest: rlib_digest.clone(),
                    size_bytes: rlib_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let mut output_blobs = HashMap::new();
        output_blobs.insert(rmeta_digest.clone(), rmeta_bytes);
        output_blobs.insert(rlib_digest.clone(), rlib_bytes);

        let out = materialize_remote_outputs(
            &result,
            &output_blobs,
            &HashMap::new(),
            &mapping,
            &HashMap::new(),
            &dag_store,
            &direct_deps,
            Some(&pipelined_emitted),
            false,
            false,
            false,
            false,
            false,
            false,
            &native_libs,
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("materialize_remote_outputs should succeed"));
        assert_eq!(out.exit_code, 0);

        assert_eq!(
            dag_store.load_rmeta_pair(&rlib_digest).unwrap(),
            Some(RmetaPair {
                filename: "libfoo-123.rmeta".to_string(),
                digest: rmeta_digest.clone(),
            })
        );
        assert_eq!(
            dag_store.load_rlib_pair(&rmeta_digest).unwrap(),
            Some(RlibPair {
                filename: "libfoo-123.rlib".to_string(),
                digest: rlib_digest.clone(),
            })
        );
        assert_eq!(dag_store.load(&rlib_digest).unwrap(), Some(direct_deps));
        assert_eq!(
            dag_store.load_native_libs(&rlib_digest).unwrap(),
            Some(native_libs)
        );
    }
}
