use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use tonic::Code;

use crate::cas::{CasStore, decode_inline_blob, decompress_chunk, encode_blob_chunks};
use crate::client::daemon::{PipelinedMetadataDelivery, RemoteDaemonOutcome};
use crate::client::dag::{
    ArtifactKind, BuildRecipe, DagStore, DepEntry, NativeLibSpec, ShadowTaintRecord,
};
use crate::client::rewrite::{
    PathMapping, extract_missing_compile_env_keys, find_manifest_path_env_dep,
    rewrite_dep_info_and_verify_env, rewrite_stderr, should_fallback_on_compile_error,
};
use crate::client::trace::TraceSession;
use crate::client::wrap_common::{
    MaterializeError, WrapOutput, copy_staged_to_dest_atomic, maybe_codesign_staged_macho,
    missing_stub_wrap_output, stderr_indicates_crate_svh_mismatch, validate_output_rel_path,
};
use crate::config::Config;
use crate::proto::cas_service_client::CasServiceClient;
use crate::proto::{
    ActionResult, BlobChunk, DownloadBlobRequest, HTTP2_CONN_WINDOW_BYTES,
    HTTP2_STREAM_WINDOW_BYTES, InlineBlob, MAX_INLINE_OUTPUT_TOTAL_BYTES,
};
use crate::stub::{StubArtifactKind, StubMetadata, is_stub_eligible_output, write_stub_atomic};
use crate::transport::{CoordinatorChannel, CoordinatorClientTransport};

/// Connects a Coordinator gRPC channel using `config` transport settings.
/// Preserves exact timeout behavior from `wrap.rs:4347-4359` & `8036-8048`:
/// HTTPS URLs (`crate::transport::is_https_url(&config.client.coordinator_url)`) always use
/// `Duration::from_secs(10)`, while HTTP URLs use `http_connect_timeout`
/// (`5s` in `run_status`, `2s` in `try_remote_execute`).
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
) -> Option<EmittedPipelinedMetadata> {
    let rel_path = validate_output_rel_path(&delivery.rel_path).ok()?;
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
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))
            .ok()?;
        tmp.persist(&dest).ok()?;
    }

    if let Err(err) = dag_store.record(&delivery.digest, direct_dep_entries) {
        tracing::warn!(
            error = %err,
            output = %rel_path.display(),
            digest = %delivery.digest,
            "failed to record pipelined remote DAG entry"
        );
    }
    if let Err(err) = dag_store.record_native_libs(&delivery.digest, dag_native_libs) {
        tracing::warn!(
            error = %err,
            output = %rel_path.display(),
            digest = %delivery.digest,
            "failed to record pipelined remote DAG native_libs"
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
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
) -> Result<WrapOutput, MaterializeError> {
    enum StagedContent<'a> {
        Stub(StubMetadata),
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
        kind: ArtifactKind,
    }

    let mut staged: Vec<StagedOutput<'_>> = Vec::with_capacity(result.outputs.len());
    let mut staged_digest_uses: HashMap<&str, usize> = HashMap::new();

    // Validate digests and rewrite every `.d` `# env-dep:` BEFORE persisting any file or stub.
    for output in &result.outputs {
        let rel_path = validate_output_rel_path(&output.rel_path)?;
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
                std::borrow::Cow::Owned(
                    rewrite_dep_info_and_verify_env(raw, mapping, client_env)
                        .map_err(MaterializeError::EnvDepMismatch)?,
                )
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
                let rewritten = rewrite_dep_info_and_verify_env(&raw, mapping, client_env)
                    .map_err(MaterializeError::EnvDepMismatch)?;
                StagedContent::Real {
                    data: std::borrow::Cow::Owned(rewritten),
                    is_executable: output.is_executable,
                }
            } else {
                if !is_pipelined {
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
            kind,
        });
    }

    if result.embeds_canonical_out_path {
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

    for entry in &staged {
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
        let dest = mapping.emit_root.join(&entry.rel_path);
        match &entry.content {
            StagedContent::Stub(meta) => {
                write_stub_atomic(&dest, meta).map_err(MaterializeError::Other)?;
            }
            StagedContent::Real {
                data,
                is_executable,
            } => {
                let dest_parent = dest.parent().ok_or_else(|| {
                    anyhow::anyhow!("output path {} has no parent", dest.display())
                })?;
                fs::create_dir_all(dest_parent).map_err(|e| MaterializeError::Other(e.into()))?;

                let mut tmp = tempfile::NamedTempFile::new_in(dest_parent)
                    .map_err(|e| MaterializeError::Other(e.into()))?;
                tmp.write_all(data)
                    .map_err(|e| MaterializeError::Other(e.into()))?;
                tmp.as_file()
                    .flush()
                    .map_err(|e| MaterializeError::Other(e.into()))?;
                let mode = if *is_executable { 0o755 } else { 0o644 };
                tmp.as_file()
                    .set_permissions(fs::Permissions::from_mode(mode))
                    .map_err(|e| MaterializeError::Other(e.into()))?;
                let tmp_path = tmp.into_temp_path();
                maybe_codesign_staged_macho(&tmp_path, *is_executable)
                    .map_err(MaterializeError::Other)?;
                tmp_path
                    .persist(&dest)
                    .map_err(|e| MaterializeError::Other(e.error.into()))?;
            }
            StagedContent::StagedFile {
                path,
                is_executable,
            } => {
                let dest_parent = dest.parent().ok_or_else(|| {
                    anyhow::anyhow!("output path {} has no parent", dest.display())
                })?;
                fs::create_dir_all(dest_parent).map_err(|e| MaterializeError::Other(e.into()))?;
                let rem = staged_digest_uses.get_mut(entry.digest).ok_or_else(|| {
                    anyhow::anyhow!("missing staged digest count for {}", entry.digest)
                })?;
                if *rem > 1 {
                    *rem -= 1;
                    copy_staged_to_dest_atomic(path, &dest, *is_executable, false)
                        .map_err(MaterializeError::Other)?;
                } else {
                    let mode = if *is_executable { 0o755 } else { 0o644 };
                    fs::set_permissions(path, fs::Permissions::from_mode(mode))
                        .map_err(|e| MaterializeError::Other(e.into()))?;
                    maybe_codesign_staged_macho(path, *is_executable)
                        .map_err(MaterializeError::Other)?;
                    match fs::rename(path, &dest) {
                        Ok(()) => {}
                        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                            copy_staged_to_dest_atomic(path, &dest, *is_executable, true)
                                .map_err(MaterializeError::Other)?;
                        }
                        Err(e) => return Err(MaterializeError::Other(e.into())),
                    }
                }
            }
        }
    }

    // Best-effort DAG recording before returning stdout/stderr to Cargo.
    let mut emitted = Vec::new();
    for entry in &staged {
        if skip_tainted_rlib_rmeta_overwrite
            && matches!(entry.kind, ArtifactKind::Rlib | ArtifactKind::Rmeta)
        {
            continue;
        }
        if matches!(entry.kind, ArtifactKind::Rmeta | ArtifactKind::Rlib) {
            emitted.push((
                entry.rel_path.clone(),
                entry.kind,
                entry.digest.to_string(),
            ));
        }
        if let Some(pm) = pipelined_emitted
            && entry.rel_path == pm.rel_path
            && entry.digest == pm.digest
        {
            continue;
        }
        if matches!(entry.kind, ArtifactKind::Rmeta | ArtifactKind::Rlib) {
            if let Err(err) = dag_store.record(entry.digest, direct_dep_entries) {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote DAG entry"
                );
            }
            if let Err(err) = dag_store.record_native_libs(entry.digest, dag_native_libs) {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote DAG native_libs"
                );
            }
        } else if is_proc_macro_crate
            && matches!(entry.kind, ArtifactKind::So | ArtifactKind::Dylib)
        {
            if let Err(err) = dag_store.record(entry.digest, &[]) {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote proc-macro DAG entry"
                );
            }
            if let Err(err) = dag_store.record_native_libs(entry.digest, &[]) {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote proc-macro DAG native_libs"
                );
            }
            if entry.kind == ArtifactKind::So
                && let Some(g) = result.linked_glibc
                && let Err(err) = dag_store.record_linked_glibc(entry.digest, (g.major, g.minor))
            {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote proc-macro linked_glibc"
                );
            }
        }
    }
    record_emitted_rmeta_pairs(dag_store, &emitted);
    if let Some(recipe) = host_build_recipe {
        for entry in &staged {
            if skip_tainted_rlib_rmeta_overwrite
                && matches!(entry.kind, ArtifactKind::Rlib | ArtifactKind::Rmeta)
            {
                continue;
            }
            if matches!(
                entry.kind,
                ArtifactKind::Rlib | ArtifactKind::Rmeta | ArtifactKind::Dylib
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
    Ok(WrapOutput {
        exit_code: result.exit_code,
        stdout: result.stdout.clone(),
        stderr,
    })
}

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
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
) -> Result<WrapOutput, MaterializeError> {
    let mut preloaded: HashMap<String, Vec<u8>> = HashMap::with_capacity(inline_blobs.len());
    for blob in inline_blobs {
        let (digest, raw) = decode_inline_blob(blob.clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES)
            .map_err(|e| MaterializeError::Other(e.into()))?;
        preloaded.entry(digest).or_insert(raw);
    }

    let mut output_blobs: HashMap<String, Vec<u8>> = HashMap::new();
    for output in &result.outputs {
        if omit_stub_eligible && is_stub_eligible_output(&output.rel_path) {
            continue;
        }
        if let Some(existing) = output_blobs.get(&output.digest) {
            if existing.len() as u64 != output.size_bytes {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "duplicate output digest {} size mismatch: cached {} vs {}",
                    output.digest,
                    existing.len(),
                    output.size_bytes
                )));
            }
            continue;
        }
        let data = if let Some(inlined) = preloaded.remove(&output.digest) {
            if inlined.len() as u64 != output.size_bytes {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "inline output digest {} size mismatch: expected {}, got {}",
                    output.digest,
                    output.size_bytes,
                    inlined.len()
                )));
            }
            inlined
        } else {
            download_verified_blob(cas_client, &output.digest, output.size_bytes).await?
        };
        output_blobs.insert(output.digest.clone(), data);
    }

    let empty_staged = HashMap::new();
    materialize_remote_outputs(
        result,
        &output_blobs,
        &empty_staged,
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
        dag_native_libs,
        host_build_recipe,
        shadow_taint_record,
    )
}

pub(crate) enum FinalizeRemoteOutcome {
    Completed(WrapOutput),
    RetryWithoutTreeBundles,
    Fallback {
        missing_native_libs: Vec<String>,
        missing_env_keys: Vec<String>,
        manifest_env_key: Option<&'static str>,
        disable_shardable_fallback: bool,
        canonical_src_path_leak: bool,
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
    is_proc_macro_crate: bool,
    is_test_crate: bool,
    reject_manifest_path_env_dep: bool,
    reject_canonical_src_path_leak: bool,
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
            uds_claim_guard,
            from_action_cache,
            was_sharded,
            stats,
        }) => {
            if let Some(t) = trace.as_deref_mut() {
                t.merge_remote_stats(&stats);
                t.set_cgu_sharded(was_sharded);
                t.set_from_action_cache(from_action_cache);
            }
            if result.exit_code == 0 {
                let mat_res = materialize_remote_outputs(
                    &result,
                    &output_blobs,
                    &staged_output_files,
                    mapping,
                    client_env,
                    dag_store,
                    direct_dep_entries,
                    pipelined_emitted,
                    stream_stdio,
                    emit_stubs,
                    is_proc_macro_crate,
                    reject_manifest_path_env_dep,
                    reject_canonical_src_path_leak,
                    dag_native_libs,
                    host_build_recipe,
                    shadow_taint_record,
                );
                drop(uds_claim_guard);
                match mat_res {
                    Ok(out) => {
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
                        return FinalizeRemoteOutcome::Completed(out);
                    }
                    Err(MaterializeError::EnvDepMismatch(mismatch)) => {
                        tracing::warn!(
                            key = %mismatch.key,
                            "remote output failed # env-dep verification; falling back locally"
                        );
                        if mismatch.expected_local != mismatch.observed_remote
                            && client_env.contains_key(&mismatch.key)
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
                    return FinalizeRemoteOutcome::Completed(WrapOutput {
                        exit_code: result.exit_code,
                        stdout: result.stdout,
                        stderr,
                    });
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
                    reason: Some("shadow_proc_macro_cas_evicted".to_string()),
                    user_notice: None,
                };
            }
            if let Some(t) = trace {
                t.merge_remote_stats(&stats);
                t.set_outcome("error", Some("missing_stubs".to_string()));
            }
            return FinalizeRemoteOutcome::Completed(missing_stub_wrap_output(
                &missing_stubs,
                dag_store,
                stream_stdio,
            ));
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
        reason: fallback_reason,
        user_notice: None,
    }
}
