use std::collections::HashSet;
use std::io::Read;
use std::sync::Arc;

use prost::Message;
use tonic::{Request, Response, Status};

use crate::action_cache::PUBLIC_NAMESPACE;
use crate::cas::{CasBlobKey, CasError, CasStore, PinGuard, decode_inline_blob};
use crate::coordinator::auth::AuthRole;
use crate::coordinator::service::{
    cas_err_to_status, cas_err_to_status_recorded, is_digest_visible_to,
    post_record_visibility_quota_check, principal_max_pin_bytes, principal_namespace,
    record_visibility_blob_status, register_principal_cas_quota, require_min_client_version,
    require_not_suspended, require_roles, require_trial_within_limits,
};
use crate::coordinator::state::{CAS_PIN_GRACE, CoordinatorState};
use crate::proto::build_script_cache_service_server::BuildScriptCacheService;
use crate::proto::{
    BuildScriptExternalDep, BuildScriptManifestVariant, BuildScriptPathSpec, BuildScriptResult,
    BuildScriptTier, GetBuildScriptManifestRequest, GetBuildScriptManifestResponse,
    GetBuildScriptResultRequest, GetBuildScriptResultResponse, InlineBlob,
    MAX_INLINE_OUTPUT_FILE_BYTES, PutBuildScriptManifestRequest, PutBuildScriptManifestResponse,
    PutBuildScriptResultRequest, PutBuildScriptResultResponse, build_script_external_dep,
    build_script_path_spec,
};
use crate::transport::extract_principal;
use crate::tree_bundle::validate_bundle_rel_path;

pub const MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES: usize = 512 * 1024;
pub const MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BUILD_SCRIPT_STDOUT_BYTES: usize = 1024 * 1024;
pub const MAX_BUILD_SCRIPT_STDERR_BYTES: usize = 256 * 1024;
pub const MAX_BUILD_SCRIPT_RESULT_ENCODED_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BUILD_SCRIPT_WATCHED_ENV_VARS: usize = 64;
pub const MAX_BUILD_SCRIPT_REWRITE_REL_PATHS: usize = 4_096;
pub const MAX_BUILD_SCRIPT_EMPTY_DIRS: usize = 4_096;
pub const MAX_BUILD_SCRIPT_PATH_LEN: usize = 4_096;
pub const MAX_BUILD_SCRIPT_EXTERNAL_EXISTING_FILES: usize = 8_192;
pub const MAX_BUILD_SCRIPT_EXTERNAL_MISSING_PATHS: usize = 16_384;
pub const MAX_BUILD_SCRIPT_EXTERNAL_DIR_LISTINGS: usize = 128;
pub const MIN_MRTB0001_BYTES: u64 = 12;

#[derive(Clone)]
pub(crate) struct BuildScriptCacheServiceImpl {
    pub(crate) state: Arc<CoordinatorState>,
}

fn validate_path_spec(spec: &BuildScriptPathSpec) -> Result<(), Status> {
    match spec.kind.as_ref() {
        Some(build_script_path_spec::Kind::AbsolutePath(p)) => {
            if p.is_empty()
                || !p.starts_with('/')
                || p.len() > MAX_BUILD_SCRIPT_PATH_LEN
                || p.contains('\0')
            {
                return Err(Status::invalid_argument(format!(
                    "invalid build script absolute_path {p:?}"
                )));
            }
            Ok(())
        }
        Some(build_script_path_spec::Kind::DepRoot(dr)) => {
            if !dr.env_key.starts_with("DEP_")
                || dr.env_key.len() <= "DEP_".len()
                || dr.env_key.len() > 256
                || dr.env_key.contains('=')
                || dr.env_key.contains('/')
                || dr.env_key.contains('\0')
            {
                return Err(Status::invalid_argument(format!(
                    "invalid build script dep_root env_key {:?}",
                    dr.env_key
                )));
            }
            if !dr.rel_path.is_empty() {
                validate_bundle_rel_path(&dr.rel_path).map_err(|e| {
                    Status::invalid_argument(format!(
                        "invalid build script dep_root rel_path {:?}: {e}",
                        dr.rel_path
                    ))
                })?;
            }
            Ok(())
        }
        None => Err(Status::invalid_argument(
            "build script path_spec missing kind",
        )),
    }
}

fn validate_opt_path_spec(spec: Option<&BuildScriptPathSpec>) -> Result<(), Status> {
    let spec = spec.ok_or_else(|| Status::invalid_argument("missing path_spec"))?;
    validate_path_spec(spec)
}

fn validate_external_deps(deps: &[BuildScriptExternalDep]) -> Result<(), Status> {
    let mut existing_count: usize = 0;
    let mut missing_count: usize = 0;
    let mut dir_listing_count: usize = 0;

    for dep in deps {
        match dep.kind.as_ref() {
            Some(build_script_external_dep::Kind::FileExists(fe)) => {
                existing_count += 1;
                if existing_count > MAX_BUILD_SCRIPT_EXTERNAL_EXISTING_FILES {
                    return Err(Status::invalid_argument(format!(
                        "existing external dep count exceeds {MAX_BUILD_SCRIPT_EXTERNAL_EXISTING_FILES}"
                    )));
                }
                validate_opt_path_spec(fe.path_spec.as_ref())?;
                if fe.blake3_digest.len() != 32 {
                    return Err(Status::invalid_argument(
                        "file_exists blake3_digest must be 32 bytes",
                    ));
                }
            }
            Some(build_script_external_dep::Kind::DirExists(spec)) => {
                existing_count += 1;
                if existing_count > MAX_BUILD_SCRIPT_EXTERNAL_EXISTING_FILES {
                    return Err(Status::invalid_argument(format!(
                        "existing external dep count exceeds {MAX_BUILD_SCRIPT_EXTERNAL_EXISTING_FILES}"
                    )));
                }
                validate_path_spec(spec)?;
            }
            Some(build_script_external_dep::Kind::PathMissing(pm)) => {
                missing_count += 1;
                if missing_count > MAX_BUILD_SCRIPT_EXTERNAL_MISSING_PATHS {
                    return Err(Status::invalid_argument(format!(
                        "missing external dep count exceeds {MAX_BUILD_SCRIPT_EXTERNAL_MISSING_PATHS}"
                    )));
                }
                validate_opt_path_spec(pm.path_spec.as_ref())?;
            }
            Some(build_script_external_dep::Kind::SymlinkTarget(st)) => {
                existing_count += 1;
                if existing_count > MAX_BUILD_SCRIPT_EXTERNAL_EXISTING_FILES {
                    return Err(Status::invalid_argument(format!(
                        "existing external dep count exceeds {MAX_BUILD_SCRIPT_EXTERNAL_EXISTING_FILES}"
                    )));
                }
                validate_opt_path_spec(st.path_spec.as_ref())?;
                if st.target.is_empty()
                    || st.target.len() > MAX_BUILD_SCRIPT_PATH_LEN
                    || st.target.contains('\0')
                {
                    return Err(Status::invalid_argument(
                        "invalid build script symlink_target",
                    ));
                }
            }
            Some(build_script_external_dep::Kind::PathExecutable(pe)) => {
                if pe.name.is_empty()
                    || pe.name.len() > 256
                    || pe.name == "."
                    || pe.name == ".."
                    || pe.name.contains('/')
                    || pe.name.contains('\0')
                {
                    return Err(Status::invalid_argument(format!(
                        "invalid path_executable name {:?}",
                        pe.name
                    )));
                }
                if pe.resolved_path.is_some() != pe.blake3_digest.is_some() {
                    return Err(Status::invalid_argument(
                        "path_executable resolved_path and blake3_digest must both be set or both absent",
                    ));
                }
                if let (Some(resolved), Some(digest)) = (&pe.resolved_path, &pe.blake3_digest) {
                    existing_count += 1;
                    if existing_count > MAX_BUILD_SCRIPT_EXTERNAL_EXISTING_FILES {
                        return Err(Status::invalid_argument(format!(
                            "existing external dep count exceeds {MAX_BUILD_SCRIPT_EXTERNAL_EXISTING_FILES}"
                        )));
                    }
                    if resolved.is_empty()
                        || !resolved.starts_with('/')
                        || resolved.len() > MAX_BUILD_SCRIPT_PATH_LEN
                        || resolved.contains('\0')
                    {
                        return Err(Status::invalid_argument(format!(
                            "invalid path_executable resolved_path {resolved:?}"
                        )));
                    }
                    if digest.len() != 32 {
                        return Err(Status::invalid_argument(
                            "path_executable blake3_digest must be 32 bytes",
                        ));
                    }
                } else {
                    missing_count += 1;
                    if missing_count > MAX_BUILD_SCRIPT_EXTERNAL_MISSING_PATHS {
                        return Err(Status::invalid_argument(format!(
                            "missing external dep count exceeds {MAX_BUILD_SCRIPT_EXTERNAL_MISSING_PATHS}"
                        )));
                    }
                }
            }
            Some(build_script_external_dep::Kind::DirListing(dl)) => {
                dir_listing_count += 1;
                if dir_listing_count > MAX_BUILD_SCRIPT_EXTERNAL_DIR_LISTINGS {
                    return Err(Status::invalid_argument(format!(
                        "dir_listing external dep count exceeds {MAX_BUILD_SCRIPT_EXTERNAL_DIR_LISTINGS}"
                    )));
                }
                validate_opt_path_spec(dl.path_spec.as_ref())?;
                if dl.sorted_names_blake3.len() != 32 {
                    return Err(Status::invalid_argument(
                        "dir_listing sorted_names_blake3 must be 32 bytes",
                    ));
                }
            }
            None => {
                return Err(Status::invalid_argument(
                    "observed_external_dep missing kind",
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_and_decode_manifest_variant(
    variant_zstd: &[u8],
) -> Result<BuildScriptManifestVariant, Status> {
    if variant_zstd.is_empty() || variant_zstd.len() > MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES {
        return Err(Status::invalid_argument(format!(
            "variant_zstd size {} must be in 1..={MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES}",
            variant_zstd.len()
        )));
    }
    let mut dec = zstd::stream::read::Decoder::new(variant_zstd)
        .map_err(|e| Status::invalid_argument(format!("invalid zstd variant header: {e}")))?;
    dec.window_log_max(22)
        .map_err(|e| Status::invalid_argument(format!("invalid zstd variant window: {e}")))?;
    let mut raw = Vec::new();
    std::io::Read::take(
        &mut dec,
        (MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES + 1) as u64,
    )
    .read_to_end(&mut raw)
    .map_err(|e| Status::invalid_argument(format!("invalid zstd variant stream: {e}")))?;
    if raw.len() > MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES {
        return Err(Status::invalid_argument(format!(
            "decompressed variant exceeds MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES ({MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES})"
        )));
    }

    let variant = BuildScriptManifestVariant::decode(raw.as_slice()).map_err(|e| {
        Status::invalid_argument(format!("invalid BuildScriptManifestVariant proto: {e}"))
    })?;

    let tier = BuildScriptTier::try_from(variant.tier)
        .map_err(|_| Status::invalid_argument("unknown build script tier"))?;
    if !matches!(
        tier,
        BuildScriptTier::Tier1Portable | BuildScriptTier::Tier2Observed
    ) {
        return Err(Status::invalid_argument("unsupported build script tier"));
    }

    if variant.watched_env_vars.len() > MAX_BUILD_SCRIPT_WATCHED_ENV_VARS {
        return Err(Status::invalid_argument(format!(
            "watched_env_vars count {} exceeds {MAX_BUILD_SCRIPT_WATCHED_ENV_VARS}",
            variant.watched_env_vars.len()
        )));
    }
    for var in &variant.watched_env_vars {
        if var.is_empty() || var.len() > 256 || var.contains('=') || var.contains('\0') {
            return Err(Status::invalid_argument(format!(
                "invalid watched_env_var {var:?}"
            )));
        }
    }

    if tier == BuildScriptTier::Tier1Portable
        && variant.watched_env_vars.is_empty()
        && variant.observed_external_deps.is_empty()
    {
        CasStore::validate_digest(&variant.concrete_key).map_err(cas_err_to_status)?;
    } else if !variant.concrete_key.is_empty() {
        return Err(Status::invalid_argument(
            "concrete_key must be empty unless 0-dep/0-env Tier1Portable",
        ));
    }

    match tier {
        BuildScriptTier::Tier1Portable => {
            if !variant.observed_external_deps.is_empty() {
                return Err(Status::invalid_argument(
                    "Tier1Portable variant must not contain observed_external_deps",
                ));
            }
        }
        BuildScriptTier::Tier2Observed => {
            validate_external_deps(&variant.observed_external_deps)?;
        }
        BuildScriptTier::Unspecified => unreachable!(),
    }

    Ok(variant)
}

pub(crate) fn validate_build_script_result_structure(
    result: &BuildScriptResult,
) -> Result<(), Status> {
    if result.encoded_len() > MAX_BUILD_SCRIPT_RESULT_ENCODED_BYTES {
        return Err(Status::invalid_argument(format!(
            "BuildScriptResult encoded size {} exceeds {MAX_BUILD_SCRIPT_RESULT_ENCODED_BYTES}",
            result.encoded_len()
        )));
    }
    if result.exit_code != 0 {
        return Err(Status::invalid_argument(format!(
            "non-zero exit_code {} cannot be cached",
            result.exit_code
        )));
    }
    if result.canonical_stdout.len() > MAX_BUILD_SCRIPT_STDOUT_BYTES {
        return Err(Status::invalid_argument(format!(
            "canonical_stdout size {} exceeds {MAX_BUILD_SCRIPT_STDOUT_BYTES}",
            result.canonical_stdout.len()
        )));
    }
    for line in result.canonical_stdout.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b"cargo::error=") {
            return Err(Status::invalid_argument(
                "build script result with cargo::error= cannot be cached",
            ));
        }
    }
    if result.canonical_stderr.len() > MAX_BUILD_SCRIPT_STDERR_BYTES {
        return Err(Status::invalid_argument(format!(
            "canonical_stderr size {} exceeds {MAX_BUILD_SCRIPT_STDERR_BYTES}",
            result.canonical_stderr.len()
        )));
    }
    CasStore::validate_digest(&result.out_dir_tree_digest).map_err(cas_err_to_status)?;
    if result.out_dir_tree_size_bytes == 0 {
        return Err(Status::invalid_argument(
            "out_dir_tree_size_bytes must be > 0",
        ));
    }
    if result.out_dir_uncompressed_bytes < MIN_MRTB0001_BYTES {
        return Err(Status::invalid_argument(format!(
            "out_dir_uncompressed_bytes {} must be >= {MIN_MRTB0001_BYTES}",
            result.out_dir_uncompressed_bytes
        )));
    }
    if result.empty_dirs.len() > MAX_BUILD_SCRIPT_EMPTY_DIRS {
        return Err(Status::invalid_argument(format!(
            "empty_dirs count {} exceeds {MAX_BUILD_SCRIPT_EMPTY_DIRS}",
            result.empty_dirs.len()
        )));
    }
    for dir in &result.empty_dirs {
        validate_bundle_rel_path(dir).map_err(|e| {
            Status::invalid_argument(format!("invalid empty_dirs path {dir:?}: {e}"))
        })?;
    }
    if result.rewrite_rel_paths.len() > MAX_BUILD_SCRIPT_REWRITE_REL_PATHS {
        return Err(Status::invalid_argument(format!(
            "rewrite_rel_paths count {} exceeds {MAX_BUILD_SCRIPT_REWRITE_REL_PATHS}",
            result.rewrite_rel_paths.len()
        )));
    }
    for rel in &result.rewrite_rel_paths {
        validate_bundle_rel_path(rel).map_err(|e| {
            Status::invalid_argument(format!("invalid rewrite_rel_path {rel:?}: {e}"))
        })?;
    }
    let tier = BuildScriptTier::try_from(result.tier)
        .map_err(|_| Status::invalid_argument("unknown build script result tier"))?;
    if !matches!(
        tier,
        BuildScriptTier::Tier1Portable | BuildScriptTier::Tier2Observed
    ) {
        return Err(Status::invalid_argument(
            "unsupported build script result tier",
        ));
    }
    Ok(())
}

pub(crate) fn validate_build_script_result_limits(
    result: &BuildScriptResult,
    max_bytes: u64,
) -> Result<(), Status> {
    if result.out_dir_tree_size_bytes > max_bytes || result.out_dir_uncompressed_bytes > max_bytes
    {
        return Err(Status::invalid_argument(format!(
            "build script tree size ({} compressed, {} uncompressed) exceeds max_cached_build_script_bytes ({max_bytes})",
            result.out_dir_tree_size_bytes, result.out_dir_uncompressed_bytes
        )));
    }
    Ok(())
}

fn load_merged_variants(
    state: &CoordinatorState,
    ns: &str,
    key: &str,
    tier1_only: bool,
) -> Result<(Vec<Vec<u8>>, Option<BuildScriptManifestVariant>), Status> {
    if key.is_empty() {
        return Ok((Vec::new(), None));
    }
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut merged = Vec::new();
    let mut first_tier1_variant = None;
    let mut push_from_ns = |target_ns: &str| -> Result<(), Status> {
        let variants = state
            .action_cache
            .get_build_script_manifest_in(target_ns, key)
            .map_err(|e| Status::internal(e.to_string()))?;
        for raw in variants {
            if !seen.insert(raw.clone()) {
                continue;
            }
            if tier1_only {
                let Ok(decoded) = validate_and_decode_manifest_variant(&raw) else {
                    continue;
                };
                if decoded.tier != BuildScriptTier::Tier1Portable as i32 {
                    continue;
                }
                if first_tier1_variant.is_none() && merged.is_empty() {
                    first_tier1_variant = Some(decoded);
                }
            }
            merged.push(raw);
        }
        Ok(())
    };

    push_from_ns(ns)?;
    if state.is_multi_tenant() && ns != PUBLIC_NAMESPACE {
        push_from_ns(PUBLIC_NAMESPACE)?;
    }
    Ok((merged, first_tier1_variant))
}

async fn try_lookup_build_script_result_in(
    state: &CoordinatorState,
    caller_ns: &str,
    hit_ns: &str,
    key: &str,
    session_id: &str,
    max_pin_bytes: Option<u64>,
    required_tier: Option<BuildScriptTier>,
) -> Result<Option<(BuildScriptResult, Option<InlineBlob>)>, Status> {
    let Some(result) = state
        .action_cache
        .get_build_script_result_in(hit_ns, key)
        .map_err(|e| Status::internal(e.to_string()))?
    else {
        return Ok(None);
    };

    if validate_build_script_result_structure(&result).is_err() {
        let _ = state.action_cache.delete_build_script_result_in(hit_ns, key);
        return Ok(None);
    }

    if required_tier.is_some_and(|t| result.tier != t as i32) {
        return Ok(None);
    }

    if validate_build_script_result_limits(&result, state.config.max_cached_build_script_bytes)
        .is_err()
    {
        return Ok(None);
    }

    if !is_digest_visible_to(state, hit_ns, &result.out_dir_tree_digest) {
        let _ = state.action_cache.delete_build_script_result_in(hit_ns, key);
        return Ok(None);
    }

    let pin_guard = match state.pin_or_verify_blob_any_tier(&result.out_dir_tree_digest, CAS_PIN_GRACE)
    {
        Ok((guard, actual_size)) if actual_size == result.out_dir_tree_size_bytes => guard,
        Ok(_) | Err(CasError::NotFound(_)) => {
            let _ = state.action_cache.delete_build_script_result_in(hit_ns, key);
            return Ok(None);
        }
        Err(err) => {
            return Err(cas_err_to_status_recorded(
                &state.admin_events,
                "lookup_cached_build_script CAS verify",
                err,
            ));
        }
    };

    let mut inline_missing = false;
    let inline_tree_blob = if pin_guard.is_some()
        && result.out_dir_tree_size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64
    {
        let cas = Arc::clone(&state.cas);
        let digest = result.out_dir_tree_digest.clone();
        let expected_size = result.out_dir_tree_size_bytes;
        match tokio::task::spawn_blocking(move || cas.read_bytes(&CasBlobKey::new(&digest, false)))
            .await
        {
            Ok(Ok(bytes)) if bytes.len() as u64 == expected_size => Some(InlineBlob {
                digest: result.out_dir_tree_digest.clone(),
                data: bytes,
                is_zstd: false,
                raw_len: 0,
            }),
            Ok(Ok(_)) | Ok(Err(CasError::NotFound(_))) => {
                inline_missing = true;
                None
            }
            Ok(Err(err)) => {
                tracing::warn!(
                    digest = %result.out_dir_tree_digest,
                    error = %err,
                    "failed to read inline build script CAS blob; falling back to CAS fetch"
                );
                None
            }
            Err(join_err) => {
                tracing::warn!(
                    digest = %result.out_dir_tree_digest,
                    error = %join_err,
                    "inline build script CAS read task failed; falling back to CAS fetch"
                );
                None
            }
        }
    } else {
        None
    };

    if inline_missing {
        drop(pin_guard);
        let _ = state.action_cache.delete_build_script_result_in(hit_ns, key);
        return Ok(None);
    }

    if !session_id.is_empty() && inline_tree_blob.is_none() {
        state.pin_digests_for_session_in(
            caller_ns,
            session_id,
            max_pin_bytes,
            std::iter::once(result.out_dir_tree_digest.as_str()),
        );
    }

    drop(pin_guard);
    Ok(Some((result, inline_tree_blob)))
}

async fn try_lookup_build_script_result_with_fallthrough(
    state: &CoordinatorState,
    ns: &str,
    key: &str,
    session_id: &str,
    max_pin_bytes: Option<u64>,
    required_tier: Option<BuildScriptTier>,
) -> Result<Option<(BuildScriptResult, Option<InlineBlob>)>, Status> {
    if let Some(hit) = try_lookup_build_script_result_in(
        state,
        ns,
        ns,
        key,
        session_id,
        max_pin_bytes,
        required_tier,
    )
    .await?
    {
        return Ok(Some(hit));
    }
    if state.is_multi_tenant() && ns != PUBLIC_NAMESPACE {
        return try_lookup_build_script_result_in(
            state,
            ns,
            PUBLIC_NAMESPACE,
            key,
            session_id,
            max_pin_bytes,
            required_tier,
        )
        .await;
    }
    Ok(None)
}

#[tonic::async_trait]
impl BuildScriptCacheService for BuildScriptCacheServiceImpl {
    async fn get_build_script_manifest(
        &self,
        request: Request<GetBuildScriptManifestRequest>,
    ) -> Result<Response<GetBuildScriptManifestResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "BuildScriptCacheService/GetBuildScriptManifest",
        )?;
        require_not_suspended(&principal)?;
        require_min_client_version(&self.state, &principal, request.metadata())?;
        require_trial_within_limits(&self.state, &principal)?;
        let req = request.into_inner();
        let ns = principal_namespace(&principal);
        let max_pin_bytes = principal_max_pin_bytes(&principal);

        if req.tier1_manifest_key.is_empty() && req.tier2_manifest_key.is_empty() {
            return Err(Status::invalid_argument(
                "at least one of tier1_manifest_key or tier2_manifest_key must be non-empty",
            ));
        }
        if !req.tier1_manifest_key.is_empty() {
            CasStore::validate_digest(&req.tier1_manifest_key).map_err(cas_err_to_status)?;
        }
        if !req.tier2_manifest_key.is_empty() {
            CasStore::validate_digest(&req.tier2_manifest_key).map_err(cas_err_to_status)?;
        }

        let cache_epoch = self
            .state
            .action_cache
            .effective_epoch_for_namespace(ns, self.state.is_multi_tenant())
            .map_err(|e| Status::internal(e.to_string()))?;

        if self.state.config.max_cached_build_script_bytes == 0 {
            return Ok(Response::new(GetBuildScriptManifestResponse {
                cache_epoch,
                tier1_variants_zstd: Vec::new(),
                tier2_variants_zstd: Vec::new(),
                inline_fast_path_concrete_key: None,
                inline_fast_path_result: None,
                inline_tree_blob: None,
            }));
        }

        let state_c = Arc::clone(&self.state);
        let ns_owned = ns.to_string();
        let t1_key = req.tier1_manifest_key;
        let t2_key = req.tier2_manifest_key;
        let ((tier1_variants_zstd, first_tier1_variant), (tier2_variants_zstd, _)) =
            tokio::task::spawn_blocking(move || {
                let t1 = load_merged_variants(&state_c, &ns_owned, &t1_key, true)?;
                let t2 = load_merged_variants(&state_c, &ns_owned, &t2_key, false)?;
                Ok::<_, Status>((t1, t2))
            })
            .await
            .map_err(|e| Status::internal(format!("manifest lookup task failed: {e}")))??;

        let mut inline_fast_path_concrete_key = None;
        let mut inline_fast_path_result = None;
        let mut inline_tree_blob = None;

        if let Some(first) = first_tier1_variant
            && first.tier == BuildScriptTier::Tier1Portable as i32
            && first.observed_external_deps.is_empty()
            && first.watched_env_vars.is_empty()
            && !first.concrete_key.is_empty()
            && let Some((result, blob)) = try_lookup_build_script_result_with_fallthrough(
                &self.state,
                ns,
                &first.concrete_key,
                &req.session_id,
                max_pin_bytes,
                Some(BuildScriptTier::Tier1Portable),
            )
            .await?
        {
            inline_fast_path_concrete_key = Some(first.concrete_key);
            inline_fast_path_result = Some(result);
            inline_tree_blob = blob;
        }

        Ok(Response::new(GetBuildScriptManifestResponse {
            cache_epoch,
            tier1_variants_zstd,
            tier2_variants_zstd,
            inline_fast_path_concrete_key,
            inline_fast_path_result,
            inline_tree_blob,
        }))
    }

    async fn put_build_script_manifest(
        &self,
        request: Request<PutBuildScriptManifestRequest>,
    ) -> Result<Response<PutBuildScriptManifestResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "BuildScriptCacheService/PutBuildScriptManifest",
        )?;
        require_not_suspended(&principal)?;
        require_min_client_version(&self.state, &principal, request.metadata())?;
        require_trial_within_limits(&self.state, &principal)?;
        register_principal_cas_quota(&self.state, &principal);
        let req = request.into_inner();
        let ns = principal_namespace(&principal);

        CasStore::validate_digest(&req.manifest_key).map_err(cas_err_to_status)?;

        if !self.state.config.allow_client_build_script_cache_writes
            || self.state.config.max_cached_build_script_bytes == 0
        {
            return Ok(Response::new(PutBuildScriptManifestResponse {
                stored: false,
            }));
        }

        if req.variant_zstd.is_empty()
            || req.variant_zstd.len() > MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES
        {
            return Err(Status::invalid_argument(format!(
                "variant_zstd size {} must be in 1..={MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES}",
                req.variant_zstd.len()
            )));
        }

        let variant_zstd = req.variant_zstd;
        let variant_zstd = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, Status> {
            validate_and_decode_manifest_variant(&variant_zstd)?;
            Ok(variant_zstd)
        })
        .await
        .map_err(|e| Status::internal(format!("manifest variant validate task failed: {e}")))??;

        self.state
            .action_cache
            .merge_build_script_manifest_variant_in(ns, &req.manifest_key, variant_zstd)
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(PutBuildScriptManifestResponse {
            stored: true,
        }))
    }

    async fn get_build_script_result(
        &self,
        request: Request<GetBuildScriptResultRequest>,
    ) -> Result<Response<GetBuildScriptResultResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "BuildScriptCacheService/GetBuildScriptResult",
        )?;
        require_not_suspended(&principal)?;
        require_min_client_version(&self.state, &principal, request.metadata())?;
        require_trial_within_limits(&self.state, &principal)?;
        let req = request.into_inner();
        let ns = principal_namespace(&principal);
        let max_pin_bytes = principal_max_pin_bytes(&principal);
        CasStore::validate_digest(&req.concrete_key).map_err(cas_err_to_status)?;

        if self.state.config.max_cached_build_script_bytes == 0 {
            return Ok(Response::new(GetBuildScriptResultResponse {
                hit: false,
                result: None,
                inline_tree_blob: None,
            }));
        }

        let Some((result, inline_tree_blob)) = try_lookup_build_script_result_with_fallthrough(
            &self.state,
            ns,
            &req.concrete_key,
            &req.session_id,
            max_pin_bytes,
            None,
        )
        .await?
        else {
            return Ok(Response::new(GetBuildScriptResultResponse {
                hit: false,
                result: None,
                inline_tree_blob: None,
            }));
        };

        Ok(Response::new(GetBuildScriptResultResponse {
            hit: true,
            result: Some(result),
            inline_tree_blob,
        }))
    }

    async fn put_build_script_result(
        &self,
        request: Request<PutBuildScriptResultRequest>,
    ) -> Result<Response<PutBuildScriptResultResponse>, Status> {
        let principal = extract_principal(&request)?;
        require_roles(
            &principal,
            &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer],
            "BuildScriptCacheService/PutBuildScriptResult",
        )?;
        require_not_suspended(&principal)?;
        require_min_client_version(&self.state, &principal, request.metadata())?;
        require_trial_within_limits(&self.state, &principal)?;
        register_principal_cas_quota(&self.state, &principal);
        let req = request.into_inner();
        let ns = principal_namespace(&principal);
        let max_pin_bytes = principal_max_pin_bytes(&principal);
        CasStore::validate_digest(&req.concrete_key).map_err(cas_err_to_status)?;

        if !self.state.config.allow_client_build_script_cache_writes
            || self.state.config.max_cached_build_script_bytes == 0
        {
            return Ok(Response::new(PutBuildScriptResultResponse {
                stored: false,
            }));
        }

        let result = req
            .result
            .ok_or_else(|| Status::invalid_argument("missing result"))?;
        validate_build_script_result_structure(&result)?;
        validate_build_script_result_limits(
            &result,
            self.state.config.max_cached_build_script_bytes,
        )?;

        let (_inline_pin, uploaded_inline) = if let Some(inline) = req.inline_tree_blob {
            if inline.is_zstd {
                return Err(Status::invalid_argument(
                    "inline_tree_blob must be raw zstd-at-rest bytes (is_zstd = false)",
                ));
            }
            if inline.digest != result.out_dir_tree_digest {
                return Err(Status::invalid_argument(
                    "inline_tree_blob digest does not match out_dir_tree_digest",
                ));
            }
            if result.out_dir_tree_size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64 {
                return Err(Status::invalid_argument(format!(
                    "inline_tree_blob size {} exceeds MAX_INLINE_OUTPUT_FILE_BYTES ({MAX_INLINE_OUTPUT_FILE_BYTES})",
                    result.out_dir_tree_size_bytes
                )));
            }
            if inline.data.len() > MAX_INLINE_OUTPUT_FILE_BYTES {
                return Err(Status::invalid_argument(format!(
                    "inline_tree_blob wire size {} exceeds MAX_INLINE_OUTPUT_FILE_BYTES ({MAX_INLINE_OUTPUT_FILE_BYTES})",
                    inline.data.len()
                )));
            }
            if inline.data.len() as u64 != result.out_dir_tree_size_bytes {
                return Err(Status::invalid_argument(format!(
                    "inline_tree_blob length {} does not match out_dir_tree_size_bytes {}",
                    inline.data.len(),
                    result.out_dir_tree_size_bytes
                )));
            }

            let cas = Arc::clone(&self.state.cas);
            let admin_events = Arc::clone(&self.state.admin_events);
            let expected_digest = result.out_dir_tree_digest.clone();
            let expected_size = result.out_dir_tree_size_bytes;
            let pin = tokio::task::spawn_blocking(move || -> Result<PinGuard, Status> {
                let (_digest, bytes) =
                    decode_inline_blob(inline, MAX_INLINE_OUTPUT_FILE_BYTES)
                        .map_err(cas_err_to_status)?;
                if bytes.len() as u64 != expected_size {
                    return Err(Status::invalid_argument(format!(
                        "decoded inline_tree_blob length {} does not match out_dir_tree_size_bytes {expected_size}",
                        bytes.len()
                    )));
                }
                let (_d, pin) = cas
                    .put_bytes_and_pin(Some(&expected_digest), false, &bytes, CAS_PIN_GRACE)
                    .map_err(|err| {
                        cas_err_to_status_recorded(
                            &admin_events,
                            "put_build_script_result CAS put",
                            err,
                        )
                    })?;
                Ok(pin)
            })
            .await
            .map_err(|e| Status::internal(format!("inline tree blob store task failed: {e}")))??;

            record_visibility_blob_status(
                &self.state,
                ns,
                &result.out_dir_tree_digest,
                result.out_dir_tree_size_bytes,
            )?;
            self.state
                .usage
                .record_cas_upload(ns, result.out_dir_tree_size_bytes);
            self.state.enqueue_s3_spill(
                result.out_dir_tree_digest.clone(),
                result.out_dir_tree_size_bytes,
            );
            (Some(pin), true)
        } else if !is_digest_visible_to(&self.state, ns, &result.out_dir_tree_digest) {
            return Err(Status::failed_precondition(
                "build script tree blob missing from CAS",
            ));
        } else {
            (None, false)
        };

        let pin_guard = match self
            .state
            .pin_or_verify_blob_any_tier(&result.out_dir_tree_digest, CAS_PIN_GRACE)
        {
            Ok((guard, actual_size)) if actual_size == result.out_dir_tree_size_bytes => guard,
            Ok(_) => {
                return Err(Status::invalid_argument(
                    "out_dir_tree_size_bytes mismatch with CAS",
                ));
            }
            Err(CasError::NotFound(_)) => {
                return Err(Status::failed_precondition(
                    "build script tree blob missing from CAS",
                ));
            }
            Err(err) => {
                return Err(cas_err_to_status_recorded(
                    &self.state.admin_events,
                    "put_build_script_result CAS verify",
                    err,
                ));
            }
        };

        self.state
            .action_cache
            .put_build_script_result_in(ns, &req.concrete_key, &result)
            .map_err(|e| Status::internal(e.to_string()))?;

        if !req.session_id.is_empty() {
            self.state.pin_digests_for_session_in(
                ns,
                &req.session_id,
                max_pin_bytes,
                std::iter::once(result.out_dir_tree_digest.as_str()),
            );
        }

        if uploaded_inline {
            post_record_visibility_quota_check(
                &self.state,
                ns,
                vec![result.out_dir_tree_digest.clone()],
            )
            .await;
        }
        drop(pin_guard);
        drop(_inline_pin);
        Ok(Response::new(PutBuildScriptResultResponse {
            stored: true,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action_cache::LEGACY_NAMESPACE;
    use crate::cas::encode_blob_chunks;
    use crate::config::Config;
    use crate::coordinator::auth::{AuthRole, CreateTokenParams};
    use crate::coordinator::service::serve_coordinator_on_listener;
    use crate::proto::build_script_cache_service_client::BuildScriptCacheServiceClient;
    use crate::proto::cas_service_client::CasServiceClient;
    use crate::proto::{
        BuildScriptDepRootPath, BuildScriptDirListing, BuildScriptFileExists,
        BuildScriptPathExecutable, BuildScriptPathMissing, BuildScriptSymlinkTarget,
        MAX_GRPC_MESSAGE_BYTES, ReleaseSessionLeaseRequest, RenewSessionLeaseRequest,
    };
    use crate::transport::BearerAuthInterceptor;
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;
    use tonic::Code;
    use tonic::service::interceptor::InterceptedService;
    use tonic::transport::{Channel, Endpoint};

    struct TestCoordinator {
        _dir: TempDir,
        state: Arc<CoordinatorState>,
        channel: Channel,
        server_task: JoinHandle<()>,
    }

    impl Drop for TestCoordinator {
        fn drop(&mut self) {
            self.server_task.abort();
        }
    }

    async fn spawn_test_coordinator_with_config(
        mutate: impl FnOnce(&mut Config),
    ) -> TestCoordinator {
        let dir = TempDir::new().unwrap();
        let mut config = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        mutate(&mut config);
        let state = CoordinatorState::open(&config).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        let channel = Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();

        TestCoordinator {
            _dir: dir,
            state,
            channel,
            server_task,
        }
    }

    fn bs_client(ch: Channel) -> BuildScriptCacheServiceClient<Channel> {
        BuildScriptCacheServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn cas_client(ch: Channel) -> CasServiceClient<Channel> {
        CasServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn encode_variant_zstd(variant: &BuildScriptManifestVariant) -> Vec<u8> {
        zstd::stream::encode_all(variant.encode_to_vec().as_slice(), 3).unwrap()
    }

    fn fake_zstd_mrtb0001(tag: &[u8]) -> (Vec<u8>, String, u64) {
        let mut raw_mrtb = b"MRTB0001".to_vec();
        raw_mrtb.extend_from_slice(&(tag.len() as u32).to_le_bytes());
        raw_mrtb.extend_from_slice(tag);
        let zstd_bytes = zstd::stream::encode_all(raw_mrtb.as_slice(), 3).unwrap();
        let digest = blake3::hash(&zstd_bytes).to_hex().to_string();
        (zstd_bytes, digest, raw_mrtb.len() as u64)
    }

    fn sample_digest(label: &[u8]) -> String {
        blake3::hash(label).to_hex().to_string()
    }

    fn sample_result(
        zstd_bytes: &[u8],
        digest: &str,
        uncompressed_bytes: u64,
        tier: BuildScriptTier,
    ) -> BuildScriptResult {
        BuildScriptResult {
            exit_code: 0,
            canonical_stdout: b"cargo:rustc-cfg=feature=\"fast\"\n".to_vec(),
            canonical_stderr: Vec::new(),
            out_dir_tree_digest: digest.to_string(),
            out_dir_tree_size_bytes: zstd_bytes.len() as u64,
            out_dir_uncompressed_bytes: uncompressed_bytes,
            empty_dirs: vec!["empty_sub".to_string()],
            rewrite_rel_paths: vec!["generated.rs".to_string()],
            tier: tier as i32,
        }
    }

    #[tokio::test]
    async fn build_script_service_tier1_1rtt_fast_path_and_inline_zstd_at_rest_roundtrip() {
        let coord = spawn_test_coordinator_with_config(|_| {}).await;
        let mut bs = bs_client(coord.channel.clone());

        let (zstd_bytes, tree_digest, raw_len) = fake_zstd_mrtb0001(b"tier1-payload");
        let manifest_key = sample_digest(b"t1-manifest-1");
        let concrete_key = sample_digest(b"t1-concrete-1");
        let result = sample_result(
            &zstd_bytes,
            &tree_digest,
            raw_len,
            BuildScriptTier::Tier1Portable,
        );

        let put_res = bs
            .put_build_script_result(PutBuildScriptResultRequest {
                concrete_key: concrete_key.clone(),
                result: Some(result.clone()),
                inline_tree_blob: Some(InlineBlob {
                    digest: tree_digest.clone(),
                    data: zstd_bytes.clone(),
                    is_zstd: false,
                    raw_len: 0,
                }),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(put_res.stored);

        let variant_zstd = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: Vec::new(),
            concrete_key: concrete_key.clone(),
        });
        let put_man = bs
            .put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: variant_zstd.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(put_man.stored);

        let man_resp = bs
            .get_build_script_manifest(GetBuildScriptManifestRequest {
                tier1_manifest_key: manifest_key.clone(),
                tier2_manifest_key: String::new(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();

        assert!(!man_resp.cache_epoch.is_empty());
        assert_eq!(man_resp.tier1_variants_zstd, vec![variant_zstd]);
        assert!(man_resp.tier2_variants_zstd.is_empty());
        assert_eq!(
            man_resp.inline_fast_path_concrete_key.as_deref(),
            Some(concrete_key.as_str())
        );
        assert_eq!(man_resp.inline_fast_path_result, Some(result.clone()));
        let inline = man_resp.inline_tree_blob.unwrap();
        assert!(!inline.is_zstd);
        assert_eq!(inline.digest, tree_digest);
        assert_eq!(inline.data, zstd_bytes);

        let get_res = bs
            .get_build_script_result(GetBuildScriptResultRequest {
                concrete_key: concrete_key.clone(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(get_res.hit);
        assert_eq!(get_res.result, Some(result));
        let res_inline = get_res.inline_tree_blob.unwrap();
        assert!(!res_inline.is_zstd);
        assert_eq!(res_inline.data, zstd_bytes);
    }

    #[tokio::test]
    async fn build_script_service_multi_tenant_isolation_merged_reads_and_no_cas_oracle() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();
        let acme_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "acme".to_string(),
            })
            .unwrap();
        let globex_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("globex".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "globex".to_string(),
            })
            .unwrap();
        let pw_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Prewarmer,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "pw".to_string(),
            })
            .unwrap();

        let interceptor_for = |secret: &crate::transport::AuthTokenSecret| {
            BearerAuthInterceptor::from_optional_token(Some(secret)).unwrap()
        };
        let mut acme_bs = BuildScriptCacheServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&acme_tok.plaintext_token),
        ));
        let mut globex_bs = BuildScriptCacheServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&globex_tok.plaintext_token),
        ));
        let mut pw_bs = BuildScriptCacheServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&pw_tok.plaintext_token),
        ));

        // 1. Tenant A (acme) uploads private result + manifest variant.
        let (acme_zstd, acme_digest, acme_raw_len) = fake_zstd_mrtb0001(b"acme-secret-tree");
        let acme_manifest_key = sample_digest(b"shared-or-acme-manifest");
        let acme_concrete_key = sample_digest(b"acme-private-concrete");
        let acme_result = sample_result(
            &acme_zstd,
            &acme_digest,
            acme_raw_len,
            BuildScriptTier::Tier1Portable,
        );
        assert!(
            acme_bs
                .put_build_script_result(PutBuildScriptResultRequest {
                    concrete_key: acme_concrete_key.clone(),
                    result: Some(acme_result.clone()),
                    inline_tree_blob: Some(InlineBlob {
                        digest: acme_digest.clone(),
                        data: acme_zstd.clone(),
                        is_zstd: false,
                        raw_len: 0,
                    }),
                    session_id: String::new(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );
        let acme_variant = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: Vec::new(),
            concrete_key: acme_concrete_key.clone(),
        });
        assert!(
            acme_bs
                .put_build_script_manifest(PutBuildScriptManifestRequest {
                    manifest_key: acme_manifest_key.clone(),
                    variant_zstd: acme_variant.clone(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );

        // Tenant B (globex) cannot see Tenant A's result or manifest.
        let globex_res_miss = globex_bs
            .get_build_script_result(GetBuildScriptResultRequest {
                concrete_key: acme_concrete_key.clone(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!globex_res_miss.hit);

        let globex_man_miss = globex_bs
            .get_build_script_manifest(GetBuildScriptManifestRequest {
                tier1_manifest_key: acme_manifest_key.clone(),
                tier2_manifest_key: String::new(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(globex_man_miss.tier1_variants_zstd.is_empty());
        assert!(globex_man_miss.inline_fast_path_result.is_none());

        // Anti-CAS oracle: Tenant B cannot call PutBuildScriptResult referencing Tenant A's CAS digest.
        let missing_digest = sample_digest(b"definitely-missing");
        let err_absent = globex_bs
            .put_build_script_result(PutBuildScriptResultRequest {
                concrete_key: sample_digest(b"globex-probe-absent"),
                result: Some(sample_result(
                    &acme_zstd,
                    &missing_digest,
                    acme_raw_len,
                    BuildScriptTier::Tier1Portable,
                )),
                inline_tree_blob: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        let err_acme_blob = globex_bs
            .put_build_script_result(PutBuildScriptResultRequest {
                concrete_key: sample_digest(b"globex-probe-acme"),
                result: Some(acme_result.clone()),
                inline_tree_blob: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err_absent.code(), Code::FailedPrecondition);
        assert_eq!(err_acme_blob.code(), Code::FailedPrecondition);
        assert_eq!(err_absent.message(), err_acme_blob.message());

        // 2. Prewarmer uploads PUBLIC_NAMESPACE Tier 1 result + variant;
        //    Tenant A with a different private watched-env variant sees merged [tenant_a, prewarmer]
        //    and inline_fast_path_result is NOT populated because #0 is watched-env!
        let merged_manifest_key = sample_digest(b"merged-t1-manifest");
        let (pw_zstd, pw_digest, pw_raw_len) = fake_zstd_mrtb0001(b"public-prewarmed-tree");
        let pw_concrete_key = sample_digest(b"public-t1-concrete");
        let pw_result = sample_result(
            &pw_zstd,
            &pw_digest,
            pw_raw_len,
            BuildScriptTier::Tier1Portable,
        );
        assert!(
            pw_bs
                .put_build_script_result(PutBuildScriptResultRequest {
                    concrete_key: pw_concrete_key.clone(),
                    result: Some(pw_result.clone()),
                    inline_tree_blob: Some(InlineBlob {
                        digest: pw_digest.clone(),
                        data: pw_zstd.clone(),
                        is_zstd: false,
                        raw_len: 0,
                    }),
                    session_id: String::new(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );
        let pw_variant = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: Vec::new(),
            concrete_key: pw_concrete_key.clone(),
        });
        assert!(
            pw_bs
                .put_build_script_manifest(PutBuildScriptManifestRequest {
                    manifest_key: merged_manifest_key.clone(),
                    variant_zstd: pw_variant.clone(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );

        let acme_env_variant = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: vec!["OPENSSL_DIR".to_string()],
            observed_external_deps: Vec::new(),
            concrete_key: String::new(),
        });
        assert!(
            acme_bs
                .put_build_script_manifest(PutBuildScriptManifestRequest {
                    manifest_key: merged_manifest_key.clone(),
                    variant_zstd: acme_env_variant.clone(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );

        let acme_merged = acme_bs
            .get_build_script_manifest(GetBuildScriptManifestRequest {
                tier1_manifest_key: merged_manifest_key.clone(),
                tier2_manifest_key: String::new(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            acme_merged.tier1_variants_zstd,
            vec![acme_env_variant, pw_variant.clone()]
        );
        assert!(acme_merged.inline_fast_path_result.is_none());
        assert!(acme_merged.inline_fast_path_concrete_key.is_none());

        // 3. When #0 is a 0-dep/0-env Tier 1 variant whose tenant result row is missing,
        //    fast path falls through to PUBLIC_NAMESPACE.
        let fallthrough_manifest_key = sample_digest(b"fallthrough-t1-manifest");
        assert!(
            pw_bs
                .put_build_script_manifest(PutBuildScriptManifestRequest {
                    manifest_key: fallthrough_manifest_key.clone(),
                    variant_zstd: pw_variant.clone(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );
        assert!(
            acme_bs
                .put_build_script_manifest(PutBuildScriptManifestRequest {
                    manifest_key: fallthrough_manifest_key.clone(),
                    variant_zstd: pw_variant.clone(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );
        let acme_fallthrough = acme_bs
            .get_build_script_manifest(GetBuildScriptManifestRequest {
                tier1_manifest_key: fallthrough_manifest_key.clone(),
                tier2_manifest_key: String::new(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        // Exact byte deduplication across tenant + public produces 1 variant.
        assert_eq!(acme_fallthrough.tier1_variants_zstd, vec![pw_variant]);
        assert_eq!(
            acme_fallthrough.inline_fast_path_concrete_key.as_deref(),
            Some(pw_concrete_key.as_str())
        );
        assert_eq!(acme_fallthrough.inline_fast_path_result, Some(pw_result));
    }

    #[tokio::test]
    async fn build_script_service_rejects_invalid_payloads_bombs_cargo_error_is_zstd_and_tier2_under_tier1()
     {
        let coord = spawn_test_coordinator_with_config(|_| {}).await;
        let mut bs = bs_client(coord.channel.clone());

        let (zstd_bytes, tree_digest, raw_len) = fake_zstd_mrtb0001(b"valid-payload");
        let valid_inline = InlineBlob {
            digest: tree_digest.clone(),
            data: zstd_bytes.clone(),
            is_zstd: false,
            raw_len: 0,
        };

        // 1. cargo::error= in canonical_stdout with exit_code == 0.
        let mut bad_err_stdout = sample_result(
            &zstd_bytes,
            &tree_digest,
            raw_len,
            BuildScriptTier::Tier1Portable,
        );
        bad_err_stdout.canonical_stdout = b"cargo:warning=ok\ncargo::error=boom\r\n".to_vec();
        let err = bs
            .put_build_script_result(PutBuildScriptResultRequest {
                concrete_key: sample_digest(b"k-cargo-err"),
                result: Some(bad_err_stdout),
                inline_tree_blob: Some(valid_inline.clone()),
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // 2. inline_tree_blob.is_zstd == true rejected.
        let err = bs
            .put_build_script_result(PutBuildScriptResultRequest {
                concrete_key: sample_digest(b"k-is-zstd"),
                result: Some(sample_result(
                    &zstd_bytes,
                    &tree_digest,
                    raw_len,
                    BuildScriptTier::Tier1Portable,
                )),
                inline_tree_blob: Some(InlineBlob {
                    digest: tree_digest.clone(),
                    data: zstd_bytes.clone(),
                    is_zstd: true,
                    raw_len: zstd_bytes.len() as u64,
                }),
                session_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        let manifest_key = sample_digest(b"validation-manifest");

        // 3. Tier1Portable with non-empty observed_external_deps rejected.
        let bad_t1_deps = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: vec![BuildScriptExternalDep {
                kind: Some(build_script_external_dep::Kind::PathMissing(
                    BuildScriptPathMissing {
                        path_spec: Some(BuildScriptPathSpec {
                            kind: Some(build_script_path_spec::Kind::AbsolutePath(
                                "/nonexistent".to_string(),
                            )),
                        }),
                        follow_symlinks: false,
                    },
                )),
            }],
            concrete_key: String::new(),
        });
        assert_eq!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: bad_t1_deps,
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        // 4. Non-empty concrete_key on watched-env or Tier2Observed rejected.
        let bad_t1_env_key = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: vec!["FOO".to_string()],
            observed_external_deps: Vec::new(),
            concrete_key: sample_digest(b"forbidden"),
        });
        assert_eq!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: bad_t1_env_key,
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );
        let bad_t2_key = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: Vec::new(),
            concrete_key: sample_digest(b"forbidden-t2"),
        });
        assert_eq!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: bad_t2_key,
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        // 5. Empty concrete_key on 0-dep/0-env Tier1Portable rejected.
        let bad_t1_empty_key = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: Vec::new(),
            concrete_key: String::new(),
        });
        assert_eq!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: bad_t1_empty_key,
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        // 6. DepRoot env_key="DEP_", relative AbsolutePath, DepRoot.rel_path="../escape", while rel_path="" succeeds!
        let bad_dep_prefix = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: vec![BuildScriptExternalDep {
                kind: Some(build_script_external_dep::Kind::DirExists(
                    BuildScriptPathSpec {
                        kind: Some(build_script_path_spec::Kind::DepRoot(
                            BuildScriptDepRootPath {
                                env_key: "DEP_".to_string(),
                                rel_path: String::new(),
                            },
                        )),
                    },
                )),
            }],
            concrete_key: String::new(),
        });
        assert_eq!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: bad_dep_prefix,
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        let bad_rel_abs = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: vec![BuildScriptExternalDep {
                kind: Some(build_script_external_dep::Kind::DirExists(
                    BuildScriptPathSpec {
                        kind: Some(build_script_path_spec::Kind::AbsolutePath(
                            "relative/path".to_string(),
                        )),
                    },
                )),
            }],
            concrete_key: String::new(),
        });
        assert_eq!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: bad_rel_abs,
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        let bad_dep_escape = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: vec![BuildScriptExternalDep {
                kind: Some(build_script_external_dep::Kind::DirExists(
                    BuildScriptPathSpec {
                        kind: Some(build_script_path_spec::Kind::DepRoot(
                            BuildScriptDepRootPath {
                                env_key: "DEP_OPENSSL_INCLUDE".to_string(),
                                rel_path: "../escape".to_string(),
                            },
                        )),
                    },
                )),
            }],
            concrete_key: String::new(),
        });
        assert_eq!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: bad_dep_escape,
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        let good_dep_root_empty_rel = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: vec![
                BuildScriptExternalDep {
                    kind: Some(build_script_external_dep::Kind::DirExists(
                        BuildScriptPathSpec {
                            kind: Some(build_script_path_spec::Kind::DepRoot(
                                BuildScriptDepRootPath {
                                    env_key: "DEP_OPENSSL_INCLUDE".to_string(),
                                    rel_path: String::new(),
                                },
                            )),
                        },
                    )),
                },
                BuildScriptExternalDep {
                    kind: Some(build_script_external_dep::Kind::FileExists(
                        BuildScriptFileExists {
                            path_spec: Some(BuildScriptPathSpec {
                                kind: Some(build_script_path_spec::Kind::AbsolutePath(
                                    "/usr/include/zlib.h".to_string(),
                                )),
                            }),
                            blake3_digest: vec![0x11u8; 32],
                        },
                    )),
                },
                BuildScriptExternalDep {
                    kind: Some(build_script_external_dep::Kind::SymlinkTarget(
                        BuildScriptSymlinkTarget {
                            path_spec: Some(BuildScriptPathSpec {
                                kind: Some(build_script_path_spec::Kind::AbsolutePath(
                                    "/usr/bin/cc".to_string(),
                                )),
                            }),
                            target: "gcc".to_string(),
                        },
                    )),
                },
                BuildScriptExternalDep {
                    kind: Some(build_script_external_dep::Kind::DirListing(
                        BuildScriptDirListing {
                            path_spec: Some(BuildScriptPathSpec {
                                kind: Some(build_script_path_spec::Kind::AbsolutePath(
                                    "/usr/include".to_string(),
                                )),
                            }),
                            sorted_names_blake3: vec![0x22u8; 32],
                        },
                    )),
                },
            ],
            concrete_key: String::new(),
        });
        assert!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: sample_digest(b"valid-t2-manifest"),
                variant_zstd: good_dep_root_empty_rel,
            })
            .await
            .unwrap()
            .into_inner()
            .stored
        );

        // 7. PathExecutable.name = "../sh" rejected.
        let bad_exec_name = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: vec![BuildScriptExternalDep {
                kind: Some(build_script_external_dep::Kind::PathExecutable(
                    BuildScriptPathExecutable {
                        name: "../sh".to_string(),
                        resolved_path: None,
                        blake3_digest: None,
                    },
                )),
            }],
            concrete_key: String::new(),
        });
        assert_eq!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: bad_exec_name,
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        // 8. PathExecutable exceeding caps (> 16_384 missing or > 8_192 existing) rejected.
        let too_many_missing_execs = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: vec![
                BuildScriptExternalDep {
                    kind: Some(build_script_external_dep::Kind::PathExecutable(
                        BuildScriptPathExecutable {
                            name: "tool".to_string(),
                            resolved_path: None,
                            blake3_digest: None,
                        },
                    )),
                };
                MAX_BUILD_SCRIPT_EXTERNAL_MISSING_PATHS + 1
            ],
            concrete_key: String::new(),
        });
        assert_eq!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: too_many_missing_execs,
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        let too_many_existing_execs = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: vec![
                BuildScriptExternalDep {
                    kind: Some(build_script_external_dep::Kind::PathExecutable(
                        BuildScriptPathExecutable {
                            name: "tool".to_string(),
                            resolved_path: Some("/usr/bin/tool".to_string()),
                            blake3_digest: Some(vec![0x33u8; 32]),
                        },
                    )),
                };
                MAX_BUILD_SCRIPT_EXTERNAL_EXISTING_FILES + 1
            ],
            concrete_key: String::new(),
        });
        assert_eq!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: too_many_existing_execs,
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        // 9. Oversize compressed variant (> 512 KiB) rejected.
        let oversize_compressed = vec![0u8; MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES + 1];
        assert_eq!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: oversize_compressed,
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        // 10. Zstd decompression bomb (> 2 MiB uncompressed from < 1 KiB compressed) rejected.
        let bomb_raw = vec![b'A'; MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES + 4096];
        let bomb_zstd = zstd::stream::encode_all(bomb_raw.as_slice(), 19).unwrap();
        assert!(bomb_zstd.len() < 1024);
        assert_eq!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: manifest_key.clone(),
                variant_zstd: bomb_zstd,
            })
            .await
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        // 11. R8-m3 filtering: store a valid Tier2Observed variant under tier1_manifest_key via PutBuildScriptManifest
        //     and assert GetBuildScriptManifest omits it from tier1_variants_zstd and does not populate fast path.
        let r8_t1_key = sample_digest(b"r8-m3-t1-key");
        let t2_smuggled = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: Vec::new(),
            concrete_key: String::new(),
        });
        assert!(
            bs.put_build_script_manifest(PutBuildScriptManifestRequest {
                manifest_key: r8_t1_key.clone(),
                variant_zstd: t2_smuggled,
            })
            .await
            .unwrap()
            .into_inner()
            .stored
        );
        let r8_resp = bs
            .get_build_script_manifest(GetBuildScriptManifestRequest {
                tier1_manifest_key: r8_t1_key,
                tier2_manifest_key: String::new(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(r8_resp.tier1_variants_zstd.is_empty());
        assert!(r8_resp.inline_fast_path_result.is_none());

        // 12. allow_client_build_script_cache_writes = false returns stored: false.
        let coord_no_writes = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.allow_client_build_script_cache_writes = false;
        })
        .await;
        let mut bs_no_writes = bs_client(coord_no_writes.channel.clone());
        let valid_variant = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: Vec::new(),
            concrete_key: sample_digest(b"c-key"),
        });
        assert!(
            !bs_no_writes
                .put_build_script_manifest(PutBuildScriptManifestRequest {
                    manifest_key: sample_digest(b"m-key"),
                    variant_zstd: valid_variant,
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );
        assert!(
            !bs_no_writes
                .put_build_script_result(PutBuildScriptResultRequest {
                    concrete_key: sample_digest(b"c-key"),
                    result: Some(sample_result(
                        &zstd_bytes,
                        &tree_digest,
                        raw_len,
                        BuildScriptTier::Tier1Portable,
                    )),
                    inline_tree_blob: Some(valid_inline.clone()),
                    session_id: String::new(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );

        // 13. max_cached_build_script_bytes = 0 returns miss without deleting pre-existing valid rows!
        let dir = TempDir::new().unwrap();
        let pre_key = sample_digest(b"prepopulated-bs-key");
        let pre_man_key = sample_digest(b"prepopulated-man-key");
        {
            let mut cfg = Config {
                data_dir: Some(dir.path().to_path_buf()),
                ..Config::default()
            };
            cfg.coordinator.max_cached_build_script_bytes = 1024 * 1024;
            let state = CoordinatorState::open(&cfg).unwrap();
            let _pin = state
                .cas
                .put_bytes_and_pin(Some(&tree_digest), false, &zstd_bytes, CAS_PIN_GRACE)
                .unwrap();
            state
                .action_cache
                .put_build_script_result_in(
                    LEGACY_NAMESPACE,
                    &pre_key,
                    &sample_result(
                        &zstd_bytes,
                        &tree_digest,
                        raw_len,
                        BuildScriptTier::Tier1Portable,
                    ),
                )
                .unwrap();
            state
                .action_cache
                .merge_build_script_manifest_variant_in(
                    LEGACY_NAMESPACE,
                    &pre_man_key,
                    encode_variant_zstd(&BuildScriptManifestVariant {
                        tier: BuildScriptTier::Tier1Portable as i32,
                        watched_env_vars: Vec::new(),
                        observed_external_deps: Vec::new(),
                        concrete_key: pre_key.clone(),
                    }),
                )
                .unwrap();
        }
        {
            let mut cfg = Config {
                data_dir: Some(dir.path().to_path_buf()),
                ..Config::default()
            };
            cfg.coordinator.max_cached_build_script_bytes = 0;
            let state = CoordinatorState::open(&cfg).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_state = Arc::clone(&state);
            let server_task = tokio::spawn(async move {
                let _ = serve_coordinator_on_listener(listener, server_state).await;
            });
            let channel = Endpoint::from_shared(format!("http://{addr}"))
                .unwrap()
                .connect()
                .await
                .unwrap();
            let mut bs_zero = bs_client(channel);
            let res_miss = bs_zero
                .get_build_script_result(GetBuildScriptResultRequest {
                    concrete_key: pre_key.clone(),
                    session_id: String::new(),
                })
                .await
                .unwrap()
                .into_inner();
            assert!(!res_miss.hit);
            let man_miss = bs_zero
                .get_build_script_manifest(GetBuildScriptManifestRequest {
                    tier1_manifest_key: pre_man_key.clone(),
                    tier2_manifest_key: String::new(),
                    session_id: String::new(),
                })
                .await
                .unwrap()
                .into_inner();
            assert!(!man_miss.cache_epoch.is_empty());
            assert!(man_miss.tier1_variants_zstd.is_empty());
            assert!(man_miss.inline_fast_path_result.is_none());
            // Confirm rows were NOT deleted!
            assert!(
                state
                    .action_cache
                    .get_build_script_result_in(LEGACY_NAMESPACE, &pre_key)
                    .unwrap()
                    .is_some()
            );
            assert!(
                !state
                    .action_cache
                    .get_build_script_manifest_in(LEGACY_NAMESPACE, &pre_man_key)
                    .unwrap()
                    .is_empty()
            );
            server_task.abort();
        }
        // 14. Lowering max_cached_build_script_bytes to a small non-zero cap (16 bytes) returns miss
        //     without deleting pre-existing valid rows!
        {
            let mut cfg = Config {
                data_dir: Some(dir.path().to_path_buf()),
                ..Config::default()
            };
            cfg.coordinator.max_cached_build_script_bytes = 16;
            let state = CoordinatorState::open(&cfg).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_state = Arc::clone(&state);
            let server_task = tokio::spawn(async move {
                let _ = serve_coordinator_on_listener(listener, server_state).await;
            });
            let channel = Endpoint::from_shared(format!("http://{addr}"))
                .unwrap()
                .connect()
                .await
                .unwrap();
            let mut bs_small = bs_client(channel);
            let res_miss = bs_small
                .get_build_script_result(GetBuildScriptResultRequest {
                    concrete_key: pre_key.clone(),
                    session_id: String::new(),
                })
                .await
                .unwrap()
                .into_inner();
            assert!(!res_miss.hit);
            let man_miss = bs_small
                .get_build_script_manifest(GetBuildScriptManifestRequest {
                    tier1_manifest_key: pre_man_key.clone(),
                    tier2_manifest_key: String::new(),
                    session_id: String::new(),
                })
                .await
                .unwrap()
                .into_inner();
            assert_eq!(man_miss.tier1_variants_zstd.len(), 1);
            assert!(man_miss.inline_fast_path_result.is_none());
            assert!(
                state
                    .action_cache
                    .get_build_script_result_in(LEGACY_NAMESPACE, &pre_key)
                    .unwrap()
                    .is_some()
            );
            server_task.abort();
        }
    }

    #[tokio::test]
    async fn build_script_service_non_inline_session_pinning_and_stale_cas_eviction() {
        let coord = spawn_test_coordinator_with_config(|_| {}).await;
        let mut bs = bs_client(coord.channel.clone());
        let mut cas = cas_client(coord.channel.clone());

        // Create a large (> 256 KiB) zstd-at-rest blob so it cannot be inlined.
        let mut raw_mrtb = b"MRTB0001".to_vec();
        raw_mrtb.resize(8 + MAX_INLINE_OUTPUT_FILE_BYTES + 32_768, 0);
        // Fill with pseudo-random bytes so compressed size also exceeds 256 KiB.
        let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
        for b in &mut raw_mrtb[8..] {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *b = (rng >> 24) as u8;
        }
        let zstd_large = zstd::stream::encode_all(raw_mrtb.as_slice(), 1).unwrap();
        assert!(zstd_large.len() > MAX_INLINE_OUTPUT_FILE_BYTES);
        let large_digest = blake3::hash(&zstd_large).to_hex().to_string();

        let chunks = encode_blob_chunks(&large_digest, &zstd_large).unwrap();
        cas.upload_blob(tokio_stream::iter(chunks)).await.unwrap();

        let concrete_key = sample_digest(b"large-bs-concrete");
        let result = sample_result(
            &zstd_large,
            &large_digest,
            raw_mrtb.len() as u64,
            BuildScriptTier::Tier2Observed,
        );
        assert!(
            bs.put_build_script_result(PutBuildScriptResultRequest {
                concrete_key: concrete_key.clone(),
                result: Some(result.clone()),
                inline_tree_blob: None,
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner()
            .stored
        );

        // Establish session lease and fetch via GetBuildScriptResult -> pins blob to session.
        cas.renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-bs-large".to_string(),
        })
        .await
        .unwrap();
        assert_eq!(coord.state.session_lease_pinned_bytes(), 0);

        let get_resp = bs
            .get_build_script_result(GetBuildScriptResultRequest {
                concrete_key: concrete_key.clone(),
                session_id: "sess-bs-large".to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(get_resp.hit);
        assert_eq!(get_resp.result, Some(result));
        assert!(get_resp.inline_tree_blob.is_none());
        assert_eq!(
            coord.state.session_lease_pinned_bytes(),
            zstd_large.len() as u64
        );

        // Pinned blob survives eviction past CAS_PIN_GRACE.
        let past_grace = std::time::Instant::now() + Duration::from_secs(120);
        assert_eq!(coord.state.cas.evict_to_bytes_at(0, past_grace), 0);
        assert_eq!(coord.state.cas.stats().blob_count, 1);

        // Release session lease -> CAS eviction removes the blob.
        cas.release_session_lease(ReleaseSessionLeaseRequest {
            session_id: "sess-bs-large".to_string(),
        })
        .await
        .unwrap();
        assert_eq!(coord.state.session_lease_pinned_bytes(), 0);
        assert_eq!(coord.state.cas.evict_to_bytes_at(0, past_grace), 1);
        assert_eq!(coord.state.cas.stats().blob_count, 0);

        // Next lookup detects missing CAS blob -> returns miss AND evicts stale AC row.
        let stale_resp = bs
            .get_build_script_result(GetBuildScriptResultRequest {
                concrete_key: concrete_key.clone(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!stale_resp.hit);
        assert!(
            coord
                .state
                .action_cache
                .get_build_script_result_in(LEGACY_NAMESPACE, &concrete_key)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn build_script_service_auth_roles_dual_key_fallthrough_and_put_mismatches() {
        let coord = spawn_test_coordinator_with_config(|cfg| {
            cfg.coordinator.multi_tenant = true;
        })
        .await;
        let store = coord.state.auth_store.as_ref().unwrap();
        let acme_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("acme".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "acme".to_string(),
            })
            .unwrap();
        let susp_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some("suspended-co".to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "susp".to_string(),
            })
            .unwrap();
        store.set_tenant_suspended("suspended-co", true).unwrap();
        let pw_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Prewarmer,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "pw".to_string(),
            })
            .unwrap();
        let worker_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Worker,
                tenant_id: None,
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: Some("w-".to_string()),
                quotas: None,
                expires_at_unix_secs: None,
                label: "worker".to_string(),
            })
            .unwrap();
        let admin_tok = store
            .create_token(CreateTokenParams {
                role: AuthRole::Admin,
                tenant_id: None,
                allowed_pools: Vec::new(),
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "admin".to_string(),
            })
            .unwrap();

        let interceptor_for = |secret: &crate::transport::AuthTokenSecret| {
            BearerAuthInterceptor::from_optional_token(Some(secret)).unwrap()
        };
        let mut acme_bs = BuildScriptCacheServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&acme_tok.plaintext_token),
        ));
        let mut susp_bs = BuildScriptCacheServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&susp_tok.plaintext_token),
        ));
        let mut pw_bs = BuildScriptCacheServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&pw_tok.plaintext_token),
        ));
        let mut worker_bs = BuildScriptCacheServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&worker_tok.plaintext_token),
        ));
        let mut admin_bs = BuildScriptCacheServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&admin_tok.plaintext_token),
        ));
        let mut acme_cas = CasServiceClient::new(InterceptedService::new(
            coord.channel.clone(),
            interceptor_for(&acme_tok.plaintext_token),
        ));

        // 1. AuthRole::Worker, AuthRole::Admin, and suspended AuthRole::Tenant receive PermissionDenied.
        let dummy_key = sample_digest(b"auth-check-key");
        for client in [&mut worker_bs, &mut admin_bs, &mut susp_bs] {
            assert_eq!(
                client
                    .get_build_script_manifest(GetBuildScriptManifestRequest {
                        tier1_manifest_key: dummy_key.clone(),
                        tier2_manifest_key: String::new(),
                        session_id: String::new(),
                    })
                    .await
                    .unwrap_err()
                    .code(),
                Code::PermissionDenied
            );
            assert_eq!(
                client
                    .put_build_script_manifest(PutBuildScriptManifestRequest {
                        manifest_key: dummy_key.clone(),
                        variant_zstd: Vec::new(),
                    })
                    .await
                    .unwrap_err()
                    .code(),
                Code::PermissionDenied
            );
            assert_eq!(
                client
                    .get_build_script_result(GetBuildScriptResultRequest {
                        concrete_key: dummy_key.clone(),
                        session_id: String::new(),
                    })
                    .await
                    .unwrap_err()
                    .code(),
                Code::PermissionDenied
            );
            assert_eq!(
                client
                    .put_build_script_result(PutBuildScriptResultRequest {
                        concrete_key: dummy_key.clone(),
                        result: None,
                        inline_tree_blob: None,
                        session_id: String::new(),
                    })
                    .await
                    .unwrap_err()
                    .code(),
                Code::PermissionDenied
            );
        }

        // 2. Dual-key GetBuildScriptManifest (tier1 + tier2 in 1 RTT) returning merged tenant-first
        //    deduplicated tier2_variants_zstd.
        let dual_t1_key = sample_digest(b"dual-t1-key");
        let dual_t2_key = sample_digest(b"dual-t2-key");
        let t2_shared = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: vec!["SHARED_VAR".to_string()],
            observed_external_deps: Vec::new(),
            concrete_key: String::new(),
        });
        let t2_pw_only = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: vec!["PW_VAR".to_string()],
            observed_external_deps: Vec::new(),
            concrete_key: String::new(),
        });
        let t2_acme_only = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: vec!["ACME_VAR".to_string()],
            observed_external_deps: Vec::new(),
            concrete_key: String::new(),
        });
        assert!(
            pw_bs
                .put_build_script_manifest(PutBuildScriptManifestRequest {
                    manifest_key: dual_t2_key.clone(),
                    variant_zstd: t2_pw_only.clone(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );
        assert!(
            pw_bs
                .put_build_script_manifest(PutBuildScriptManifestRequest {
                    manifest_key: dual_t2_key.clone(),
                    variant_zstd: t2_shared.clone(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );
        assert!(
            acme_bs
                .put_build_script_manifest(PutBuildScriptManifestRequest {
                    manifest_key: dual_t2_key.clone(),
                    variant_zstd: t2_shared.clone(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );
        assert!(
            acme_bs
                .put_build_script_manifest(PutBuildScriptManifestRequest {
                    manifest_key: dual_t2_key.clone(),
                    variant_zstd: t2_acme_only.clone(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );

        // 3. required_tier non-destructive fallthrough:
        //    Tenant stores a Tier2Observed result under `shared_concrete_key`, while PUBLIC_NAMESPACE
        //    stores a Tier1Portable result under the same `shared_concrete_key`.
        let shared_concrete_key = sample_digest(b"shared-concrete-tier-collision");
        let (acme_t2_zstd, acme_t2_digest, acme_t2_raw) = fake_zstd_mrtb0001(b"acme-t2-payload");
        let acme_t2_result = sample_result(
            &acme_t2_zstd,
            &acme_t2_digest,
            acme_t2_raw,
            BuildScriptTier::Tier2Observed,
        );
        assert!(
            acme_bs
                .put_build_script_result(PutBuildScriptResultRequest {
                    concrete_key: shared_concrete_key.clone(),
                    result: Some(acme_t2_result.clone()),
                    inline_tree_blob: Some(InlineBlob {
                        digest: acme_t2_digest.clone(),
                        data: acme_t2_zstd.clone(),
                        is_zstd: false,
                        raw_len: 0,
                    }),
                    session_id: String::new(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );
        let (pw_t1_zstd, pw_t1_digest, pw_t1_raw) = fake_zstd_mrtb0001(b"pw-t1-payload");
        let pw_t1_result = sample_result(
            &pw_t1_zstd,
            &pw_t1_digest,
            pw_t1_raw,
            BuildScriptTier::Tier1Portable,
        );
        assert!(
            pw_bs
                .put_build_script_result(PutBuildScriptResultRequest {
                    concrete_key: shared_concrete_key.clone(),
                    result: Some(pw_t1_result.clone()),
                    inline_tree_blob: Some(InlineBlob {
                        digest: pw_t1_digest.clone(),
                        data: pw_t1_zstd.clone(),
                        is_zstd: false,
                        raw_len: 0,
                    }),
                    session_id: String::new(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );
        let t1_fast_variant = encode_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: Vec::new(),
            concrete_key: shared_concrete_key.clone(),
        });
        assert!(
            pw_bs
                .put_build_script_manifest(PutBuildScriptManifestRequest {
                    manifest_key: dual_t1_key.clone(),
                    variant_zstd: t1_fast_variant.clone(),
                })
                .await
                .unwrap()
                .into_inner()
                .stored
        );

        let dual_resp = acme_bs
            .get_build_script_manifest(GetBuildScriptManifestRequest {
                tier1_manifest_key: dual_t1_key.clone(),
                tier2_manifest_key: dual_t2_key.clone(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(dual_resp.tier1_variants_zstd, vec![t1_fast_variant]);
        // Tenant-first merged + deduplicated: [t2_acme_only, t2_shared, t2_pw_only]
        assert_eq!(
            dual_resp.tier2_variants_zstd,
            vec![t2_acme_only, t2_shared, t2_pw_only]
        );
        // Fast path fell through to PUBLIC_NAMESPACE's Tier1Portable result.
        assert_eq!(
            dual_resp.inline_fast_path_concrete_key.as_deref(),
            Some(shared_concrete_key.as_str())
        );
        assert_eq!(dual_resp.inline_fast_path_result, Some(pw_t1_result));
        // Tenant's Tier2Observed row was NOT deleted!
        assert_eq!(
            coord
                .state
                .action_cache
                .get_build_script_result_in("acme", &shared_concrete_key)
                .unwrap(),
            Some(acme_t2_result)
        );

        // 4. Non-inline PutBuildScriptResult size mismatch (InvalidArgument) and
        //    inline PutBuildScriptResult digest mismatch (InvalidArgument).
        let (cas_zstd, cas_digest, cas_raw) = fake_zstd_mrtb0001(b"cas-size-mismatch");
        let cas_chunks = encode_blob_chunks(&cas_digest, &cas_zstd).unwrap();
        acme_cas
            .upload_blob(tokio_stream::iter(cas_chunks))
            .await
            .unwrap();
        let mut wrong_size_res = sample_result(
            &cas_zstd,
            &cas_digest,
            cas_raw,
            BuildScriptTier::Tier1Portable,
        );
        wrong_size_res.out_dir_tree_size_bytes += 1;
        assert_eq!(
            acme_bs
                .put_build_script_result(PutBuildScriptResultRequest {
                    concrete_key: sample_digest(b"wrong-size-key"),
                    result: Some(wrong_size_res),
                    inline_tree_blob: None,
                    session_id: String::new(),
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );

        let wrong_inline_digest = sample_digest(b"wrong-inline-digest");
        assert_eq!(
            acme_bs
                .put_build_script_result(PutBuildScriptResultRequest {
                    concrete_key: sample_digest(b"wrong-inline-digest-key"),
                    result: Some(sample_result(
                        &cas_zstd,
                        &cas_digest,
                        cas_raw,
                        BuildScriptTier::Tier1Portable,
                    )),
                    inline_tree_blob: Some(InlineBlob {
                        digest: wrong_inline_digest,
                        data: cas_zstd,
                        is_zstd: false,
                        raw_len: 0,
                    }),
                    session_id: String::new(),
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
    }
}
