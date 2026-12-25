use std::collections::{BTreeSet, HashMap, HashSet};

use crate::proto::{ThinLtoBackendTask, ThinLtoBatchSubmit, ThinLtoImportInput};

pub const DTLTO_CANONICAL_DIR: &str = "/__shardc__/dtlto";
pub const SUPPORTED_DTLTO_TARGETS: &[&str] =
    &["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"];
pub const MAX_DTLTO_JOBS_PER_LINK: usize = 8_192;
pub const MAX_DTLTO_IMPORTS_PER_JOB: usize = 2_048;
pub const MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH: usize = 16_384;
pub const MAX_DTLTO_BACKEND_ARGS: usize = 64;
pub const MAX_DTLTO_INPUT_NAME_BYTES: usize = 256;
pub const MAX_DTLTO_ID_BYTES: usize = 128;
pub const MAX_DTLTO_SINGLE_INPUT_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const DTLTO_TASK_TIMEOUT_SECS: u64 = 300;
pub const DTLTO_MAX_PEER_ATTEMPTS: u32 = 3; // attempt 1 (4 GiB) -> OOM retry 2 (8 GiB) -> OOM retry 3 (16 GiB)
pub const DTLTO_OBJECT_CACHE_KEY_DOMAIN: &[u8] = b"shardc-dtlto-obj-v1\0";
pub const MAX_DTLTO_DWO_FILE_NAME_BYTES: usize = 4_096;
pub const DTLTO_DWO_CACHE_KEY_TAG: &[u8] = b"dwo-file-name-v1\0";
pub const DTLTO_CANONICAL_INDEX_CACHE_KEY_TAG: &[u8] = b"shardc.dtlto.canonical_index.v1\0";
pub const RLIB_SPLIT_CACHE_KEY_DOMAIN: &[u8] = b"shardc-rlib-split-v1\0";
pub const RLIB_SPLIT_MANIFEST_SCHEMA_VERSION: u32 = 8;
pub const RLIB_SPLIT_MIN_MEMBER_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB
pub const RLIB_SPLIT_MEDIUM_MEMBER_BYTES: u64 = 20 * 1024 * 1024; // 20 MiB
pub const RLIB_SPLIT_LARGE_MEMBER_BYTES: u64 = 40 * 1024 * 1024; // 40 MiB
pub const RLIB_SPLIT_XLARGE_MEMBER_BYTES: u64 = 80 * 1024 * 1024; // 80 MiB
pub const RLIB_SPLIT_MEGA_MEMBER_BYTES: u64 = 160 * 1024 * 1024; // 160 MiB
pub const RLIB_SPLIT_GIGA_MEMBER_BYTES: u64 = 320 * 1024 * 1024; // 320 MiB
pub const RLIB_SPLIT_TERA_MEMBER_BYTES: u64 = 640 * 1024 * 1024; // 640 MiB
pub const RLIB_SPLIT_WAYS_SMALL: usize = 2;
pub const RLIB_SPLIT_WAYS_MEDIUM: usize = 4;
pub const RLIB_SPLIT_WAYS_DEFAULT: usize = 8;
pub const RLIB_SPLIT_WAYS_XLARGE: usize = 16;
pub const RLIB_SPLIT_WAYS_MEGA: usize = 32;
pub const RLIB_SPLIT_WAYS_GIGA: usize = 64;
pub const RLIB_SPLIT_WAYS_TERA: usize = 128;
pub const RLIB_SPLIT_MAX_TOTAL_SLICES: usize = 2_048;
pub const RLIB_SPLIT_MAX_SLICE_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
pub const RLIB_SPLIT_MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB

const MIN_DTLTO_LLVM_MAJOR: u32 = 22;
const MAX_DTLTO_LLVM_MAJOR: u32 = 1000;
const MAX_CPU_OR_ARCH_BYTES: usize = 64;
const MAX_MATTR_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDtltoBatch {
    pub common_backend_args: Vec<String>,
    pub unique_digests: Vec<String>,
}

pub fn is_valid_blake3_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_llvm_major(version: &str) -> u32 {
    version
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0)
}

pub fn validate_dtlto_id(label: &str, id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if id == "." || id == ".." {
        return Err(format!("{label} {id:?} is not allowed"));
    }
    if id.len() > MAX_DTLTO_ID_BYTES {
        return Err(format!(
            "{label} length ({}) exceeds max ({MAX_DTLTO_ID_BYTES})",
            id.len()
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(format!("{label} contains disallowed characters"));
    }
    Ok(())
}

pub fn validate_dtlto_stage_filename(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("DTLTO stage filename must not be empty".to_string());
    }
    if name.len() > MAX_DTLTO_INPUT_NAME_BYTES {
        return Err(format!(
            "DTLTO stage filename length ({}) exceeds max ({MAX_DTLTO_INPUT_NAME_BYTES})",
            name.len()
        ));
    }
    if name == "." || name == ".." {
        return Err(format!("DTLTO stage filename {name:?} is not allowed"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "DTLTO stage filename {name:?} contains disallowed characters"
        ));
    }
    Ok(())
}

/// Validates an optional DTLTO `-split-dwarf-file` path embedded into `DW_AT_GNU_dwo_name`.
/// Empty string means Split DWARF is disabled for this job.
pub fn validate_dtlto_dwo_file_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Ok(());
    }
    if name.len() > MAX_DTLTO_DWO_FILE_NAME_BYTES {
        return Err(format!(
            "DTLTO dwo_file_name length ({}) exceeds max ({MAX_DTLTO_DWO_FILE_NAME_BYTES})",
            name.len()
        ));
    }
    if name.starts_with('-') || name.starts_with('@') {
        return Err(format!(
            "DTLTO dwo_file_name {name:?} must not start with '-' or '@'"
        ));
    }
    if !name.ends_with(".dwo") {
        return Err(format!(
            "DTLTO dwo_file_name {name:?} must end with '.dwo'"
        ));
    }
    if name.bytes().any(|b| b == 0 || b.is_ascii_control())
        || name.chars().any(char::is_whitespace)
    {
        return Err(format!(
            "DTLTO dwo_file_name {name:?} contains disallowed control or whitespace characters"
        ));
    }
    if name.contains('\\') || name.split('/').any(|seg| seg == "__shardc__") {
        return Err(format!(
            "DTLTO dwo_file_name {name:?} contains disallowed backslash or sandbox prefix"
        ));
    }
    if name.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "DTLTO dwo_file_name {name:?} must not contain '..' path traversal"
        ));
    }
    Ok(())
}

fn is_valid_cpu_or_arch_value(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= MAX_CPU_OR_ARCH_BYTES
        && !val.starts_with('-')
        && !val.contains("..")
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_mattr_value(val: &str) -> bool {
    if val.is_empty() || val.len() > MAX_MATTR_BYTES {
        return false;
    }
    val.split(',').all(|item| {
        let Some(rest) = item.strip_prefix(['+', '-']) else {
            return false;
        };
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

pub fn validate_dtlto_common_backend_args(
    args: &[String],
    expected_target: &str,
) -> Result<Vec<String>, String> {
    if !SUPPORTED_DTLTO_TARGETS.contains(&expected_target) {
        return Err(format!("unsupported DTLTO target triple {expected_target:?}"));
    }
    if args.len() > MAX_DTLTO_BACKEND_ARGS {
        return Err(format!(
            "DTLTO common_backend_args count ({}) exceeds max ({MAX_DTLTO_BACKEND_ARGS})",
            args.len()
        ));
    }
    for tok in args {
        if tok.starts_with('@')
            || tok.bytes().any(|b| b.is_ascii_control())
            || tok.chars().any(char::is_whitespace)
        {
            return Err(format!(
                "DTLTO backend arg {tok:?} contains disallowed control/whitespace or @rsp prefix"
            ));
        }
    }

    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        match tok {
            "-O0" | "-O1" | "-O2" | "-O3" | "-Os" | "-Oz" | "-fpic" | "-fPIC" | "-fpie"
            | "-fPIE" | "-ffunction-sections" | "-fdata-sections" | "-faddrsig"
            | "-floop-interchange" | "-fmerge-all-constants" | "-fdirect-access-external-data"
            | "-Wno-unused-command-line-argument" | "-g" | "-g0" | "-g1" | "-g2"
            | "-gline-tables-only" | "-gdwarf-4" | "-gdwarf-5" => {
                i += 1;
            }
            "-mllvm" => {
                let next = args.get(i + 1).map(String::as_str);
                if next != Some("-no-pgo-warn-mismatch") {
                    return Err(format!(
                        "disallowed DTLTO -mllvm argument: {:?}",
                        next.unwrap_or("<EOF>")
                    ));
                }
                i += 2;
            }
            _ => {
                if let Some(triple) = tok.strip_prefix("--target=") {
                    if triple != expected_target {
                        return Err(format!(
                            "DTLTO --target={triple} does not match expected target {expected_target}"
                        ));
                    }
                    i += 1;
                } else if let Some(val) = tok
                    .strip_prefix("-mcpu=")
                    .or_else(|| tok.strip_prefix("-march="))
                {
                    if !is_valid_cpu_or_arch_value(val) {
                        return Err(format!("invalid DTLTO CPU/arch flag {tok:?}"));
                    }
                    i += 1;
                } else if let Some(val) = tok.strip_prefix("-mattr=") {
                    if !is_valid_mattr_value(val) {
                        return Err(format!("invalid DTLTO -mattr flag {tok:?}"));
                    }
                    i += 1;
                } else if let Some(val) = tok.strip_prefix("-mcmodel=") {
                    if !matches!(val, "tiny" | "small" | "kernel" | "medium" | "large") {
                        return Err(format!("invalid DTLTO -mcmodel flag {tok:?}"));
                    }
                    i += 1;
                } else {
                    return Err(format!("disallowed DTLTO backend flag {tok:?}"));
                }
            }
        }
    }

    Ok(args.to_vec())
}

fn validate_dtlto_job_inputs<'a>(
    primary_bc_name: &'a str,
    primary_bc_digest: &'a str,
    index_bc_name: &'a str,
    index_bc_digest: &'a str,
    imports: &'a [ThinLtoImportInput],
) -> Result<(), String> {
    validate_dtlto_stage_filename(primary_bc_name)?;
    validate_dtlto_stage_filename(index_bc_name)?;
    if !is_valid_blake3_hex(primary_bc_digest) {
        return Err(format!(
            "invalid primary_bc_digest {primary_bc_digest:?}: expected 64 lowercase hex chars"
        ));
    }
    if !is_valid_blake3_hex(index_bc_digest) {
        return Err(format!(
            "invalid index_bc_digest {index_bc_digest:?}: expected 64 lowercase hex chars"
        ));
    }
    if primary_bc_name == index_bc_name {
        return Err(format!(
            "primary_bc_name and index_bc_name collide on {primary_bc_name:?}"
        ));
    }
    if imports.len() > MAX_DTLTO_IMPORTS_PER_JOB {
        return Err(format!(
            "DTLTO job imports count ({}) exceeds max ({MAX_DTLTO_IMPORTS_PER_JOB})",
            imports.len()
        ));
    }

    let mut staged: HashMap<&'a str, &'a str> = HashMap::with_capacity(imports.len() + 2);
    staged.insert(primary_bc_name, primary_bc_digest);
    staged.insert(index_bc_name, index_bc_digest);

    for imp in imports {
        validate_dtlto_stage_filename(&imp.name)?;
        if !is_valid_blake3_hex(&imp.digest) {
            return Err(format!(
                "invalid import digest {:?} for {}: expected 64 lowercase hex chars",
                imp.digest, imp.name
            ));
        }
        if let Some(&existing_digest) = staged.get(imp.name.as_str()) {
            if existing_digest != imp.digest {
                return Err(format!(
                    "DTLTO stage filename collision on {:?}: digest {} vs {}",
                    imp.name, existing_digest, imp.digest
                ));
            }
        } else {
            staged.insert(imp.name.as_str(), imp.digest.as_str());
        }
    }

    Ok(())
}

fn validate_llvm_major_and_target(llvm_major: u32, target_triple: &str) -> Result<(), String> {
    if !(MIN_DTLTO_LLVM_MAJOR..=MAX_DTLTO_LLVM_MAJOR).contains(&llvm_major) {
        return Err(format!(
            "unsupported DTLTO llvm_major {llvm_major}: expected {MIN_DTLTO_LLVM_MAJOR}..={MAX_DTLTO_LLVM_MAJOR}"
        ));
    }
    if !SUPPORTED_DTLTO_TARGETS.contains(&target_triple) {
        return Err(format!("unsupported DTLTO target triple {target_triple:?}"));
    }
    Ok(())
}

pub fn validate_dtlto_batch_submit(
    submit: &ThinLtoBatchSubmit,
) -> Result<ValidatedDtltoBatch, String> {
    validate_dtlto_id("batch_id", &submit.batch_id)?;
    validate_dtlto_id("parent_job_id", &submit.parent_job_id)?;
    validate_llvm_major_and_target(submit.llvm_major, &submit.target_triple)?;
    if submit.jobs.is_empty() {
        return Err("DTLTO batch must contain at least one job".to_string());
    }
    if submit.jobs.len() > MAX_DTLTO_JOBS_PER_LINK {
        return Err(format!(
            "DTLTO batch job count ({}) exceeds max ({MAX_DTLTO_JOBS_PER_LINK})",
            submit.jobs.len()
        ));
    }

    let common_backend_args =
        validate_dtlto_common_backend_args(&submit.common_backend_args, &submit.target_triple)?;

    let mut unique_digests = BTreeSet::new();
    for (idx, job) in submit.jobs.iter().enumerate() {
        if job.job_index != idx as u32 {
            return Err(format!(
                "DTLTO job_index {} out of sequence at position {idx}",
                job.job_index
            ));
        }
        validate_dtlto_job_inputs(
            &job.primary_bc_name,
            &job.primary_bc_digest,
            &job.index_bc_name,
            &job.index_bc_digest,
            &job.imports,
        )?;
        validate_dtlto_dwo_file_name(&job.dwo_file_name)?;
        if job.primary_bc_raw_size > MAX_DTLTO_SINGLE_INPUT_BYTES {
            return Err(format!(
                "DTLTO job {} primary_bc_raw_size ({}) exceeds max ({MAX_DTLTO_SINGLE_INPUT_BYTES})",
                job.job_index, job.primary_bc_raw_size
            ));
        }
        if !job.cluster_affinity_digest.is_empty()
            && !is_valid_blake3_hex(&job.cluster_affinity_digest)
        {
            return Err(format!(
                "DTLTO job {} has invalid cluster_affinity_digest",
                job.job_index
            ));
        }
        if !job.canonical_index_digest.is_empty()
            && !is_valid_blake3_hex(&job.canonical_index_digest)
        {
            return Err(format!(
                "DTLTO job {} has invalid canonical_index_digest",
                job.job_index
            ));
        }
        unique_digests.insert(job.primary_bc_digest.clone());
        unique_digests.insert(job.index_bc_digest.clone());
        for imp in &job.imports {
            unique_digests.insert(imp.digest.clone());
        }
        if unique_digests.len() > MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH {
            return Err(format!(
                "DTLTO unique inputs ({}) exceeds max ({MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH})",
                unique_digests.len()
            ));
        }
    }

    if !submit.input_sizes.is_empty() {
        if submit.input_sizes.len() != unique_digests.len() {
            return Err(format!(
                "DTLTO input_sizes count ({}) must match unique_digests count ({})",
                submit.input_sizes.len(),
                unique_digests.len()
            ));
        }
        let mut seen_input_sizes = BTreeSet::new();
        for entry in &submit.input_sizes {
            if !is_valid_blake3_hex(&entry.digest) {
                return Err(format!(
                    "DTLTO input_sizes contains invalid digest {:?}",
                    entry.digest
                ));
            }
            if !unique_digests.contains(&entry.digest) {
                return Err(format!(
                    "DTLTO input_sizes digest {} is not present in batch jobs",
                    entry.digest
                ));
            }
            if !seen_input_sizes.insert(entry.digest.as_str()) {
                return Err(format!(
                    "DTLTO input_sizes contains duplicate digest {}",
                    entry.digest
                ));
            }
            if entry.raw_size > MAX_DTLTO_SINGLE_INPUT_BYTES {
                return Err(format!(
                    "DTLTO input_sizes digest {} raw_size ({}) exceeds max ({MAX_DTLTO_SINGLE_INPUT_BYTES})",
                    entry.digest, entry.raw_size
                ));
            }
        }
    }

    Ok(ValidatedDtltoBatch {
        common_backend_args,
        unique_digests: unique_digests.into_iter().collect(),
    })
}

pub fn validate_dtlto_backend_task(task: &ThinLtoBackendTask) -> Result<Vec<String>, String> {
    validate_dtlto_id("task_id", &task.task_id)?;
    validate_dtlto_id("batch_id", &task.batch_id)?;
    validate_dtlto_id("parent_job_id", &task.parent_job_id)?;
    validate_llvm_major_and_target(task.llvm_major, &task.target_triple)?;
    let common_backend_args =
        validate_dtlto_common_backend_args(&task.common_backend_args, &task.target_triple)?;
    validate_dtlto_job_inputs(
        &task.primary_bc_name,
        &task.primary_bc_digest,
        &task.index_bc_name,
        &task.index_bc_digest,
        &task.imports,
    )?;
    validate_dtlto_dwo_file_name(&task.dwo_file_name)?;
    if task.s3_download_plans.len() > MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH {
        return Err(format!(
            "DTLTO task s3_download_plans count ({}) exceeds max ({MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH})",
            task.s3_download_plans.len()
        ));
    }
    for plan in &task.s3_download_plans {
        validate_dtlto_id("s3_download_plan.item_id", &plan.item_id)?;
        if !plan.presigned_get_url.starts_with("http://")
            && !plan.presigned_get_url.starts_with("https://")
        {
            return Err(format!(
                "DTLTO s3_download_plan {} has invalid presigned_get_url scheme",
                plan.item_id
            ));
        }
        if plan.is_pack {
            if !is_valid_blake3_hex(&plan.pack_manifest_digest) {
                return Err(format!(
                    "DTLTO pack s3_download_plan {} has invalid pack_manifest_digest",
                    plan.item_id
                ));
            }
            if !plan.member_digests.is_empty() {
                return Err(format!(
                    "DTLTO pack s3_download_plan {} must leave member_digests empty",
                    plan.item_id
                ));
            }
            if plan.raw_size != 0 {
                return Err(format!(
                    "DTLTO pack s3_download_plan {} must have raw_size == 0",
                    plan.item_id
                ));
            }
        } else {
            if plan.member_digests.len() != 1 {
                return Err(format!(
                    "DTLTO standalone s3_download_plan {} must have exactly 1 member_digest",
                    plan.item_id
                ));
            }
            if !is_valid_blake3_hex(&plan.member_digests[0]) {
                return Err(format!(
                    "DTLTO standalone s3_download_plan {} has invalid member_digest",
                    plan.item_id
                ));
            }
            if !plan.pack_manifest_digest.is_empty() {
                return Err(format!(
                    "DTLTO standalone s3_download_plan {} must have empty pack_manifest_digest",
                    plan.item_id
                ));
            }
            if plan.raw_size > MAX_DTLTO_SINGLE_INPUT_BYTES {
                return Err(format!(
                    "DTLTO standalone s3_download_plan {} raw_size ({}) exceeds max ({MAX_DTLTO_SINGLE_INPUT_BYTES})",
                    plan.item_id, plan.raw_size
                ));
            }
        }
    }
    Ok(common_backend_args)
}

fn feed_len_prefixed_bytes(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

fn feed_len_prefixed_str(h: &mut blake3::Hasher, s: &str) {
    feed_len_prefixed_bytes(h, s.as_bytes());
}

/// Computes the canonical, tenant-scoped Cloud ThinLTO Object Cache key for one backend job.
///
/// Keyed by `llvm_major` (NOT clang minor) so rolling AMI point-release upgrades retain cache hits.
/// Rejects empty or `"public"` namespaces.
pub fn compute_dtlto_object_cache_key(
    namespace: &str,
    llvm_major: u32,
    target_triple: &str,
    validated_common_args: &[String],
    job: &crate::proto::ThinLtoJobSpec,
) -> Result<String, String> {
    if namespace.is_empty() || namespace == "public" {
        return Err(format!(
            "DTLTO object cache key requires a non-public tenant namespace, got {namespace:?}"
        ));
    }

    let mut h = blake3::Hasher::new();
    feed_len_prefixed_bytes(&mut h, DTLTO_OBJECT_CACHE_KEY_DOMAIN);
    feed_len_prefixed_str(&mut h, namespace);
    h.update(&llvm_major.to_le_bytes());
    feed_len_prefixed_str(&mut h, target_triple);

    h.update(&(validated_common_args.len() as u64).to_le_bytes());
    for arg in validated_common_args {
        feed_len_prefixed_str(&mut h, arg);
    }

    feed_len_prefixed_str(&mut h, &job.primary_bc_name);
    feed_len_prefixed_str(&mut h, &job.primary_bc_digest);
    if job.canonical_index_digest.is_empty() {
        feed_len_prefixed_str(&mut h, &job.index_bc_digest);
    } else {
        feed_len_prefixed_bytes(&mut h, DTLTO_CANONICAL_INDEX_CACHE_KEY_TAG);
        feed_len_prefixed_str(&mut h, &job.canonical_index_digest);
    }

    let mut sorted_imports: Vec<(&str, &str)> = job
        .imports
        .iter()
        .map(|imp| (imp.name.as_str(), imp.digest.as_str()))
        .collect();
    sorted_imports.sort_unstable();
    sorted_imports.dedup();
    h.update(&(sorted_imports.len() as u64).to_le_bytes());
    for (name, imp_digest) in sorted_imports {
        feed_len_prefixed_str(&mut h, name);
        feed_len_prefixed_str(&mut h, imp_digest);
    }

    if !job.dwo_file_name.is_empty() {
        feed_len_prefixed_bytes(&mut h, DTLTO_DWO_CACHE_KEY_TAG);
        feed_len_prefixed_str(&mut h, &job.dwo_file_name);
    }

    Ok(h.finalize().to_hex().to_string())
}

pub fn rlib_split_expected_ways(orig_bitcode_size: u64) -> usize {
    if orig_bitcode_size >= RLIB_SPLIT_TERA_MEMBER_BYTES {
        RLIB_SPLIT_WAYS_TERA
    } else if orig_bitcode_size >= RLIB_SPLIT_GIGA_MEMBER_BYTES {
        RLIB_SPLIT_WAYS_GIGA
    } else if orig_bitcode_size >= RLIB_SPLIT_MEGA_MEMBER_BYTES {
        RLIB_SPLIT_WAYS_MEGA
    } else if orig_bitcode_size >= RLIB_SPLIT_XLARGE_MEMBER_BYTES {
        RLIB_SPLIT_WAYS_XLARGE
    } else if orig_bitcode_size >= RLIB_SPLIT_LARGE_MEMBER_BYTES {
        RLIB_SPLIT_WAYS_DEFAULT
    } else if orig_bitcode_size >= RLIB_SPLIT_MEDIUM_MEMBER_BYTES {
        RLIB_SPLIT_WAYS_MEDIUM
    } else {
        RLIB_SPLIT_WAYS_SMALL
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRlibSplitSlice {
    pub digest: String,
    pub raw_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRlibSplitManifest {
    /// Deduplicated slices in deterministic first-appearance order.
    pub unique_slices: Vec<ValidatedRlibSplitSlice>,
    /// Sum of `raw_size` across deduplicated slices (stored as `total_slice_bytes` in `rlib_split_cache`).
    pub unique_slice_bytes: u64,
    /// Sum of `raw_size` across all member slice entries (bounded by `RLIB_SPLIT_MAX_MANIFEST_BYTES`).
    pub total_manifest_bytes: u64,
}

/// Computes the canonical, tenant-scoped Shared-CAS Split-Bitcode Cache key for one `.rlib`.
///
/// Rejects empty or `"public"` namespaces, invalid BLAKE3 digests, out-of-range LLVM major
/// versions, and mismatched manifest schema versions.
pub fn compute_rlib_split_cache_key(
    namespace: &str,
    rlib_digest: &str,
    extract_embedded_llvmbc: bool,
    split_llvm_major: u32,
    split_uniquified: bool,
    split_manifest_version: u32,
) -> Result<String, String> {
    if namespace.is_empty() || namespace == "public" {
        return Err(format!(
            "rlib split cache key requires a non-public tenant namespace, got {namespace:?}"
        ));
    }
    if !is_valid_blake3_hex(rlib_digest) {
        return Err(format!(
            "invalid rlib_digest {rlib_digest:?}: expected 64 lowercase hex chars"
        ));
    }
    if !(MIN_DTLTO_LLVM_MAJOR..=MAX_DTLTO_LLVM_MAJOR).contains(&split_llvm_major) {
        return Err(format!(
            "unsupported split_llvm_major {split_llvm_major}: expected {MIN_DTLTO_LLVM_MAJOR}..={MAX_DTLTO_LLVM_MAJOR}"
        ));
    }
    if split_manifest_version != RLIB_SPLIT_MANIFEST_SCHEMA_VERSION {
        return Err(format!(
            "unsupported split_manifest_version {split_manifest_version}: expected {RLIB_SPLIT_MANIFEST_SCHEMA_VERSION}"
        ));
    }

    let mut h = blake3::Hasher::new();
    feed_len_prefixed_bytes(&mut h, RLIB_SPLIT_CACHE_KEY_DOMAIN);
    feed_len_prefixed_str(&mut h, namespace);
    feed_len_prefixed_str(&mut h, rlib_digest);
    h.update(&[u8::from(extract_embedded_llvmbc)]);
    h.update(&split_llvm_major.to_le_bytes());
    h.update(&[u8::from(split_uniquified)]);
    h.update(&split_manifest_version.to_le_bytes());
    Ok(h.finalize().to_hex().to_string())
}

/// Validates a sparse giant-`.rlib` split-bitcode manifest and returns deduplicated slices
/// in first-appearance order alongside deduplicated and total byte sums.
pub fn validate_rlib_split_manifest(
    manifest: &crate::proto::RlibSplitManifestProto,
) -> Result<ValidatedRlibSplitManifest, String> {
    if manifest.members.is_empty() {
        return Err("rlib split manifest must contain at least one split member".to_string());
    }

    let mut seen_members: HashSet<u32> = HashSet::with_capacity(manifest.members.len());
    let mut seen_slices: HashMap<&str, u64> = HashMap::new();
    let mut unique_slices: Vec<ValidatedRlibSplitSlice> = Vec::new();
    let mut unique_slice_bytes: u64 = 0;
    let mut total_manifest_bytes: u64 = 0;
    let mut total_slices: usize = 0;

    for member in &manifest.members {
        if !seen_members.insert(member.member_idx) {
            return Err(format!(
                "duplicate member_idx {} in rlib split manifest",
                member.member_idx
            ));
        }
        if member.orig_bitcode_size < RLIB_SPLIT_MIN_MEMBER_BYTES {
            return Err(format!(
                "member {} orig_bitcode_size ({}) is below minimum ({RLIB_SPLIT_MIN_MEMBER_BYTES})",
                member.member_idx, member.orig_bitcode_size
            ));
        }
        let expected_ways = rlib_split_expected_ways(member.orig_bitcode_size);
        if member.slices.len() != expected_ways {
            return Err(format!(
                "member {} slice count ({}) does not match expected ways ({expected_ways}) for orig_bitcode_size {}",
                member.member_idx,
                member.slices.len(),
                member.orig_bitcode_size
            ));
        }
        total_slices = total_slices
            .checked_add(member.slices.len())
            .ok_or_else(|| "rlib split manifest total slice count overflow".to_string())?;
        if total_slices > RLIB_SPLIT_MAX_TOTAL_SLICES {
            return Err(format!(
                "rlib split manifest total slice count ({total_slices}) exceeds max ({RLIB_SPLIT_MAX_TOTAL_SLICES})"
            ));
        }

        for (p, slice) in member.slices.iter().enumerate() {
            let expected_name = format!("m{}_p{p}.bc", member.member_idx);
            if slice.file_name != expected_name {
                return Err(format!(
                    "member {} slice {p} file_name {:?} does not match expected {expected_name:?}",
                    member.member_idx, slice.file_name
                ));
            }
            if !is_valid_blake3_hex(&slice.digest) {
                return Err(format!(
                    "member {} slice {p} has invalid digest {:?}",
                    member.member_idx, slice.digest
                ));
            }
            if slice.raw_size == 0 || slice.raw_size > RLIB_SPLIT_MAX_SLICE_BYTES {
                return Err(format!(
                    "member {} slice {p} raw_size ({}) out of range 1..={RLIB_SPLIT_MAX_SLICE_BYTES}",
                    member.member_idx, slice.raw_size
                ));
            }
            total_manifest_bytes = total_manifest_bytes
                .checked_add(slice.raw_size)
                .ok_or_else(|| "rlib split manifest total_manifest_bytes overflow".to_string())?;
            if total_manifest_bytes > RLIB_SPLIT_MAX_MANIFEST_BYTES {
                return Err(format!(
                    "rlib split manifest total_manifest_bytes ({total_manifest_bytes}) exceeds max ({RLIB_SPLIT_MAX_MANIFEST_BYTES})"
                ));
            }

            if let Some(&prev_size) = seen_slices.get(slice.digest.as_str()) {
                if prev_size != slice.raw_size {
                    return Err(format!(
                        "conflicting raw_size for duplicate slice digest {}: {prev_size} vs {}",
                        slice.digest, slice.raw_size
                    ));
                }
            } else {
                seen_slices.insert(slice.digest.as_str(), slice.raw_size);
                unique_slice_bytes = unique_slice_bytes
                    .checked_add(slice.raw_size)
                    .ok_or_else(|| "rlib split manifest unique_slice_bytes overflow".to_string())?;
                unique_slices.push(ValidatedRlibSplitSlice {
                    digest: slice.digest.clone(),
                    raw_size: slice.raw_size,
                });
            }
        }
    }

    Ok(ValidatedRlibSplitManifest {
        unique_slices,
        unique_slice_bytes,
        total_manifest_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::ThinLtoJobSpec;

    fn digest(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_job(job_index: u32, d_suffix: char) -> ThinLtoJobSpec {
        ThinLtoJobSpec {
            job_index,
            primary_bc_name: format!("mod{job_index}.bc"),
            primary_bc_digest: digest('a'),
            index_bc_name: format!("mod{job_index}.thinlto.bc"),
            index_bc_digest: digest('b'),
            imports: vec![ThinLtoImportInput {
                name: format!("imp{d_suffix}.bc"),
                digest: digest(d_suffix),
            }],
            primary_bc_raw_size: 0,
            cluster_affinity_digest: String::new(),
            dwo_file_name: String::new(),
            canonical_index_digest: String::new(),
        }
    }

    #[test]
    fn allowlist_accepts_llvm_22_and_23_common_args_and_rejects_unsafe() {
        let valid: Vec<String> = [
            "--target=x86_64-unknown-linux-gnu",
            "-O0",
            "-O1",
            "-O2",
            "-O3",
            "-Os",
            "-Oz",
            "-fpic",
            "-fPIC",
            "-fpie",
            "-fPIE",
            "-ffunction-sections",
            "-fdata-sections",
            "-faddrsig",
            "-floop-interchange",
            "-fmerge-all-constants",
            "-fdirect-access-external-data",
            "-Wno-unused-command-line-argument",
            "-g",
            "-g0",
            "-g1",
            "-g2",
            "-gline-tables-only",
            "-gdwarf-4",
            "-gdwarf-5",
            "-mllvm",
            "-no-pgo-warn-mismatch",
            "-mcpu=znver4",
            "-march=x86-64-v3",
            "-mattr=+sse4.2,-avx512f",
            "-mcmodel=small",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let validated =
            validate_dtlto_common_backend_args(&valid, "x86_64-unknown-linux-gnu").unwrap();
        assert_eq!(validated, valid);

        // Even empty args rejects unsupported target triple (defense in depth).
        assert!(validate_dtlto_common_backend_args(&[], "riscv64gc-unknown-linux-gnu").is_err());

        for bad_args in [
            vec!["-gsplit-dwarf".to_string()],
            vec!["-gsplit-dwarf=single".to_string()],
            vec!["-grecord-command-line".to_string()],
            vec!["@rsp".to_string()],
            vec!["-Xclang".to_string()],
            vec!["-fplugin=x.so".to_string()],
            vec!["-B/usr/bin".to_string()],
            vec!["-mllvm".to_string(), "-debug".to_string()],
            vec!["-mllvm".to_string()],
            vec!["-o".to_string(), "out.o".to_string()],
            vec!["-fthinlto-index=x".to_string()],
            vec!["-c".to_string()],
            vec!["--target=aarch64-unknown-linux-gnu".to_string()],
            vec!["-mcpu=-bad".to_string()],
            vec!["-mcpu=foo..bar".to_string()],
            vec!["-mattr=sse4.2".to_string()],
            vec!["-mattr=+sse4.2,".to_string()],
            vec!["-mcmodel=huge".to_string()],
            vec!["-O2\n-c".to_string()],
        ] {
            assert!(
                validate_dtlto_common_backend_args(&bad_args, "x86_64-unknown-linux-gnu").is_err(),
                "expected rejection for {bad_args:?}"
            );
        }

        let too_many: Vec<String> = vec!["-O2".to_string(); MAX_DTLTO_BACKEND_ARGS + 1];
        assert!(
            validate_dtlto_common_backend_args(&too_many, "x86_64-unknown-linux-gnu").is_err()
        );
    }

    #[test]
    fn validate_stage_filename_and_batch_submit_bounds() {
        for bad_name in [
            "",
            ".",
            "..",
            "../a",
            "a/b",
            "a\\b",
            "a\0b",
            "a b",
            &"x".repeat(MAX_DTLTO_INPUT_NAME_BYTES + 1),
        ] {
            assert!(
                validate_dtlto_stage_filename(bad_name).is_err(),
                "expected rejection for stage filename {bad_name:?}"
            );
        }
        assert!(validate_dtlto_stage_filename("mod_0-1.thinlto.bc").is_ok());

        let base_submit = || ThinLtoBatchSubmit {
            batch_id: "batch-1:0".to_string(),
            parent_job_id: "job_1.0".to_string(),
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            common_backend_args: vec!["-O2".to_string()],
            jobs: vec![sample_job(0, 'c'), sample_job(1, 'c')],
            input_sizes: Vec::new(),
        };

        // Valid batch with deduplicated unique_digests
        let ok = validate_dtlto_batch_submit(&base_submit()).unwrap();
        assert_eq!(ok.common_backend_args, vec!["-O2".to_string()]);
        assert_eq!(ok.unique_digests, vec![digest('a'), digest('b'), digest('c')]);

        // Idempotent duplicate import (same name + same digest) is allowed
        let mut dup_same = base_submit();
        dup_same.jobs[0].imports.push(ThinLtoImportInput {
            name: "impc.bc".to_string(),
            digest: digest('c'),
        });
        assert!(validate_dtlto_batch_submit(&dup_same).is_ok());

        // Conflicting duplicate import (same name + different digest) is rejected
        let mut dup_conflict = base_submit();
        dup_conflict.jobs[0].imports.push(ThinLtoImportInput {
            name: "impc.bc".to_string(),
            digest: digest('d'),
        });
        assert!(validate_dtlto_batch_submit(&dup_conflict).is_err());

        // primary_bc_name == index_bc_name collision rejected
        let mut same_name = base_submit();
        same_name.jobs[0].index_bc_name = same_name.jobs[0].primary_bc_name.clone();
        assert!(validate_dtlto_batch_submit(&same_name).is_err());

        // Non-contiguous job_index rejected
        let mut bad_idx = base_submit();
        bad_idx.jobs[1].job_index = 2;
        assert!(validate_dtlto_batch_submit(&bad_idx).is_err());

        // llvm_major < 22 rejected
        let mut bad_llvm = base_submit();
        bad_llvm.llvm_major = 21;
        assert!(validate_dtlto_batch_submit(&bad_llvm).is_err());

        // Unsupported target rejected
        let mut bad_target = base_submit();
        bad_target.target_triple = "x86_64-pc-windows-msvc".to_string();
        assert!(validate_dtlto_batch_submit(&bad_target).is_err());

        // Empty jobs rejected
        let mut empty_jobs = base_submit();
        empty_jobs.jobs.clear();
        assert!(validate_dtlto_batch_submit(&empty_jobs).is_err());

        // Invalid hex digest rejected (uppercase or wrong length)
        let mut bad_hex = base_submit();
        bad_hex.jobs[0].primary_bc_digest = "A".repeat(64);
        assert!(validate_dtlto_batch_submit(&bad_hex).is_err());
        bad_hex.jobs[0].primary_bc_digest = "a".repeat(63);
        assert!(validate_dtlto_batch_submit(&bad_hex).is_err());

        // Backend task validation check
        let task = ThinLtoBackendTask {
            task_id: "task-1".to_string(),
            batch_id: "batch-1".to_string(),
            parent_job_id: "job-1".to_string(),
            job_index: 0,
            llvm_major: 23,
            target_triple: "aarch64-unknown-linux-gnu".to_string(),
            common_backend_args: vec![
                "--target=aarch64-unknown-linux-gnu".to_string(),
                "-O2".to_string(),
                "-floop-interchange".to_string(),
            ],
            primary_bc_name: "a.bc".to_string(),
            primary_bc_digest: digest('1'),
            index_bc_name: "a.thinlto.bc".to_string(),
            index_bc_digest: digest('2'),
            imports: vec![],
            tenant_id: "legacy".to_string(),
            min_memory_bytes: 0,
            s3_download_plans: Vec::new(),
            dwo_file_name: String::new(),
        };
        assert!(validate_dtlto_backend_task(&task).is_ok());
    }

    #[test]
    fn compute_dtlto_object_cache_key_is_deterministic_order_invariant_and_tenant_scoped() {
        let base_job = ThinLtoJobSpec {
            job_index: 0,
            primary_bc_name: "mod0.bc".to_string(),
            primary_bc_digest: digest('a'),
            index_bc_name: "mod0.thinlto.bc".to_string(),
            index_bc_digest: digest('b'),
            imports: vec![
                ThinLtoImportInput {
                    name: "imp_b.bc".to_string(),
                    digest: digest('d'),
                },
                ThinLtoImportInput {
                    name: "imp_a.bc".to_string(),
                    digest: digest('c'),
                },
            ],
            primary_bc_raw_size: 0,
            cluster_affinity_digest: String::new(),
            dwo_file_name: String::new(),
            canonical_index_digest: String::new(),
        };
        let args = vec![
            "--target=x86_64-unknown-linux-gnu".to_string(),
            "-O2".to_string(),
        ];

        let k_base = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &base_job,
        )
        .unwrap();
        assert_eq!(k_base.len(), 64);
        assert!(is_valid_blake3_hex(&k_base));

        // Import order and duplicate imports must not change the key.
        let mut reordered_job = base_job.clone();
        reordered_job.imports.reverse();
        reordered_job.imports.push(ThinLtoImportInput {
            name: "imp_a.bc".to_string(),
            digest: digest('c'),
        });
        reordered_job.job_index = 42;
        reordered_job.index_bc_name = "renamed.thinlto.bc".to_string();
        let k_reordered = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &reordered_job,
        )
        .unwrap();
        assert_eq!(k_base, k_reordered);

        // Both adjacent and non-adjacent duplicate (name, digest) imports must match deduplicated imports.
        let mut adj_dup_job = base_job.clone();
        adj_dup_job.imports = vec![
            ThinLtoImportInput {
                name: "imp_a.bc".to_string(),
                digest: digest('c'),
            },
            ThinLtoImportInput {
                name: "imp_a.bc".to_string(),
                digest: digest('c'),
            },
            ThinLtoImportInput {
                name: "imp_b.bc".to_string(),
                digest: digest('d'),
            },
            ThinLtoImportInput {
                name: "imp_b.bc".to_string(),
                digest: digest('d'),
            },
        ];
        let k_adj_dup = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &adj_dup_job,
        )
        .unwrap();
        assert_eq!(k_base, k_adj_dup);

        let mut non_adj_dup_job = base_job.clone();
        non_adj_dup_job.imports = vec![
            ThinLtoImportInput {
                name: "imp_b.bc".to_string(),
                digest: digest('d'),
            },
            ThinLtoImportInput {
                name: "imp_a.bc".to_string(),
                digest: digest('c'),
            },
            ThinLtoImportInput {
                name: "imp_b.bc".to_string(),
                digest: digest('d'),
            },
            ThinLtoImportInput {
                name: "imp_a.bc".to_string(),
                digest: digest('c'),
            },
        ];
        let k_non_adj_dup = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &non_adj_dup_job,
        )
        .unwrap();
        assert_eq!(k_base, k_non_adj_dup);

        // Tenant isolation: different namespace -> different key; empty/"public" rejected.
        assert!(
            compute_dtlto_object_cache_key("", 22, "x86_64-unknown-linux-gnu", &args, &base_job)
                .is_err()
        );
        assert!(
            compute_dtlto_object_cache_key(
                "public",
                22,
                "x86_64-unknown-linux-gnu",
                &args,
                &base_job
            )
            .is_err()
        );
        let k_other_ns = compute_dtlto_object_cache_key(
            "globex",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &base_job,
        )
        .unwrap();
        assert_ne!(k_base, k_other_ns);

        // Sensitive to llvm_major, target_triple, common_backend_args, primary_bc_digest, index_bc_digest.
        let k_llvm23 = compute_dtlto_object_cache_key(
            "acme",
            23,
            "x86_64-unknown-linux-gnu",
            &args,
            &base_job,
        )
        .unwrap();
        assert_ne!(k_base, k_llvm23);

        let k_aarch64 = compute_dtlto_object_cache_key(
            "acme",
            22,
            "aarch64-unknown-linux-gnu",
            &args,
            &base_job,
        )
        .unwrap();
        assert_ne!(k_base, k_aarch64);

        let k_o3 = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &[
                "--target=x86_64-unknown-linux-gnu".to_string(),
                "-O3".to_string(),
            ],
            &base_job,
        )
        .unwrap();
        assert_ne!(k_base, k_o3);

        let mut diff_primary = base_job.clone();
        diff_primary.primary_bc_digest = digest('e');
        let k_diff_primary = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &diff_primary,
        )
        .unwrap();
        assert_ne!(k_base, k_diff_primary);

        let mut diff_index = base_job;
        diff_index.index_bc_digest = digest('f');
        let k_diff_index = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &diff_index,
        )
        .unwrap();
        assert_ne!(k_base, k_diff_index);
    }

    #[test]
    fn rejects_oversize_primary_bc_raw_size_and_invalid_cluster_affinity_digest() {
        let valid_submit = |primary_bc_raw_size: u64, cluster_affinity_digest: String| {
            let mut job = sample_job(0, 'c');
            job.primary_bc_raw_size = primary_bc_raw_size;
            job.cluster_affinity_digest = cluster_affinity_digest;
            ThinLtoBatchSubmit {
                batch_id: "batch-hints".to_string(),
                parent_job_id: "job-hints".to_string(),
                llvm_major: 22,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                common_backend_args: vec!["-O2".to_string()],
                jobs: vec![job],
                input_sizes: Vec::new(),
            }
        };

        // 0 size + empty cluster_affinity_digest accepted.
        assert!(validate_dtlto_batch_submit(&valid_submit(0, String::new())).is_ok());
        // Exact max size + valid 64-hex digest accepted.
        assert!(
            validate_dtlto_batch_submit(&valid_submit(MAX_DTLTO_SINGLE_INPUT_BYTES, digest('d')))
                .is_ok()
        );

        // Oversize primary_bc_raw_size rejected.
        let err_size =
            validate_dtlto_batch_submit(&valid_submit(MAX_DTLTO_SINGLE_INPUT_BYTES + 1, String::new()))
                .unwrap_err();
        assert!(
            err_size.contains("primary_bc_raw_size"),
            "unexpected error: {err_size}"
        );

        // Invalid cluster_affinity_digest (non-hex, uppercase, wrong length) rejected.
        for bad_digest in [
            "not-hex".to_string(),
            "A".repeat(64),
            "a".repeat(63),
            "a".repeat(65),
            format!("{}g", "a".repeat(63)),
        ] {
            let err_cluster =
                validate_dtlto_batch_submit(&valid_submit(1024, bad_digest.clone())).unwrap_err();
            assert!(
                err_cluster.contains("cluster_affinity_digest"),
                "expected cluster_affinity_digest error for {bad_digest:?}, got {err_cluster}"
            );
        }
    }

    #[test]
    fn object_cache_key_ignores_scheduling_hints() {
        let base = ThinLtoJobSpec {
            job_index: 0,
            primary_bc_name: "mod0.bc".to_string(),
            primary_bc_digest: digest('a'),
            index_bc_name: "mod0.thinlto.bc".to_string(),
            index_bc_digest: digest('b'),
            imports: vec![ThinLtoImportInput {
                name: "imp_c.bc".to_string(),
                digest: digest('c'),
            }],
            primary_bc_raw_size: 0,
            cluster_affinity_digest: String::new(),
            dwo_file_name: String::new(),
            canonical_index_digest: String::new(),
        };
        let mut hinted = base.clone();
        hinted.primary_bc_raw_size = 123_456_789;
        hinted.cluster_affinity_digest = digest('f');

        let args = vec![
            "--target=x86_64-unknown-linux-gnu".to_string(),
            "-O2".to_string(),
        ];
        let k_base = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &base,
        )
        .unwrap();
        let k_hinted = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &hinted,
        )
        .unwrap();
        assert_eq!(k_base, k_hinted);
    }

    #[test]
    fn validates_exact_input_sizes_and_s3_download_plans() {
        use crate::proto::{DtltoInputSize, DtltoS3DownloadPlan};

        assert!(validate_dtlto_id("batch_id", ".").is_err());
        assert!(validate_dtlto_id("batch_id", "..").is_err());

        let make_submit = |input_sizes: Vec<DtltoInputSize>| ThinLtoBatchSubmit {
            batch_id: "batch-s3".to_string(),
            parent_job_id: "job-s3".to_string(),
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            common_backend_args: vec!["-O2".to_string()],
            jobs: vec![sample_job(0, 'c')],
            input_sizes,
        };

        // Exact 1-to-1 coverage passes.
        assert!(
            validate_dtlto_batch_submit(&make_submit(vec![
                DtltoInputSize {
                    digest: digest('a'),
                    raw_size: 100,
                },
                DtltoInputSize {
                    digest: digest('b'),
                    raw_size: 200,
                },
                DtltoInputSize {
                    digest: digest('c'),
                    raw_size: 300,
                },
            ]))
            .is_ok()
        );

        // Missing entry rejected.
        assert!(
            validate_dtlto_batch_submit(&make_submit(vec![
                DtltoInputSize {
                    digest: digest('a'),
                    raw_size: 100,
                },
                DtltoInputSize {
                    digest: digest('b'),
                    raw_size: 200,
                },
            ]))
            .is_err()
        );

        // Duplicate entry rejected.
        assert!(
            validate_dtlto_batch_submit(&make_submit(vec![
                DtltoInputSize {
                    digest: digest('a'),
                    raw_size: 100,
                },
                DtltoInputSize {
                    digest: digest('a'),
                    raw_size: 100,
                },
                DtltoInputSize {
                    digest: digest('b'),
                    raw_size: 200,
                },
            ]))
            .is_err()
        );

        // Extra unknown digest rejected.
        assert!(
            validate_dtlto_batch_submit(&make_submit(vec![
                DtltoInputSize {
                    digest: digest('a'),
                    raw_size: 100,
                },
                DtltoInputSize {
                    digest: digest('b'),
                    raw_size: 200,
                },
                DtltoInputSize {
                    digest: digest('d'),
                    raw_size: 300,
                },
            ]))
            .is_err()
        );

        // Oversize raw_size rejected.
        assert!(
            validate_dtlto_batch_submit(&make_submit(vec![
                DtltoInputSize {
                    digest: digest('a'),
                    raw_size: MAX_DTLTO_SINGLE_INPUT_BYTES + 1,
                },
                DtltoInputSize {
                    digest: digest('b'),
                    raw_size: 200,
                },
                DtltoInputSize {
                    digest: digest('c'),
                    raw_size: 300,
                },
            ]))
            .is_err()
        );

        let make_task = |s3_download_plans: Vec<DtltoS3DownloadPlan>| ThinLtoBackendTask {
            task_id: "task-1".to_string(),
            batch_id: "batch-s3".to_string(),
            parent_job_id: "job-s3".to_string(),
            job_index: 0,
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            common_backend_args: vec!["-O2".to_string()],
            primary_bc_name: "mod0.bc".to_string(),
            primary_bc_digest: digest('a'),
            index_bc_name: "mod0.thinlto.bc".to_string(),
            index_bc_digest: digest('b'),
            imports: vec![],
            tenant_id: "acme".to_string(),
            min_memory_bytes: 0,
            s3_download_plans,
            dwo_file_name: String::new(),
        };

        // Valid pack + standalone plans pass.
        assert!(
            validate_dtlto_backend_task(&make_task(vec![
                DtltoS3DownloadPlan {
                    item_id: "p0".to_string(),
                    is_pack: true,
                    member_digests: Vec::new(),
                    presigned_get_url: "https://s3.example/p0".to_string(),
                    expires_at_unix_secs: 1000,
                    raw_size: 0,
                    pack_manifest_digest: digest('e'),
                },
                DtltoS3DownloadPlan {
                    item_id: digest('a'),
                    is_pack: false,
                    member_digests: vec![digest('a')],
                    presigned_get_url: "http://127.0.0.1:9000/a".to_string(),
                    expires_at_unix_secs: 1000,
                    raw_size: 2 * 1024 * 1024,
                    pack_manifest_digest: String::new(),
                },
            ]))
            .is_ok()
        );

        // Invalid pack (non-empty member_digests, non-zero raw_size, bad manifest, bad scheme) rejected.
        assert!(
            validate_dtlto_backend_task(&make_task(vec![DtltoS3DownloadPlan {
                item_id: "p0".to_string(),
                is_pack: true,
                member_digests: vec![digest('a')],
                presigned_get_url: "https://s3.example/p0".to_string(),
                expires_at_unix_secs: 1000,
                raw_size: 0,
                pack_manifest_digest: digest('e'),
            }]))
            .is_err()
        );
        assert!(
            validate_dtlto_backend_task(&make_task(vec![DtltoS3DownloadPlan {
                item_id: "p0".to_string(),
                is_pack: true,
                member_digests: Vec::new(),
                presigned_get_url: "https://s3.example/p0".to_string(),
                expires_at_unix_secs: 1000,
                raw_size: 123,
                pack_manifest_digest: digest('e'),
            }]))
            .is_err()
        );
        assert!(
            validate_dtlto_backend_task(&make_task(vec![DtltoS3DownloadPlan {
                item_id: "p0".to_string(),
                is_pack: true,
                member_digests: Vec::new(),
                presigned_get_url: "ftp://s3.example/p0".to_string(),
                expires_at_unix_secs: 1000,
                raw_size: 0,
                pack_manifest_digest: digest('e'),
            }]))
            .is_err()
        );
        // Invalid standalone (non-empty pack_manifest_digest, wrong member count) rejected.
        assert!(
            validate_dtlto_backend_task(&make_task(vec![DtltoS3DownloadPlan {
                item_id: digest('a'),
                is_pack: false,
                member_digests: vec![digest('a')],
                presigned_get_url: "https://s3.example/a".to_string(),
                expires_at_unix_secs: 1000,
                raw_size: 2048,
                pack_manifest_digest: digest('e'),
            }]))
            .is_err()
        );
    }

    #[test]
    fn validate_dtlto_dwo_file_name_accepts_safe_and_rejects_unsafe() {
        assert!(validate_dtlto_dwo_file_name("").is_ok());
        assert!(validate_dtlto_dwo_file_name("/abs/path/dwo/app/mod.dwo").is_ok());
        assert!(validate_dtlto_dwo_file_name("dwo/app_0.dwo").is_ok());

        let exact_max = format!("{}.dwo", "a".repeat(MAX_DTLTO_DWO_FILE_NAME_BYTES - 4));
        assert_eq!(exact_max.len(), MAX_DTLTO_DWO_FILE_NAME_BYTES);
        assert!(validate_dtlto_dwo_file_name(&exact_max).is_ok());

        let over_max = format!("{}.dwo", "a".repeat(MAX_DTLTO_DWO_FILE_NAME_BYTES - 3));
        assert_eq!(over_max.len(), MAX_DTLTO_DWO_FILE_NAME_BYTES + 1);

        for bad in [
            "-split.dwo",
            "@rsp.dwo",
            "/abs/path/mod.o",
            "/abs/path/mod",
            "mod.dwo.tmp",
            "../mod.dwo",
            "/abs/../mod.dwo",
            "a/b/..//mod.dwo",
            "mod\0.dwo",
            "mod\n.dwo",
            "mod\x1f.dwo",
            "mod 1.dwo",
            "mod\t.dwo",
            "a\\mod.dwo",
            "/__shardc__/emit/mod.dwo",
            "__shardc__/mod.dwo",
            &over_max,
        ] {
            assert!(
                validate_dtlto_dwo_file_name(bad).is_err(),
                "expected rejection for dwo_file_name {bad:?}"
            );
        }

        // Also verified end-to-end inside validate_dtlto_batch_submit and validate_dtlto_backend_task.
        let mut ok_job = sample_job(0, 'c');
        ok_job.dwo_file_name = "/abs/path/dwo/app/mod.dwo".to_string();
        let ok_submit = ThinLtoBatchSubmit {
            batch_id: "batch-dwo".to_string(),
            parent_job_id: "job-dwo".to_string(),
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            common_backend_args: vec!["-O2".to_string()],
            jobs: vec![ok_job.clone()],
            input_sizes: Vec::new(),
        };
        assert!(validate_dtlto_batch_submit(&ok_submit).is_ok());

        let mut bad_submit = ok_submit;
        bad_submit.jobs[0].dwo_file_name = "/abs/../escape.dwo".to_string();
        assert!(validate_dtlto_batch_submit(&bad_submit).is_err());

        let mut task = ThinLtoBackendTask {
            task_id: "task-dwo".to_string(),
            batch_id: "batch-dwo".to_string(),
            parent_job_id: "job-dwo".to_string(),
            job_index: 0,
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            common_backend_args: vec!["-O2".to_string()],
            primary_bc_name: "mod0.bc".to_string(),
            primary_bc_digest: digest('a'),
            index_bc_name: "mod0.thinlto.bc".to_string(),
            index_bc_digest: digest('b'),
            imports: Vec::new(),
            tenant_id: "acme".to_string(),
            min_memory_bytes: 0,
            s3_download_plans: Vec::new(),
            dwo_file_name: "/abs/path/dwo/app/mod.dwo".to_string(),
        };
        assert!(validate_dtlto_backend_task(&task).is_ok());
        task.dwo_file_name = "/__shardc__/emit/mod.dwo".to_string();
        assert!(validate_dtlto_backend_task(&task).is_err());
    }

    #[test]
    fn compute_dtlto_object_cache_key_binds_dwo_file_name_preserving_empty_parity() {
        let mut job_empty = sample_job(0, 'c');
        job_empty.imports.push(ThinLtoImportInput {
            name: "imp_a.bc".to_string(),
            digest: digest('d'),
        });
        let args = vec![
            "--target=x86_64-unknown-linux-gnu".to_string(),
            "-O2".to_string(),
        ];

        // Compute the exact pre-M2a digest independently (no DTLTO_DWO_CACHE_KEY_TAG).
        let expected_pre_m2a = {
            let mut h = blake3::Hasher::new();
            feed_len_prefixed_bytes(&mut h, DTLTO_OBJECT_CACHE_KEY_DOMAIN);
            feed_len_prefixed_str(&mut h, "acme");
            h.update(&22u32.to_le_bytes());
            feed_len_prefixed_str(&mut h, "x86_64-unknown-linux-gnu");
            h.update(&(args.len() as u64).to_le_bytes());
            for a in &args {
                feed_len_prefixed_str(&mut h, a);
            }
            feed_len_prefixed_str(&mut h, &job_empty.primary_bc_name);
            feed_len_prefixed_str(&mut h, &job_empty.primary_bc_digest);
            feed_len_prefixed_str(&mut h, &job_empty.index_bc_digest);
            let sorted: BTreeSet<(&str, &str)> = job_empty
                .imports
                .iter()
                .map(|i| (i.name.as_str(), i.digest.as_str()))
                .collect();
            h.update(&(sorted.len() as u64).to_le_bytes());
            for (n, d) in sorted {
                feed_len_prefixed_str(&mut h, n);
                feed_len_prefixed_str(&mut h, d);
            }
            h.finalize().to_hex().to_string()
        };

        let k_empty = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &job_empty,
        )
        .unwrap();
        assert_eq!(k_empty, expected_pre_m2a);

        let mut job_dwo_a = job_empty.clone();
        job_dwo_a.dwo_file_name = "/abs/out/dwo/app/mod0.dwo".to_string();
        let k_dwo_a = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &job_dwo_a,
        )
        .unwrap();

        let mut job_dwo_b = job_empty;
        job_dwo_b.dwo_file_name = "/abs/out/dwo/app/mod1.dwo".to_string();
        let k_dwo_b = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &job_dwo_b,
        )
        .unwrap();

        assert_ne!(k_empty, k_dwo_a);
        assert_ne!(k_empty, k_dwo_b);
        assert_ne!(k_dwo_a, k_dwo_b);
    }

    #[test]
    fn validate_dtlto_batch_submit_canonical_index_digest_bounds() {
        use crate::proto::DtltoInputSize;

        let make_submit = |canonical_index_digest: String, input_sizes: Vec<DtltoInputSize>| {
            let mut job = sample_job(0, 'c');
            job.canonical_index_digest = canonical_index_digest;
            ThinLtoBatchSubmit {
                batch_id: "batch-canon".to_string(),
                parent_job_id: "job-canon".to_string(),
                llvm_major: 22,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                common_backend_args: vec!["-O2".to_string()],
                jobs: vec![job],
                input_sizes,
            }
        };

        // Empty canonical_index_digest accepted.
        let validated_empty =
            validate_dtlto_batch_submit(&make_submit(String::new(), Vec::new())).unwrap();
        assert_eq!(
            validated_empty.unique_digests,
            vec![digest('a'), digest('b'), digest('c')]
        );

        // Valid 64-hex lowercase canonical_index_digest accepted and NOT added to unique_digests
        // or expected in input_sizes.
        let canon = digest('e');
        let sizes = vec![
            DtltoInputSize {
                digest: digest('a'),
                raw_size: 100,
            },
            DtltoInputSize {
                digest: digest('b'),
                raw_size: 200,
            },
            DtltoInputSize {
                digest: digest('c'),
                raw_size: 300,
            },
        ];
        let validated_canon = validate_dtlto_batch_submit(&make_submit(canon.clone(), sizes)).unwrap();
        assert_eq!(
            validated_canon.unique_digests,
            vec![digest('a'), digest('b'), digest('c')]
        );
        assert!(!validated_canon.unique_digests.contains(&canon));

        // Including canonical_index_digest in input_sizes fails because it is not a batch input.
        let bad_sizes = vec![
            DtltoInputSize {
                digest: digest('a'),
                raw_size: 100,
            },
            DtltoInputSize {
                digest: digest('b'),
                raw_size: 200,
            },
            DtltoInputSize {
                digest: digest('c'),
                raw_size: 300,
            },
            DtltoInputSize {
                digest: canon,
                raw_size: 400,
            },
        ];
        assert!(
            validate_dtlto_batch_submit(&make_submit(digest('e'), bad_sizes)).is_err()
        );

        // Malformed canonical_index_digest (uppercase, wrong length, non-hex) rejected.
        for bad in [
            "E".repeat(64),
            "e".repeat(63),
            "e".repeat(65),
            format!("{}g", "e".repeat(63)),
            "not-hex".to_string(),
        ] {
            let err = validate_dtlto_batch_submit(&make_submit(bad.clone(), Vec::new()))
                .unwrap_err();
            assert!(
                err.contains("canonical_index_digest"),
                "expected canonical_index_digest error for {bad:?}, got {err}"
            );
        }
    }

    #[test]
    fn compute_dtlto_object_cache_key_canonical_index_invariants() {
        let mut job_legacy = sample_job(0, 'c');
        job_legacy.imports.push(ThinLtoImportInput {
            name: "imp_a.bc".to_string(),
            digest: digest('d'),
        });
        let args = vec![
            "--target=x86_64-unknown-linux-gnu".to_string(),
            "-O2".to_string(),
        ];

        // 1. Legacy parity: empty canonical_index_digest matches exact legacy preimage.
        let expected_legacy = {
            let mut h = blake3::Hasher::new();
            feed_len_prefixed_bytes(&mut h, DTLTO_OBJECT_CACHE_KEY_DOMAIN);
            feed_len_prefixed_str(&mut h, "acme");
            h.update(&22u32.to_le_bytes());
            feed_len_prefixed_str(&mut h, "x86_64-unknown-linux-gnu");
            h.update(&(args.len() as u64).to_le_bytes());
            for a in &args {
                feed_len_prefixed_str(&mut h, a);
            }
            feed_len_prefixed_str(&mut h, &job_legacy.primary_bc_name);
            feed_len_prefixed_str(&mut h, &job_legacy.primary_bc_digest);
            feed_len_prefixed_str(&mut h, &job_legacy.index_bc_digest);
            let sorted: BTreeSet<(&str, &str)> = job_legacy
                .imports
                .iter()
                .map(|i| (i.name.as_str(), i.digest.as_str()))
                .collect();
            h.update(&(sorted.len() as u64).to_le_bytes());
            for (n, d) in sorted {
                feed_len_prefixed_str(&mut h, n);
                feed_len_prefixed_str(&mut h, d);
            }
            h.finalize().to_hex().to_string()
        };
        let k_legacy = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &job_legacy,
        )
        .unwrap();
        assert_eq!(k_legacy, expected_legacy);

        // 2. Invariance: different raw index_bc_digest + index_bc_name, same canonical_index_digest.
        let mut job_canon_1 = job_legacy.clone();
        job_canon_1.index_bc_name = "perm1.thinlto.bc".to_string();
        job_canon_1.index_bc_digest = digest('1');
        job_canon_1.canonical_index_digest = digest('e');

        let mut job_canon_2 = job_legacy.clone();
        job_canon_2.index_bc_name = "perm2.thinlto.bc".to_string();
        job_canon_2.index_bc_digest = digest('2');
        job_canon_2.canonical_index_digest = digest('e');

        let k_canon_1 = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &job_canon_1,
        )
        .unwrap();
        let k_canon_2 = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &job_canon_2,
        )
        .unwrap();
        assert_eq!(k_canon_1, k_canon_2);

        // 3. Domain separation: canonical_index_digest = X differs from empty + index_bc_digest = X.
        let mut job_raw_x = job_legacy.clone();
        job_raw_x.index_bc_digest = digest('e');
        job_raw_x.canonical_index_digest = String::new();
        let k_raw_x = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &job_raw_x,
        )
        .unwrap();
        assert_ne!(k_canon_1, k_raw_x);

        // 4. Sensitivity: different canonical_index_digest produces a different cache key.
        let mut job_canon_diff = job_canon_1;
        job_canon_diff.canonical_index_digest = digest('f');
        let k_canon_diff = compute_dtlto_object_cache_key(
            "acme",
            22,
            "x86_64-unknown-linux-gnu",
            &args,
            &job_canon_diff,
        )
        .unwrap();
        assert_ne!(k_canon_1, k_canon_diff);
    }

    #[test]
    fn rlib_split_cache_key_and_manifest_validation() {
        use crate::proto::{RlibSplitManifestProto, RlibSplitMemberSpec, RlibSplitSliceSpec};

        let rlib_d = digest('a');
        let k_base = compute_rlib_split_cache_key(
            "acme",
            &rlib_d,
            true,
            22,
            true,
            RLIB_SPLIT_MANIFEST_SCHEMA_VERSION,
        )
        .unwrap();
        assert!(is_valid_blake3_hex(&k_base));
        assert_eq!(
            k_base,
            compute_rlib_split_cache_key(
                "acme",
                &rlib_d,
                true,
                22,
                true,
                RLIB_SPLIT_MANIFEST_SCHEMA_VERSION,
            )
            .unwrap()
        );

        // Sensitive to every key parameter.
        assert_ne!(
            k_base,
            compute_rlib_split_cache_key(
                "globex",
                &rlib_d,
                true,
                22,
                true,
                RLIB_SPLIT_MANIFEST_SCHEMA_VERSION
            )
            .unwrap()
        );
        assert_ne!(
            k_base,
            compute_rlib_split_cache_key(
                "acme",
                &digest('b'),
                true,
                22,
                true,
                RLIB_SPLIT_MANIFEST_SCHEMA_VERSION
            )
            .unwrap()
        );
        assert_ne!(
            k_base,
            compute_rlib_split_cache_key(
                "acme",
                &rlib_d,
                false,
                22,
                true,
                RLIB_SPLIT_MANIFEST_SCHEMA_VERSION
            )
            .unwrap()
        );
        assert_ne!(
            k_base,
            compute_rlib_split_cache_key(
                "acme",
                &rlib_d,
                true,
                23,
                true,
                RLIB_SPLIT_MANIFEST_SCHEMA_VERSION
            )
            .unwrap()
        );
        assert_ne!(
            k_base,
            compute_rlib_split_cache_key(
                "acme",
                &rlib_d,
                true,
                22,
                false,
                RLIB_SPLIT_MANIFEST_SCHEMA_VERSION
            )
            .unwrap()
        );

        // Rejects invalid namespace, digest, llvm_major, schema version.
        assert!(
            compute_rlib_split_cache_key(
                "",
                &rlib_d,
                true,
                22,
                true,
                RLIB_SPLIT_MANIFEST_SCHEMA_VERSION
            )
            .is_err()
        );
        assert!(
            compute_rlib_split_cache_key(
                "public",
                &rlib_d,
                true,
                22,
                true,
                RLIB_SPLIT_MANIFEST_SCHEMA_VERSION
            )
            .is_err()
        );
        assert!(
            compute_rlib_split_cache_key(
                "acme",
                "bad-digest",
                true,
                22,
                true,
                RLIB_SPLIT_MANIFEST_SCHEMA_VERSION
            )
            .is_err()
        );
        assert!(
            compute_rlib_split_cache_key(
                "acme",
                &rlib_d,
                true,
                21,
                true,
                RLIB_SPLIT_MANIFEST_SCHEMA_VERSION
            )
            .is_err()
        );
        assert!(
            compute_rlib_split_cache_key(
                "acme",
                &rlib_d,
                true,
                1001,
                true,
                RLIB_SPLIT_MANIFEST_SCHEMA_VERSION
            )
            .is_err()
        );
        assert!(compute_rlib_split_cache_key("acme", &rlib_d, true, 22, true, 1).is_err());
        assert!(compute_rlib_split_cache_key("acme", &rlib_d, true, 22, true, 2).is_err());
        assert!(compute_rlib_split_cache_key("acme", &rlib_d, true, 22, true, 3).is_err());
        assert!(compute_rlib_split_cache_key("acme", &rlib_d, true, 22, true, 4).is_err());
        assert!(compute_rlib_split_cache_key("acme", &rlib_d, true, 22, true, 5).is_err());
        assert!(compute_rlib_split_cache_key("acme", &rlib_d, true, 22, true, 6).is_err());
        assert!(compute_rlib_split_cache_key("acme", &rlib_d, true, 22, true, 7).is_err());
        assert!(
            compute_rlib_split_cache_key(
                "acme",
                &rlib_d,
                true,
                22,
                true,
                RLIB_SPLIT_MANIFEST_SCHEMA_VERSION + 1
            )
            .is_err()
        );

        let slice_digest = |member_idx: u32, p: usize| -> String {
            blake3::hash(format!("slice-{member_idx}-{p}").as_bytes())
                .to_hex()
                .to_string()
        };
        let make_member =
            |member_idx: u32, orig_bitcode_size: u64, ways: usize, slice_size: u64| {
                RlibSplitMemberSpec {
                    member_idx,
                    orig_bitcode_size,
                    slices: (0..ways)
                        .map(|p| RlibSplitSliceSpec {
                            file_name: format!("m{member_idx}_p{p}.bc"),
                            digest: slice_digest(member_idx, p),
                            raw_size: slice_size,
                        })
                        .collect(),
                }
            };

        // Valid 2-way (10 MiB) + 8-way (40 MiB) + 32-way (160 MiB) manifest with shared duplicate slice digest.
        let mut m_valid = RlibSplitManifestProto {
            members: vec![
                make_member(1, RLIB_SPLIT_MIN_MEMBER_BYTES, RLIB_SPLIT_WAYS_SMALL, 12_000_000),
                make_member(2, RLIB_SPLIT_LARGE_MEMBER_BYTES, RLIB_SPLIT_WAYS_DEFAULT, 16_000_000),
                make_member(7, RLIB_SPLIT_MEGA_MEMBER_BYTES, RLIB_SPLIT_WAYS_MEGA, 24_000_000),
            ],
        };
        // Share slice (2, 0) into (7, 0) with identical raw_size (16_000_000).
        m_valid.members[2].slices[0].digest = m_valid.members[1].slices[0].digest.clone();
        m_valid.members[2].slices[0].raw_size = 16_000_000;
        let validated = validate_rlib_split_manifest(&m_valid).unwrap();
        assert_eq!(validated.unique_slices.len(), 2 + 8 + 32 - 1);
        let expected_total = 2 * 12_000_000 + 8 * 16_000_000 + 16_000_000 + 31 * 24_000_000;
        assert_eq!(validated.total_manifest_bytes, expected_total);
        assert_eq!(validated.unique_slice_bytes, expected_total - 16_000_000);

        // Rejects empty members.
        assert!(validate_rlib_split_manifest(&RlibSplitManifestProto { members: vec![] }).is_err());

        // Rejects duplicate member_idx.
        assert!(
            validate_rlib_split_manifest(&RlibSplitManifestProto {
                members: vec![
                    make_member(1, RLIB_SPLIT_MIN_MEMBER_BYTES, RLIB_SPLIT_WAYS_SMALL, 1024),
                    make_member(1, RLIB_SPLIT_MIN_MEMBER_BYTES, RLIB_SPLIT_WAYS_SMALL, 1024),
                ],
            })
            .is_err()
        );

        // Rejects orig_bitcode_size < 10 MiB.
        assert!(
            validate_rlib_split_manifest(&RlibSplitManifestProto {
                members: vec![make_member(
                    0,
                    RLIB_SPLIT_MIN_MEMBER_BYTES - 1,
                    RLIB_SPLIT_WAYS_SMALL,
                    1024
                )],
            })
            .is_err()
        );

        // Rejects wrong slice count for size across tiers (10..20, 20..40, 40..80, 80..160, 160..320, 320..640, >= 640 MiB).
        assert!(
            validate_rlib_split_manifest(&RlibSplitManifestProto {
                members: vec![make_member(0, 32 * 1024 * 1024, 8, 1024)],
            })
            .is_err()
        );
        assert!(
            validate_rlib_split_manifest(&RlibSplitManifestProto {
                members: vec![make_member(0, 400 * 1024 * 1024, 8, 1024)],
            })
            .is_err()
        );
        assert!(
            validate_rlib_split_manifest(&RlibSplitManifestProto {
                members: vec![make_member(0, 200 * 1024 * 1024, 8, 1024)],
            })
            .is_err()
        );
        assert!(
            validate_rlib_split_manifest(&RlibSplitManifestProto {
                members: vec![make_member(0, 700 * 1024 * 1024, 64, 1024)],
            })
            .is_err()
        );
        assert!(
            validate_rlib_split_manifest(&RlibSplitManifestProto {
                members: vec![make_member(0, RLIB_SPLIT_LARGE_MEMBER_BYTES, 4, 1024)],
            })
            .is_err()
        );

        // Rejects wrong slice filename.
        let mut bad_name = RlibSplitManifestProto {
            members: vec![make_member(0, RLIB_SPLIT_MEDIUM_MEMBER_BYTES, RLIB_SPLIT_WAYS_MEDIUM, 1024)],
        };
        bad_name.members[0].slices[0].file_name = "m0_p1.bc".to_string();
        assert!(validate_rlib_split_manifest(&bad_name).is_err());
        bad_name.members[0].slices[0].file_name = "bad.bc".to_string();
        assert!(validate_rlib_split_manifest(&bad_name).is_err());

        // Rejects invalid slice digest.
        let mut bad_slice_digest = RlibSplitManifestProto {
            members: vec![make_member(0, RLIB_SPLIT_MEDIUM_MEMBER_BYTES, RLIB_SPLIT_WAYS_MEDIUM, 1024)],
        };
        bad_slice_digest.members[0].slices[3].digest = "A".repeat(64);
        assert!(validate_rlib_split_manifest(&bad_slice_digest).is_err());

        // Rejects raw_size == 0 and raw_size > 1 GiB.
        let mut zero_size = RlibSplitManifestProto {
            members: vec![make_member(0, RLIB_SPLIT_MEDIUM_MEMBER_BYTES, RLIB_SPLIT_WAYS_MEDIUM, 1024)],
        };
        zero_size.members[0].slices[2].raw_size = 0;
        assert!(validate_rlib_split_manifest(&zero_size).is_err());

        let mut huge_slice = RlibSplitManifestProto {
            members: vec![make_member(0, RLIB_SPLIT_MEDIUM_MEMBER_BYTES, RLIB_SPLIT_WAYS_MEDIUM, 1024)],
        };
        huge_slice.members[0].slices[2].raw_size = RLIB_SPLIT_MAX_SLICE_BYTES + 1;
        assert!(validate_rlib_split_manifest(&huge_slice).is_err());

        // Rejects conflicting raw_size for duplicate slice_digest.
        let mut conflicting_dup = RlibSplitManifestProto {
            members: vec![make_member(0, RLIB_SPLIT_MEDIUM_MEMBER_BYTES, RLIB_SPLIT_WAYS_MEDIUM, 1024)],
        };
        conflicting_dup.members[0].slices[1].digest =
            conflicting_dup.members[0].slices[0].digest.clone();
        conflicting_dup.members[0].slices[1].raw_size = 2048;
        assert!(validate_rlib_split_manifest(&conflicting_dup).is_err());

        // Accepts > 256 slices up to RLIB_SPLIT_MAX_TOTAL_SLICES (16 * 128 = 2048 passes) and rejects 2050 > 2048.
        let ok_2048 = RlibSplitManifestProto {
            members: (0..16u32)
                .map(|idx| {
                    make_member(
                        idx,
                        RLIB_SPLIT_TERA_MEMBER_BYTES,
                        RLIB_SPLIT_WAYS_TERA,
                        1024,
                    )
                })
                .collect(),
        };
        assert_eq!(
            validate_rlib_split_manifest(&ok_2048).unwrap().unique_slices.len(),
            RLIB_SPLIT_MAX_TOTAL_SLICES
        );

        let mut too_many_slices_members: Vec<_> = (0..16u32)
            .map(|idx| {
                make_member(
                    idx,
                    RLIB_SPLIT_TERA_MEMBER_BYTES,
                    RLIB_SPLIT_WAYS_TERA,
                    1024,
                )
            })
            .collect();
        too_many_slices_members.push(make_member(
            16,
            RLIB_SPLIT_MIN_MEMBER_BYTES,
            RLIB_SPLIT_WAYS_SMALL,
            1024,
        ));
        let too_many_slices = RlibSplitManifestProto {
            members: too_many_slices_members,
        };
        let too_many_err = validate_rlib_split_manifest(&too_many_slices).unwrap_err();
        assert!(
            too_many_err.contains(&RLIB_SPLIT_MAX_TOTAL_SLICES.to_string()),
            "expected error mentioning {RLIB_SPLIT_MAX_TOTAL_SLICES}, got: {too_many_err}"
        );

        // Rejects total manifest bytes > 16 GiB (e.g. 16 slices of 1 GiB + 2 slices of 1B > 16 GiB).
        let m_16gib = RlibSplitManifestProto {
            members: vec![make_member(
                0,
                RLIB_SPLIT_XLARGE_MEMBER_BYTES,
                RLIB_SPLIT_WAYS_XLARGE,
                RLIB_SPLIT_MAX_SLICE_BYTES,
            )],
        };
        assert_eq!(
            validate_rlib_split_manifest(&m_16gib).unwrap().total_manifest_bytes,
            RLIB_SPLIT_MAX_MANIFEST_BYTES
        );
        let m_over_16gib = RlibSplitManifestProto {
            members: vec![
                make_member(
                    0,
                    RLIB_SPLIT_XLARGE_MEMBER_BYTES,
                    RLIB_SPLIT_WAYS_XLARGE,
                    RLIB_SPLIT_MAX_SLICE_BYTES,
                ),
                make_member(1, RLIB_SPLIT_MIN_MEMBER_BYTES, RLIB_SPLIT_WAYS_SMALL, 1),
            ],
        };
        assert!(validate_rlib_split_manifest(&m_over_16gib).is_err());
    }

    #[test]
    fn rlib_split_expected_ways_tiers() {
        let mib = 1024 * 1024;
        assert_eq!(rlib_split_expected_ways(10 * mib), 2);
        assert_eq!(rlib_split_expected_ways(20 * mib - 1), 2);
        assert_eq!(rlib_split_expected_ways(20 * mib), 4);
        assert_eq!(rlib_split_expected_ways(40 * mib - 1), 4);
        assert_eq!(rlib_split_expected_ways(40 * mib), 8);
        assert_eq!(rlib_split_expected_ways(80 * mib - 1), 8);
        assert_eq!(rlib_split_expected_ways(80 * mib), 16);
        assert_eq!(rlib_split_expected_ways(160 * mib - 1), 16);
        assert_eq!(rlib_split_expected_ways(160 * mib), 32);
        assert_eq!(rlib_split_expected_ways(320 * mib - 1), 32);
        assert_eq!(rlib_split_expected_ways(320 * mib), 64);
        assert_eq!(rlib_split_expected_ways(587 * mib), 64);
        assert_eq!(rlib_split_expected_ways(640 * mib - 1), 64);
        assert_eq!(rlib_split_expected_ways(640 * mib), 128);

        let below_min = crate::proto::RlibSplitManifestProto {
            members: vec![crate::proto::RlibSplitMemberSpec {
                member_idx: 0,
                orig_bitcode_size: 10 * mib - 1,
                slices: (0..2)
                    .map(|p| crate::proto::RlibSplitSliceSpec {
                        file_name: format!("m0_p{p}.bc"),
                        digest: blake3::hash(format!("s-{p}").as_bytes())
                            .to_hex()
                            .to_string(),
                        raw_size: 1024,
                    })
                    .collect(),
            }],
        };
        assert!(validate_rlib_split_manifest(&below_min).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rlib_split_worker_constant_parity() {
        assert_eq!(
            RLIB_SPLIT_MIN_MEMBER_BYTES,
            crate::worker::rlib_unpack::GIANT_BITCODE_SPLIT_THRESHOLD_BYTES
        );
        assert_eq!(
            RLIB_SPLIT_MEDIUM_MEMBER_BYTES,
            crate::worker::rlib_unpack::MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES
        );
        assert_eq!(
            RLIB_SPLIT_LARGE_MEMBER_BYTES,
            crate::worker::rlib_unpack::LARGE_BITCODE_SPLIT_THRESHOLD_BYTES
        );
        assert_eq!(
            RLIB_SPLIT_XLARGE_MEMBER_BYTES,
            crate::worker::rlib_unpack::XLARGE_BITCODE_SPLIT_THRESHOLD_BYTES
        );
        assert_eq!(
            RLIB_SPLIT_MEGA_MEMBER_BYTES,
            crate::worker::rlib_unpack::MEGA_BITCODE_SPLIT_THRESHOLD_BYTES
        );
        assert_eq!(
            RLIB_SPLIT_GIGA_MEMBER_BYTES,
            crate::worker::rlib_unpack::GIGA_BITCODE_SPLIT_THRESHOLD_BYTES
        );
        assert_eq!(
            RLIB_SPLIT_TERA_MEMBER_BYTES,
            crate::worker::rlib_unpack::TERA_BITCODE_SPLIT_THRESHOLD_BYTES
        );
        assert_eq!(
            RLIB_SPLIT_WAYS_SMALL,
            crate::worker::rlib_unpack::SMALL_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            RLIB_SPLIT_WAYS_MEDIUM,
            crate::worker::rlib_unpack::MEDIUM_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            RLIB_SPLIT_WAYS_DEFAULT,
            crate::worker::rlib_unpack::GIANT_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            RLIB_SPLIT_WAYS_XLARGE,
            crate::worker::rlib_unpack::XLARGE_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            RLIB_SPLIT_WAYS_MEGA,
            crate::worker::rlib_unpack::MEGA_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            RLIB_SPLIT_WAYS_GIGA,
            crate::worker::rlib_unpack::GIGA_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            RLIB_SPLIT_WAYS_TERA,
            crate::worker::rlib_unpack::TERA_BITCODE_SPLIT_WAYS
        );
        for sz in [
            RLIB_SPLIT_MIN_MEMBER_BYTES,
            RLIB_SPLIT_MEDIUM_MEMBER_BYTES - 1,
            RLIB_SPLIT_MEDIUM_MEMBER_BYTES,
            RLIB_SPLIT_LARGE_MEMBER_BYTES - 1,
            RLIB_SPLIT_LARGE_MEMBER_BYTES,
            RLIB_SPLIT_XLARGE_MEMBER_BYTES - 1,
            RLIB_SPLIT_XLARGE_MEMBER_BYTES,
            RLIB_SPLIT_MEGA_MEMBER_BYTES - 1,
            RLIB_SPLIT_MEGA_MEMBER_BYTES,
            RLIB_SPLIT_GIGA_MEMBER_BYTES - 1,
            RLIB_SPLIT_GIGA_MEMBER_BYTES,
            RLIB_SPLIT_TERA_MEMBER_BYTES - 1,
            RLIB_SPLIT_TERA_MEMBER_BYTES,
            RLIB_SPLIT_TERA_MEMBER_BYTES + 1,
        ] {
            assert_eq!(
                rlib_split_expected_ways(sz),
                crate::worker::rlib_unpack::giant_bitcode_split_ways(sz)
            );
        }
        assert_eq!(
            RLIB_SPLIT_MAX_SLICE_BYTES,
            crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES as u64
        );
        assert_eq!(
            RLIB_SPLIT_MAX_MANIFEST_BYTES,
            crate::worker::rlib_unpack::DEFAULT_MAX_DTLTO_STAGED_BYTES
        );
        assert_eq!(MIN_DTLTO_LLVM_MAJOR, crate::worker::clang::MIN_DTLTO_CLANG_MAJOR);
    }
}
