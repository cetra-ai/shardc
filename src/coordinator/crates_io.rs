use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Component, Path};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::action_cache::PUBLIC_NAMESPACE;
use crate::cas::{CasBlobKey, CasStore};
use crate::coordinator::cas_visibility::CasVisibilityStore;
use crate::proto::CratesIoHint;
use crate::tree_bundle::{
    MAX_TREE_BUNDLE_ENTRIES, TreeEntry, TreeEntryKind, encode_tree_bundle,
    normalize_relative_symlink_target,
};

pub const MAX_CONCURRENT_CRATES_IO_FETCHES: usize = 16;
pub const MAX_HINTS_PER_REQUEST: usize = 64;
pub const CRATES_IO_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const CRATES_IO_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_CIRCUIT_BREAKER_THRESHOLD: u32 = 3;
pub const DEFAULT_CIRCUIT_BREAKER_COOLDOWN: Duration = Duration::from_secs(60);

const MAX_RESPONSE_PREALLOC_BYTES: u64 = 1024 * 1024;
const MAX_TAR_HEADER_SLACK: usize = 65_536;
const DECOMPRESSED_TAR_SLACK_BYTES: u64 = 512 * 1024;

#[derive(Debug)]
struct CircuitBreakerState {
    consecutive_transport_failures: u32,
    open_until: Option<Instant>,
    failure_threshold: u32,
    cooldown: Duration,
}

/// Fetches, verifies, and unpacks immutable `crates.io` `.crate` tarballs into CAS.
#[derive(Debug)]
pub struct CratesIoFetcher {
    base_url_trimmed: String,
    base_parsed: reqwest::Url,
    max_source_bytes: u64,
    http_client: reqwest::Client,
    semaphore: Arc<Semaphore>,
    in_flight: Mutex<HashMap<String, watch::Receiver<Option<bool>>>>,
    circuit_breaker: Mutex<CircuitBreakerState>,
}

struct InFlightFetchGuard {
    fetcher: Arc<CratesIoFetcher>,
    digest: String,
    tx: Option<watch::Sender<Option<bool>>>,
}

impl InFlightFetchGuard {
    fn complete(&mut self, ok: bool) {
        if let Some(tx) = self.tx.take() {
            {
                let mut in_flight = self
                    .fetcher
                    .in_flight
                    .lock()
                    .expect("crates.io in_flight mutex poisoned");
                in_flight.remove(&self.digest);
            }
            let _ = tx.send(Some(ok));
        }
    }

    fn finish(mut self, ok: bool) {
        self.complete(ok);
    }
}

impl Drop for InFlightFetchGuard {
    fn drop(&mut self) {
        self.complete(false);
    }
}

struct BoundedRead<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Read for BoundedRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n == 0 {
                return Ok(0);
            }
            return Err(std::io::Error::other(
                "decompressed .crate stream exceeded limit",
            ));
        }
        let cap = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..cap])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

impl CratesIoFetcher {
    /// Builds a fetcher from `base_url` and `max_source_bytes`.
    /// Returns `Err` if `base_url` is not a valid `http://` or `https://` URL with a host,
    /// or if the HTTP client fails to initialize.
    pub fn new(base_url: &str, max_source_bytes: u64) -> anyhow::Result<Self> {
        Self::with_policy(
            base_url,
            max_source_bytes,
            DEFAULT_CIRCUIT_BREAKER_THRESHOLD,
            DEFAULT_CIRCUIT_BREAKER_COOLDOWN,
            CRATES_IO_CONNECT_TIMEOUT,
            CRATES_IO_REQUEST_TIMEOUT,
        )
    }

    /// Test/config helper allowing custom circuit breaker threshold, cooldown, and timeouts.
    /// Clamps `failure_threshold = failure_threshold.max(1)`.
    pub fn with_policy(
        base_url: &str,
        max_source_bytes: u64,
        failure_threshold: u32,
        cooldown: Duration,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> anyhow::Result<Self> {
        let base_url_trimmed = base_url.trim_end_matches('/').to_string();
        let base_parsed = reqwest::Url::parse(&base_url_trimmed)
            .with_context(|| format!("invalid crates_io_base_url: {base_url:?}"))?;
        if !matches!(base_parsed.scheme(), "http" | "https")
            || base_parsed.host().is_none()
            || base_parsed.query().is_some()
            || base_parsed.fragment().is_some()
        {
            anyhow::bail!(
                "invalid crates_io_base_url {base_url:?}: must be http/https with host and no query/fragment"
            );
        }

        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .user_agent(concat!("many-rusts/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("failed to build crates.io HTTP client")?;

        Ok(Self {
            base_url_trimmed,
            base_parsed,
            max_source_bytes,
            http_client,
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CRATES_IO_FETCHES)),
            in_flight: Mutex::new(HashMap::new()),
            circuit_breaker: Mutex::new(CircuitBreakerState {
                consecutive_transport_failures: 0,
                open_until: None,
                failure_threshold: failure_threshold.max(1),
                cooldown,
            }),
        })
    }

    /// Returns `true` when the offline circuit breaker is currently open (within its cooldown window).
    pub fn is_circuit_open(&self) -> bool {
        let state = self
            .circuit_breaker
            .lock()
            .expect("crates.io circuit breaker mutex poisoned");
        state.open_until.is_some_and(|until| Instant::now() < until)
    }

    fn allow_request(&self) -> bool {
        let mut state = self
            .circuit_breaker
            .lock()
            .expect("crates.io circuit breaker mutex poisoned");
        if let Some(until) = state.open_until {
            if Instant::now() < until {
                return false;
            }
            // Cooldown expired: transition to half-open so the next probe can recover or re-trip.
            state.open_until = None;
            state.consecutive_transport_failures = state.failure_threshold.saturating_sub(1);
        }
        true
    }

    fn record_network_alive(&self) {
        let mut state = self
            .circuit_breaker
            .lock()
            .expect("crates.io circuit breaker mutex poisoned");
        state.consecutive_transport_failures = 0;
        state.open_until = None;
    }

    fn record_transport_failure(&self) {
        let mut state = self
            .circuit_breaker
            .lock()
            .expect("crates.io circuit breaker mutex poisoned");
        state.consecutive_transport_failures =
            state.consecutive_transport_failures.saturating_add(1);
        if state.consecutive_transport_failures >= state.failure_threshold {
            state.open_until = Some(Instant::now() + state.cooldown);
            tracing::warn!(
                cooldown_secs = state.cooldown.as_secs_f64(),
                failures = state.consecutive_transport_failures,
                "crates.io fetch circuit breaker opened"
            );
        }
    }

    fn build_crate_url(&self, hint: &CratesIoHint) -> anyhow::Result<reqwest::Url> {
        let url_str = format!(
            "{}/{}/{}-{}.crate",
            self.base_url_trimmed, hint.crate_name, hint.crate_name, hint.crate_version
        );
        let url =
            reqwest::Url::parse(&url_str).context("failed to parse constructed crates.io URL")?;
        if url.scheme() != self.base_parsed.scheme()
            || url.host() != self.base_parsed.host()
            || url.port_or_known_default() != self.base_parsed.port_or_known_default()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            anyhow::bail!("crates.io URL failed SSRF origin validation");
        }
        Ok(url)
    }

    /// Attempts to fetch and commit into `cas` any digest present in `missing_digests`
    /// that has a valid matching `CratesIoHint` in `hints`.
    /// Returns the set of digests successfully verified and committed to `cas` (pinned with `pin_grace`).
    /// Never returns an error to callers: any invalid hint, circuit-open state, HTTP failure,
    /// size-limit violation, SHA-256 mismatch, or `TreeBundle` BLAKE3 mismatch is logged and
    /// omitted from the returned set so the client uploads its local bundle.
    pub async fn fetch_missing(
        self: &Arc<Self>,
        cas: &Arc<CasStore>,
        missing_digests: &[String],
        hints: &[CratesIoHint],
        pin_grace: Duration,
    ) -> HashSet<String> {
        self.fetch_missing_with_visibility(cas, missing_digests, hints, pin_grace, None)
            .await
    }

    /// Visibility-aware variant of [`Self::fetch_missing`].
    ///
    /// When `cas_visibility` is `Some`, pre-fetch short-circuits occur only if the digest is
    /// already tracked in `"public"`, preventing cross-tenant physical-CAS existence oracles,
    /// and newly verified `crates.io` bundles are durably recorded in `"public"`.
    pub async fn fetch_missing_with_visibility(
        self: &Arc<Self>,
        cas: &Arc<CasStore>,
        missing_digests: &[String],
        hints: &[CratesIoHint],
        pin_grace: Duration,
        cas_visibility: Option<&Arc<CasVisibilityStore>>,
    ) -> HashSet<String> {
        let missing_set: HashSet<&str> = missing_digests.iter().map(String::as_str).collect();
        if missing_set.is_empty() || hints.is_empty() {
            return HashSet::new();
        }

        let mut seen_hints: HashSet<String> = HashSet::new();
        let mut candidates: Vec<(CratesIoHint, reqwest::Url)> = Vec::new();
        for hint in hints {
            if candidates.len() >= MAX_HINTS_PER_REQUEST {
                break;
            }
            if !missing_set.contains(hint.bundle_digest.as_str()) {
                continue;
            }
            if let Err(err) = validate_crates_io_hint(hint) {
                tracing::debug!(
                    digest = %hint.bundle_digest,
                    error = %err,
                    "ignoring invalid crates.io hint"
                );
                continue;
            }
            let url = match self.build_crate_url(hint) {
                Ok(u) => u,
                Err(err) => {
                    tracing::debug!(
                        digest = %hint.bundle_digest,
                        error = %err,
                        "crates.io hint failed URL validation"
                    );
                    continue;
                }
            };
            if !seen_hints.insert(hint.bundle_digest.clone()) {
                continue;
            }
            candidates.push((hint.clone(), url));
        }

        if candidates.is_empty() {
            return HashSet::new();
        }

        let mut fetched: HashSet<String> = HashSet::new();
        let mut waiters: Vec<(String, watch::Receiver<Option<bool>>)> = Vec::new();

        for (hint, url) in candidates {
            let digest = hint.bundle_digest.clone();
            let mut in_flight = self
                .in_flight
                .lock()
                .expect("crates.io in_flight mutex poisoned");

            if let Some(rx) = in_flight.get(&digest) {
                let rx = rx.clone();
                drop(in_flight);
                waiters.push((digest, rx));
                continue;
            }

            let already_public = cas_visibility.is_none_or(|v| v.is_public(&digest));
            if already_public
                && cas
                    .pin(&CasBlobKey::new(&digest, false), pin_grace)
                    .is_ok()
            {
                drop(in_flight);
                fetched.insert(digest);
                continue;
            }

            if !self.allow_request() {
                drop(in_flight);
                continue;
            }

            let (tx, rx) = watch::channel::<Option<bool>>(None);
            in_flight.insert(digest.clone(), rx.clone());
            drop(in_flight);

            waiters.push((digest.clone(), rx));

            let fetcher = Arc::clone(self);
            let cas_cloned = Arc::clone(cas);
            let vis_cloned = cas_visibility.cloned();
            tokio::spawn(async move {
                let guard = InFlightFetchGuard {
                    fetcher: Arc::clone(&fetcher),
                    digest,
                    tx: Some(tx),
                };
                let ok = fetcher
                    .run_single_fetch(&cas_cloned, &hint, url, pin_grace, vis_cloned)
                    .await;
                guard.finish(ok);
            });
        }

        let mut join_set: JoinSet<(String, bool)> = JoinSet::new();
        for (digest, mut rx) in waiters {
            join_set.spawn(async move {
                let ok = rx
                    .wait_for(|v| v.is_some())
                    .await
                    .map(|v| *v == Some(true))
                    .unwrap_or(false);
                (digest, ok)
            });
        }

        while let Some(joined) = join_set.join_next().await {
            if let Ok((digest, true)) = joined {
                fetched.insert(digest);
            }
        }

        fetched
    }

    async fn run_single_fetch(
        &self,
        cas: &Arc<CasStore>,
        hint: &CratesIoHint,
        url: reqwest::Url,
        pin_grace: Duration,
        cas_visibility: Option<Arc<CasVisibilityStore>>,
    ) -> bool {
        let Ok(_permit) = Arc::clone(&self.semaphore).acquire_owned().await else {
            return false;
        };

        let already_public = cas_visibility
            .as_ref()
            .is_none_or(|v| v.is_public(&hint.bundle_digest));
        if already_public
            && cas
                .pin(&CasBlobKey::new(&hint.bundle_digest, false), pin_grace)
                .is_ok()
        {
            return true;
        }

        if !self.allow_request() {
            return false;
        }

        let mut resp = match self.http_client.get(url).send().await {
            Ok(r) => r,
            Err(err) => {
                tracing::debug!(
                    crate_name = %hint.crate_name,
                    crate_version = %hint.crate_version,
                    error = %err,
                    "crates.io HTTP transport failure"
                );
                self.record_transport_failure();
                return false;
            }
        };

        if resp.status() != reqwest::StatusCode::OK {
            self.record_network_alive();
            tracing::debug!(
                crate_name = %hint.crate_name,
                crate_version = %hint.crate_version,
                status = %resp.status(),
                "crates.io HTTP non-200 response"
            );
            return false;
        }

        if resp
            .content_length()
            .is_some_and(|len| len > self.max_source_bytes)
        {
            self.record_network_alive();
            tracing::debug!(
                crate_name = %hint.crate_name,
                crate_version = %hint.crate_version,
                max_source_bytes = self.max_source_bytes,
                "crates.io response Content-Length exceeds max_source_bytes"
            );
            return false;
        }

        let mut buf = Vec::with_capacity(
            resp.content_length()
                .unwrap_or(0)
                .min(MAX_RESPONSE_PREALLOC_BYTES) as usize,
        );

        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if (buf.len() as u64).saturating_add(chunk.len() as u64) > self.max_source_bytes
                    {
                        self.record_network_alive();
                        tracing::debug!(
                            crate_name = %hint.crate_name,
                            crate_version = %hint.crate_version,
                            max_source_bytes = self.max_source_bytes,
                            "crates.io response body exceeded max_source_bytes"
                        );
                        return false;
                    }
                    buf.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(err) => {
                    tracing::debug!(
                        crate_name = %hint.crate_name,
                        crate_version = %hint.crate_version,
                        error = %err,
                        "crates.io HTTP body streaming failure"
                    );
                    self.record_transport_failure();
                    return false;
                }
            }
        }

        self.record_network_alive();

        let cas_cloned = Arc::clone(cas);
        let vis_cloned = cas_visibility;
        let crate_name = hint.crate_name.clone();
        let crate_version = hint.crate_version.clone();
        let expected_sha256 = hint.package_sha256.clone();
        let expected_bundle_digest = hint.bundle_digest.clone();
        let max_source_bytes = self.max_source_bytes;

        let res = tokio::task::spawn_blocking(move || {
            let bundle_bytes = unpack_and_verify_crate_tarball(
                &buf,
                &crate_name,
                &crate_version,
                &expected_sha256,
                &expected_bundle_digest,
                max_source_bytes,
            )?;
            cas_cloned
                .put_bytes(Some(&expected_bundle_digest), false, &bundle_bytes, pin_grace)
                .context("failed to commit fetched TreeBundle to CAS")?;
            if let Some(vis) = vis_cloned {
                vis.record_blob(
                    PUBLIC_NAMESPACE,
                    &expected_bundle_digest,
                    bundle_bytes.len() as u64,
                )
                .map_err(|err| {
                    tracing::warn!(
                        digest = %expected_bundle_digest,
                        error = %err,
                        "failed to record fetched crates.io blob in cas_visibility"
                    );
                    err
                })?;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await;

        match res {
            Ok(Ok(())) => true,
            Ok(Err(err)) => {
                tracing::debug!(
                    crate_name = %hint.crate_name,
                    crate_version = %hint.crate_version,
                    digest = %hint.bundle_digest,
                    error = %err,
                    "crates.io tarball verification failed"
                );
                false
            }
            Err(err) => {
                tracing::warn!(
                    digest = %hint.bundle_digest,
                    error = %err,
                    "crates.io tarball unpack blocking task failed"
                );
                false
            }
        }
    }
}

/// Validates a `CratesIoHint` against strict security/format rules.
pub fn validate_crates_io_hint(hint: &CratesIoHint) -> anyhow::Result<()> {
    CasStore::validate_digest(&hint.bundle_digest)
        .context("invalid crates_io_hint bundle_digest")?;

    if hint.package_sha256.len() != 64
        || !hint
            .package_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        anyhow::bail!("invalid crates_io_hint package_sha256");
    }

    if hint.crate_name.is_empty()
        || hint.crate_name.len() > 128
        || !hint
            .crate_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        anyhow::bail!("invalid crates_io_hint crate_name: {:?}", hint.crate_name);
    }

    if hint.crate_version.is_empty()
        || hint.crate_version.len() > 128
        || hint.crate_version.starts_with('.')
        || hint.crate_version.ends_with('.')
        || hint.crate_version.contains("..")
        || !hint.crate_version.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+')
        })
    {
        anyhow::bail!(
            "invalid crates_io_hint crate_version: {:?}",
            hint.crate_version
        );
    }

    Ok(())
}

fn sha256_lower_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Verifies `tarball_gz` SHA-256 against `expected_sha256`, unpacks `<crate_name>-<crate_version>/`
/// into canonical `MRTB0001` `TreeBundle` bytes under strict size/entry limits, and verifies the
/// resulting BLAKE3 digest equals `expected_bundle_digest`.
pub fn unpack_and_verify_crate_tarball(
    tarball_gz: &[u8],
    crate_name: &str,
    crate_version: &str,
    expected_sha256: &str,
    expected_bundle_digest: &str,
    max_source_bytes: u64,
) -> anyhow::Result<Vec<u8>> {
    if (tarball_gz.len() as u64) > max_source_bytes {
        anyhow::bail!(
            "compressed .crate tarball size {} exceeds max_source_bytes {}",
            tarball_gz.len(),
            max_source_bytes
        );
    }

    let actual_sha256 = sha256_lower_hex(tarball_gz);
    if actual_sha256 != expected_sha256 {
        anyhow::bail!(
            "crates.io tarball sha256 mismatch: expected {expected_sha256}, got {actual_sha256}"
        );
    }

    let max_decompressed_tar_bytes = max_source_bytes
        .saturating_mul(2)
        .saturating_add(DECOMPRESSED_TAR_SLACK_BYTES);
    let gz = GzDecoder::new(std::io::Cursor::new(tarball_gz));
    let bounded_gz = BoundedRead {
        inner: gz,
        remaining: max_decompressed_tar_bytes,
    };

    let mut archive = tar::Archive::new(bounded_gz);
    let root_prefix = format!("{crate_name}-{crate_version}");
    let mut entries: Vec<TreeEntry> = Vec::new();
    let mut header_count: usize = 0;
    let mut total_file_bytes: u64 = 0;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        header_count += 1;
        if header_count > MAX_TREE_BUNDLE_ENTRIES as usize + MAX_TAR_HEADER_SLACK {
            anyhow::bail!(
                "tar header count {header_count} exceeds limit {}",
                MAX_TREE_BUNDLE_ENTRIES as usize + MAX_TAR_HEADER_SLACK
            );
        }

        let entry_path = entry.path()?;
        let path_str = entry_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path in .crate archive"))?;
        if path_str.contains('\0') {
            anyhow::bail!("NUL byte in .crate entry path: {path_str:?}");
        }

        let mut parts: Vec<&str> = Vec::new();
        for comp in Path::new(path_str).components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(s) => {
                    let s_str = s
                        .to_str()
                        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 component in .crate path"))?;
                    if s_str.contains('\0') {
                        anyhow::bail!("NUL byte in .crate entry path: {path_str:?}");
                    }
                    parts.push(s_str);
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    anyhow::bail!("invalid path component in .crate entry: {path_str:?}");
                }
            }
        }

        let Some((&first, rel_parts)) = parts.split_first() else {
            anyhow::bail!("empty entry path in .crate archive: {path_str:?}");
        };
        if first != root_prefix {
            anyhow::bail!(
                "unexpected root prefix {:?} in .crate archive (expected {:?})",
                first,
                root_prefix
            );
        }

        let entry_type = entry.header().entry_type();
        if rel_parts.is_empty() {
            if entry_type.is_dir() {
                continue;
            }
            anyhow::bail!("non-directory root entry {path_str:?} in .crate archive");
        }

        // Apply the exact same exclusions as `tree_bundle::pack_directory`
        // (`skip_standard_dirs = true, skip_cargo_markers = true`).
        if rel_parts.len() >= 2
            && (rel_parts[0] == "target"
                || rel_parts[..rel_parts.len() - 1]
                    .iter()
                    .any(|d| matches!(*d, ".git" | "node_modules" | ".venv")))
        {
            continue;
        }
        if entry_type.is_dir() {
            continue;
        }
        if rel_parts.len() == 1
            && entry_type.is_file()
            && matches!(rel_parts[0], ".cargo-checksum.json" | ".cargo-ok")
        {
            continue;
        }

        let rel_str = rel_parts.join("/");
        if entry_type.is_file() {
            let declared_size = entry.size();
            let Some(next_total) = total_file_bytes.checked_add(declared_size) else {
                anyhow::bail!("crate unpacked file size overflow");
            };
            if next_total > max_source_bytes {
                anyhow::bail!(
                    "crate unpacked size {next_total} exceeds max_source_bytes {max_source_bytes}"
                );
            }

            let mut data =
                Vec::with_capacity(declared_size.min(MAX_RESPONSE_PREALLOC_BYTES) as usize);
            let read_cap = max_source_bytes
                .saturating_sub(total_file_bytes)
                .saturating_add(1);
            std::io::Read::take(&mut entry, read_cap)
                .read_to_end(&mut data)
                .context("failed reading .crate entry")?;

            let Some(actual_total) = total_file_bytes.checked_add(data.len() as u64) else {
                anyhow::bail!("crate unpacked file size overflow");
            };
            if actual_total > max_source_bytes {
                anyhow::bail!(
                    "crate unpacked size {actual_total} exceeds max_source_bytes {max_source_bytes}"
                );
            }
            total_file_bytes = actual_total;
            let is_executable = (entry.header().mode()? & 0o111) != 0;
            entries.push(TreeEntry {
                rel_path: rel_str,
                kind: TreeEntryKind::Regular {
                    is_executable,
                    data,
                },
            });
        } else if entry_type.is_symlink() {
            if let Some(link_name) = entry.link_name()?
                && let Some(target) =
                    normalize_relative_symlink_target(Path::new(&rel_str), &link_name)
            {
                entries.push(TreeEntry {
                    rel_path: rel_str,
                    kind: TreeEntryKind::Symlink { target },
                });
            }
        } else {
            continue;
        }
    }

    let bundle_bytes = encode_tree_bundle(&mut entries)?;
    let actual_digest = blake3::hash(&bundle_bytes).to_hex().to_string();
    if actual_digest != expected_bundle_digest {
        anyhow::bail!(
            "crates.io TreeBundle digest mismatch: expected {expected_bundle_digest}, got {actual_digest}"
        );
    }

    Ok(bundle_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::cas::CasKeyMode;
    use crate::tree_bundle::{TreePackExclusions, pack_directory};

    fn make_hint(
        bundle_digest: String,
        crate_name: &str,
        crate_version: &str,
        package_sha256: String,
    ) -> CratesIoHint {
        CratesIoHint {
            bundle_digest,
            crate_name: crate_name.to_string(),
            crate_version: crate_version.to_string(),
            package_sha256,
        }
    }

    fn append_tar_dir(builder: &mut tar::Builder<GzEncoder<Vec<u8>>>, path: &str) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_mode(0o755);
        header.set_size(0);
        header.set_cksum();
        builder.append_data(&mut header, path, std::io::empty()).unwrap();
    }

    fn append_tar_file(
        builder: &mut tar::Builder<GzEncoder<Vec<u8>>>,
        path: &str,
        data: &[u8],
        mode: u32,
    ) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(mode);
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append_data(&mut header, path, data).unwrap();
    }

    fn append_tar_symlink(builder: &mut tar::Builder<GzEncoder<Vec<u8>>>, path: &str, target: &str) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_mode(0o777);
        header.set_size(0);
        builder.append_link(&mut header, path, target).unwrap();
    }

    fn build_sample_crate_tarball(name: &str, version: &str) -> (Vec<u8>, String, String, Vec<u8>) {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join(format!("{name}-{version}"));
        fs::create_dir_all(root.join("src/nested")).unwrap();
        fs::create_dir_all(root.join("scripts")).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("target/debug")).unwrap();

        let cargo_toml = format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\n");
        let lib_rs = b"pub fn hello() -> &'static str { \"hi\" }\n";
        let nested_rs = b"pub fn nested() -> u32 { 42 }\n";
        let script_sh = b"#!/bin/sh\necho ok\n";

        fs::write(root.join("Cargo.toml"), &cargo_toml).unwrap();
        fs::write(root.join("src/lib.rs"), lib_rs).unwrap();
        fs::write(root.join("src/nested/mod.rs"), nested_rs).unwrap();
        fs::write(root.join("scripts/gen.sh"), script_sh).unwrap();
        fs::set_permissions(root.join("scripts/gen.sh"), fs::Permissions::from_mode(0o755))
            .unwrap();
        symlink("./../lib.rs", root.join("src/nested/link.rs")).unwrap();
        symlink("../../outside.txt", root.join("escape.txt")).unwrap();

        fs::write(root.join(".git/config"), b"[core]\n").unwrap();
        fs::write(root.join("target/debug/artifact"), b"ignored").unwrap();
        fs::write(root.join(".cargo-checksum.json"), b"{}").unwrap();
        fs::write(root.join(".cargo-ok"), b"").unwrap();

        let packed = pack_directory(
            &root,
            &TreePackExclusions {
                skip_standard_dirs: true,
                skip_cargo_markers: true,
                excluded_abs_dirs: Vec::new(),
                ..Default::default()
            },
            None,
            1024 * 1024,
        )
        .unwrap()
        .unwrap();

        let prefix = format!("{name}-{version}");
        let gz = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(gz);
        append_tar_dir(&mut builder, &prefix);
        append_tar_file(
            &mut builder,
            &format!("{prefix}/Cargo.toml"),
            cargo_toml.as_bytes(),
            0o644,
        );
        append_tar_file(&mut builder, &format!("{prefix}/src/lib.rs"), lib_rs, 0o644);
        append_tar_file(
            &mut builder,
            &format!("{prefix}/src/nested/mod.rs"),
            nested_rs,
            0o644,
        );
        append_tar_file(
            &mut builder,
            &format!("{prefix}/scripts/gen.sh"),
            script_sh,
            0o755,
        );
        append_tar_symlink(
            &mut builder,
            &format!("{prefix}/src/nested/link.rs"),
            "./../lib.rs",
        );
        append_tar_symlink(&mut builder, &format!("{prefix}/escape.txt"), "../../outside.txt");
        append_tar_file(
            &mut builder,
            &format!("{prefix}/.git/config"),
            b"[core]\n",
            0o644,
        );
        append_tar_file(
            &mut builder,
            &format!("{prefix}/target/debug/artifact"),
            b"ignored",
            0o644,
        );
        append_tar_file(
            &mut builder,
            &format!("{prefix}/.cargo-checksum.json"),
            b"{}",
            0o644,
        );
        append_tar_file(&mut builder, &format!("{prefix}/.cargo-ok"), b"", 0o644);
        let tarball_gz = builder.into_inner().unwrap().finish().unwrap();
        let sha256 = sha256_lower_hex(&tarball_gz);

        (tarball_gz, sha256, packed.digest, packed.bytes)
    }

    async fn read_http_headers(socket: &mut tokio::net::TcpStream) {
        let mut buf = [0u8; 4096];
        let mut filled = 0usize;
        loop {
            let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf[filled..])).await
            else {
                break;
            };
            if n == 0 {
                break;
            }
            filled += n;
            if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") || filled == buf.len() {
                break;
            }
        }
    }

    #[test]
    fn validate_hint_accepts_semver_plus_and_rejects_injection() {
        let valid_digest = "a".repeat(64);
        let valid_sha = "b".repeat(64);

        let valid = make_hint(
            valid_digest.clone(),
            "zstd-sys",
            "2.2.0+zstd.1.6.0",
            valid_sha.clone(),
        );
        assert!(validate_crates_io_hint(&valid).is_ok());

        let valid_underscore = make_hint(
            valid_digest.clone(),
            "my_crate-1",
            "0.1.0-alpha.1_rc2",
            valid_sha.clone(),
        );
        assert!(validate_crates_io_hint(&valid_underscore).is_ok());

        for bad_ver in [
            "",
            ".1.0.0",
            "1.0.0.",
            "1..0",
            "1.0.0?foo=bar",
            "1.0.0#frag",
            "1.0.0%2f",
            "1.0.0/extra",
            "1.0.0\\extra",
        ] {
            let h = make_hint(valid_digest.clone(), "foo", bad_ver, valid_sha.clone());
            assert!(
                validate_crates_io_hint(&h).is_err(),
                "expected bad version {bad_ver:?} to fail"
            );
        }

        for bad_name in ["", "foo/bar", "foo\\bar", "foo..bar", "foo?x", "foo#x", "foo%20"] {
            let h = make_hint(valid_digest.clone(), bad_name, "1.0.0", valid_sha.clone());
            assert!(
                validate_crates_io_hint(&h).is_err(),
                "expected bad name {bad_name:?} to fail"
            );
        }

        for bad_sha in ["A".repeat(64), "b".repeat(63), "b".repeat(65), "z".repeat(64)] {
            let h = make_hint(valid_digest.clone(), "foo", "1.0.0", bad_sha.clone());
            assert!(
                validate_crates_io_hint(&h).is_err(),
                "expected bad sha {bad_sha:?} to fail"
            );
        }
    }

    #[test]
    fn unpack_matches_pack_directory_byte_for_byte() {
        let (tarball_gz, sha256, expected_digest, expected_bytes) =
            build_sample_crate_tarball("my-crate", "1.2.3+meta.1");

        let unpacked = unpack_and_verify_crate_tarball(
            &tarball_gz,
            "my-crate",
            "1.2.3+meta.1",
            &sha256,
            &expected_digest,
            1024 * 1024,
        )
        .unwrap();

        assert_eq!(unpacked, expected_bytes);
        assert_eq!(blake3::hash(&unpacked).to_hex().to_string(), expected_digest);
    }

    #[test]
    fn unpack_rejects_sha256_mismatch_and_bundle_digest_mismatch() {
        let (tarball_gz, sha256, expected_digest, _) =
            build_sample_crate_tarball("verify-crate", "0.4.0");

        let wrong_sha = "0".repeat(64);
        let err_sha = unpack_and_verify_crate_tarball(
            &tarball_gz,
            "verify-crate",
            "0.4.0",
            &wrong_sha,
            &expected_digest,
            1024 * 1024,
        )
        .unwrap_err();
        assert!(err_sha.to_string().contains("sha256 mismatch"));

        let wrong_bundle = "f".repeat(64);
        let err_bundle = unpack_and_verify_crate_tarball(
            &tarball_gz,
            "verify-crate",
            "0.4.0",
            &sha256,
            &wrong_bundle,
            1024 * 1024,
        )
        .unwrap_err();
        assert!(err_bundle.to_string().contains("TreeBundle digest mismatch"));
    }

    #[test]
    fn unpack_rejects_zip_bomb_over_max_source_bytes() {
        let max_source_bytes = 4096u64;
        let name = "bomb";
        let version = "0.1.0";
        let dummy_bundle_digest = "a".repeat(64);

        // 1. Declared size exceeding max_source_bytes (256 KiB of gzipped zeros in src/big.bin).
        let big_zeros = vec![0u8; 256 * 1024];
        let mut b1 = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        append_tar_file(&mut b1, &format!("{name}-{version}/src/big.bin"), &big_zeros, 0o644);
        let gz1 = b1.into_inner().unwrap().finish().unwrap();
        assert!((gz1.len() as u64) <= max_source_bytes);
        let sha1 = sha256_lower_hex(&gz1);
        let err1 = unpack_and_verify_crate_tarball(
            &gz1,
            name,
            version,
            &sha1,
            &dummy_bundle_digest,
            max_source_bytes,
        )
        .unwrap_err();
        assert!(err1.to_string().contains("exceeds max_source_bytes"));

        // 2. Decompressed tar stream exceeding max_decompressed_tar_bytes
        // (4096 * 2 + 512 KiB = 532,480 bytes) via a 600 KiB excluded file.
        let excluded_zeros = vec![0u8; 600 * 1024];
        let mut b2 = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        append_tar_file(
            &mut b2,
            &format!("{name}-{version}/.git/padding"),
            &excluded_zeros,
            0o644,
        );
        let gz2 = b2.into_inner().unwrap().finish().unwrap();
        assert!((gz2.len() as u64) <= max_source_bytes);
        let sha2 = sha256_lower_hex(&gz2);
        let err2 = unpack_and_verify_crate_tarball(
            &gz2,
            name,
            version,
            &sha2,
            &dummy_bundle_digest,
            max_source_bytes,
        )
        .unwrap_err();
        assert!(
            err2.to_string()
                .contains("decompressed .crate stream exceeded limit"),
            "unexpected error: {err2:#}"
        );
    }

    #[tokio::test]
    async fn fetcher_rejects_http_redirect() {
        let (tarball_gz, sha256, digest, _) = build_sample_crate_tarball("redir", "1.0.0");

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_srv = Arc::clone(&target_hits);
        let target_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = target_listener.accept().await {
                target_hits_srv.fetch_add(1, Ordering::SeqCst);
                read_http_headers(&mut sock).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    tarball_gz.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&tarball_gz).await;
                let _ = sock.shutdown().await;
            }
        });

        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        let redir_hits = Arc::new(AtomicUsize::new(0));
        let redir_hits_srv = Arc::clone(&redir_hits);
        let redir_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = redir_listener.accept().await {
                redir_hits_srv.fetch_add(1, Ordering::SeqCst);
                read_http_headers(&mut sock).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/redir/redir-1.0.0.crate\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let cas_dir = TempDir::new().unwrap();
        let cas = CasStore::open(cas_dir.path().to_path_buf(), CasKeyMode::DigestOnly, 64 * 1024 * 1024)
            .unwrap();
        let fetcher =
            Arc::new(CratesIoFetcher::new(&format!("http://{redir_addr}"), 1024 * 1024).unwrap());
        let hint = make_hint(digest.clone(), "redir", "1.0.0", sha256);

        let fetched = fetcher
            .fetch_missing(
                &cas,
                std::slice::from_ref(&digest),
                &[hint],
                Duration::from_secs(60),
            )
            .await;

        assert!(fetched.is_empty());
        assert_eq!(redir_hits.load(Ordering::SeqCst), 1);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
        assert!(!fetcher.is_circuit_open());

        redir_task.abort();
        target_task.abort();
    }

    #[tokio::test]
    async fn fetcher_singleflight_deduplicates_concurrent_requests() {
        let (tarball_gz, sha256, digest, _) = build_sample_crate_tarball("sf", "0.2.0");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let body = tarball_gz.clone();
                tokio::spawn(async move {
                    read_http_headers(&mut sock).await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let cas_dir = TempDir::new().unwrap();
        let cas = CasStore::open(cas_dir.path().to_path_buf(), CasKeyMode::DigestOnly, 64 * 1024 * 1024)
            .unwrap();
        let fetcher =
            Arc::new(CratesIoFetcher::new(&format!("http://{addr}"), 1024 * 1024).unwrap());
        let hint = make_hint(digest.clone(), "sf", "0.2.0", sha256);

        let missing = vec![digest.clone()];
        let hints = vec![hint];
        let grace = Duration::from_secs(60);

        let (r1, r2, r3, r4) = tokio::join!(
            fetcher.fetch_missing(&cas, &missing, &hints, grace),
            fetcher.fetch_missing(&cas, &missing, &hints, grace),
            fetcher.fetch_missing(&cas, &missing, &hints, grace),
            fetcher.fetch_missing(&cas, &missing, &hints, grace),
        );

        for res in [r1, r2, r3, r4] {
            assert!(res.contains(&digest));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        srv_task.abort();
    }

    #[tokio::test]
    async fn fetcher_circuit_breaker_trips_and_recovers_after_cooldown() {
        let (tarball_gz, sha256, digest, _) = build_sample_crate_tarball("cb", "0.3.0");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let conn_num = accepts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                if conn_num <= 3 {
                    // Drop without writing so reqwest sees a transport error.
                    drop(sock);
                    continue;
                }
                let body = tarball_gz.clone();
                tokio::spawn(async move {
                    read_http_headers(&mut sock).await;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let cas_dir = TempDir::new().unwrap();
        let cas = CasStore::open(cas_dir.path().to_path_buf(), CasKeyMode::DigestOnly, 64 * 1024 * 1024)
            .unwrap();
        let fetcher = Arc::new(
            CratesIoFetcher::with_policy(
                &format!("http://{addr}"),
                1024 * 1024,
                3,
                Duration::from_millis(150),
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .unwrap(),
        );
        let hint = make_hint(digest.clone(), "cb", "0.3.0", sha256);
        let missing = vec![digest.clone()];
        let hints = vec![hint];
        let grace = Duration::from_secs(60);

        for _ in 0..3 {
            let res = fetcher.fetch_missing(&cas, &missing, &hints, grace).await;
            assert!(res.is_empty());
        }
        assert_eq!(accepts.load(Ordering::SeqCst), 3);
        assert!(fetcher.is_circuit_open());

        // Attempt 4 while open must make zero TCP connections.
        let res4 = fetcher.fetch_missing(&cas, &missing, &hints, grace).await;
        assert!(res4.is_empty());
        assert_eq!(accepts.load(Ordering::SeqCst), 3);

        // Wait for cooldown to expire, then half-open probe succeeds and resets breaker.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let res5 = fetcher.fetch_missing(&cas, &missing, &hints, grace).await;
        assert!(res5.contains(&digest));
        assert_eq!(accepts.load(Ordering::SeqCst), 4);
        assert!(!fetcher.is_circuit_open());

        srv_task.abort();
    }

    #[tokio::test]
    async fn fetch_missing_with_visibility_never_short_circuits_private_cas_blob() {
        let (tarball_gz, sha256, digest, bundle_bytes) =
            build_sample_crate_tarball("priv-oracle", "0.1.0");

        let cas_dir = TempDir::new().unwrap();
        let cas = CasStore::open(cas_dir.path().to_path_buf(), CasKeyMode::DigestOnly, 64 * 1024 * 1024)
            .unwrap();
        let vis_dir = TempDir::new().unwrap();
        let vis = CasVisibilityStore::open(&vis_dir.path().join("cas-visibility.db")).unwrap();

        let grace = Duration::from_secs(60);
        cas.put_bytes(Some(&digest), false, &bundle_bytes, grace)
            .unwrap();
        vis.record_blob("tenant-a", &digest, bundle_bytes.len() as u64)
            .unwrap();

        // Mock server returning 404 for forged/unfetchable hint.
        let fail_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fail_addr = fail_listener.local_addr().unwrap();
        let fail_hits = Arc::new(AtomicUsize::new(0));
        let fail_hits_srv = Arc::clone(&fail_hits);
        let fail_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = fail_listener.accept().await {
                fail_hits_srv.fetch_add(1, Ordering::SeqCst);
                read_http_headers(&mut sock).await;
                let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let fail_fetcher =
            Arc::new(CratesIoFetcher::new(&format!("http://{fail_addr}"), 1024 * 1024).unwrap());
        let hint = make_hint(digest.clone(), "priv-oracle", "0.1.0", sha256.clone());

        // Must NOT short-circuit on physical CAS when blob is not in "public".
        let fetched = fail_fetcher
            .fetch_missing_with_visibility(
                &cas,
                std::slice::from_ref(&digest),
                std::slice::from_ref(&hint),
                grace,
                Some(&vis),
            )
            .await;
        assert!(fetched.is_empty());
        assert_eq!(fail_hits.load(Ordering::SeqCst), 1);
        assert!(!vis.is_public(&digest));
        assert!(!vis.is_visible("tenant-b", &digest));

        fail_task.abort();

        // When the upstream actually serves the verified tarball, it IS recorded in "public",
        // and subsequent calls short-circuit without hitting HTTP.
        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let ok_hits = Arc::new(AtomicUsize::new(0));
        let ok_hits_srv = Arc::clone(&ok_hits);
        let ok_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = ok_listener.accept().await {
                ok_hits_srv.fetch_add(1, Ordering::SeqCst);
                let body = tarball_gz.clone();
                tokio::spawn(async move {
                    read_http_headers(&mut sock).await;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let ok_fetcher =
            Arc::new(CratesIoFetcher::new(&format!("http://{ok_addr}"), 1024 * 1024).unwrap());
        let fetched2 = ok_fetcher
            .fetch_missing_with_visibility(
                &cas,
                std::slice::from_ref(&digest),
                std::slice::from_ref(&hint),
                grace,
                Some(&vis),
            )
            .await;
        assert!(fetched2.contains(&digest));
        assert_eq!(ok_hits.load(Ordering::SeqCst), 1);
        assert!(vis.is_public(&digest));
        assert!(vis.is_visible("tenant-b", &digest));

        let fetched3 = ok_fetcher
            .fetch_missing_with_visibility(
                &cas,
                std::slice::from_ref(&digest),
                &[hint],
                grace,
                Some(&vis),
            )
            .await;
        assert!(fetched3.contains(&digest));
        assert_eq!(ok_hits.load(Ordering::SeqCst), 1);

        ok_task.abort();
    }
}
