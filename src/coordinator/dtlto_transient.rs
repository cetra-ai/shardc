use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;

use crate::cas::{CasBlobKey, CasError, CasKeyMode, CasStore, CasWriter, PinGuard};

#[derive(Debug, Default)]
struct TransientMeta {
    reserved_bytes: u64,
    provenance: HashMap<String, HashSet<(String, String)>>,
}

/// RAII byte reservation guard for an in-flight `DtltoTransientStore` upload.
/// Subtracts `reserved_bytes` under `meta` on `Drop` unless disarmed in `commit_and_pin`.
#[derive(Debug)]
pub struct TransientReserveGuard {
    meta: Arc<Mutex<TransientMeta>>,
    reserved_bytes: u64,
    disarmed: bool,
}

impl Drop for TransientReserveGuard {
    fn drop(&mut self) {
        if !self.disarmed && self.reserved_bytes > 0 {
            let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
            meta.reserved_bytes = meta.reserved_bytes.saturating_sub(self.reserved_bytes);
            self.disarmed = true;
        }
    }
}

/// Ephemeral Coordinator CAS for DTLTO transient miss inputs (`.bc` / `.thinlto.bc`).
///
/// Completely isolated from persistent CAS, S3, `hot_cache`, `cas_visibility`, and
/// `cas_eviction_seq`. Wiped on startup, capped fail-closed by `max_bytes`, tracks
/// `(namespace, worker_token_id)` owner provenance, and eagerly deletes blobs when batches
/// and active `TransientDisk` downloads release their pins.
pub struct DtltoTransientStore {
    _temp_dir: Option<TempDir>,
    cas: Arc<CasStore>,
    max_bytes: u64,
    meta: Arc<Mutex<TransientMeta>>,
}

impl fmt::Debug for DtltoTransientStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stats = self.cas.stats();
        let (reserved_bytes, provenance_entries) = self
            .meta
            .try_lock()
            .map(|m| (m.reserved_bytes, m.provenance.len()))
            .unwrap_or((0, 0));
        f.debug_struct("DtltoTransientStore")
            .field("max_bytes", &self.max_bytes)
            .field("live_bytes", &stats.total_bytes)
            .field("live_blobs", &stats.blob_count)
            .field("reserved_bytes", &reserved_bytes)
            .field("provenance_entries", &provenance_entries)
            .finish()
    }
}

impl DtltoTransientStore {
    /// Opens an isolated transient CAS at `dir`, wiping any prior contents from earlier runs.
    pub fn open_wiped(dir: &Path, max_bytes: u64) -> anyhow::Result<Arc<Self>> {
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.file_type().is_dir() => fs::remove_dir_all(dir)?,
            Ok(_) => fs::remove_file(dir)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        fs::create_dir_all(dir)?;
        let cas = CasStore::open(dir.to_path_buf(), CasKeyMode::DigestOnly, u64::MAX)?;
        Ok(Arc::new(Self {
            _temp_dir: None,
            cas,
            max_bytes,
            meta: Arc::new(Mutex::new(TransientMeta::default())),
        }))
    }

    /// Opens an isolated transient CAS in a fresh temporary directory (for tests).
    pub fn open_temp(max_bytes: u64) -> anyhow::Result<Arc<Self>> {
        let temp_dir = tempfile::tempdir()?;
        let cas = CasStore::open(temp_dir.path().to_path_buf(), CasKeyMode::DigestOnly, u64::MAX)?;
        Ok(Arc::new(Self {
            _temp_dir: Some(temp_dir),
            cas,
            max_bytes,
            meta: Arc::new(Mutex::new(TransientMeta::default())),
        }))
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Phase 1 presence check (lock order: `meta -> cas.inner`):
    /// returns `Some(PinGuard)` iff `digest` is recorded in `meta.provenance` for
    /// `(namespace, worker_token_id)` AND `cas.pin` succeeds.
    pub fn pin_present_for_owner(
        &self,
        digest: &str,
        namespace: &str,
        worker_token_id: &str,
    ) -> Option<PinGuard> {
        let meta = self.meta.lock().expect("dtlto transient meta mutex poisoned");
        let owner_key = (namespace.to_string(), worker_token_id.to_string());
        let owned = meta
            .provenance
            .get(digest)
            .is_some_and(|owners| owners.contains(&owner_key));
        if !owned {
            return None;
        }
        self.cas
            .pin(&CasBlobKey::new(digest, false), Duration::ZERO)
            .ok()
    }

    /// Atomically reserves `size_bytes` conservatively against
    /// `cas.stats().total_bytes + meta.reserved_bytes + size_bytes <= max_bytes`.
    /// Fails closed if `max_bytes == 0` or the cap would be exceeded.
    pub fn reserve_upload_bytes(&self, size_bytes: u64) -> Result<TransientReserveGuard, String> {
        if self.max_bytes == 0 {
            return Err("DTLTO transient store is disabled (max_bytes=0)".to_string());
        }
        let mut meta = self.meta.lock().expect("dtlto transient meta mutex poisoned");
        let live = self.cas.stats().total_bytes;
        let projected = live
            .checked_add(meta.reserved_bytes)
            .and_then(|v| v.checked_add(size_bytes));
        if projected.is_none_or(|total| total > self.max_bytes) {
            return Err(format!(
                "DTLTO transient CAS capacity exceeded (live={live}, reserved={}, requested={size_bytes}, max={})",
                meta.reserved_bytes, self.max_bytes
            ));
        }
        meta.reserved_bytes += size_bytes;
        Ok(TransientReserveGuard {
            meta: Arc::clone(&self.meta),
            reserved_bytes: size_bytes,
            disarmed: false,
        })
    }

    pub fn begin_write(&self, expected_digest: &str) -> Result<CasWriter, CasError> {
        self.cas.begin_write(expected_digest.to_string(), false)
    }

    /// Commits `writer` via `writer.commit_and_pin(Duration::ZERO)` first (no lock held during I/O),
    /// then locks `meta` to disarm `reserve_guard` while holding `meta`, subtract its reserved
    /// bytes, and record `(namespace, worker_token_id)` provenance for `expected_digest`.
    pub fn commit_and_pin(
        &self,
        writer: CasWriter,
        mut reserve_guard: TransientReserveGuard,
        expected_digest: &str,
        namespace: &str,
        worker_token_id: &str,
    ) -> Result<PinGuard, CasError> {
        let (_written_bytes, pin) = writer.commit_and_pin(Duration::ZERO)?;
        {
            let mut meta = self.meta.lock().expect("dtlto transient meta mutex poisoned");
            meta.reserved_bytes = meta
                .reserved_bytes
                .saturating_sub(reserve_guard.reserved_bytes);
            reserve_guard.disarmed = true;
            meta.provenance
                .entry(expected_digest.to_string())
                .or_default()
                .insert((namespace.to_string(), worker_token_id.to_string()));
        }
        drop(reserve_guard);
        Ok(pin)
    }

    pub fn open_for_download(
        &self,
        digest: &str,
    ) -> Result<Option<(PathBuf, u64, PinGuard)>, CasError> {
        let key = CasBlobKey::new(digest, false);
        let (pin, total_size) = match self.cas.pin_with_size(&key, Duration::ZERO) {
            Ok(found) => found,
            Err(CasError::NotFound(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        let path = pin.path()?;
        Ok(Some((path, total_size, pin)))
    }

    /// Drops `pins` first, then locks `meta` (`meta -> cas.inner`) and attempts eager deletion
    /// for each digest in `digests`, removing `d` from `meta.provenance` only when deletion
    /// actually succeeded (`pin_count == 0`).
    pub fn release_batch_pins(&self, pins: Vec<PinGuard>, digests: &[String]) {
        drop(pins);
        if digests.is_empty() {
            return;
        }
        let mut meta = self.meta.lock().expect("dtlto transient meta mutex poisoned");
        for d in digests {
            if self.cas.delete_if_unpinned_if(d, || true) {
                meta.provenance.remove(d);
            }
        }
    }

    /// Single-digest eager cleanup invoked after a `TransientDisk` download drops its `PinGuard`.
    /// Removes `digest` from `meta.provenance` only when `delete_if_unpinned_if` succeeded.
    pub fn try_delete_if_unpinned(&self, digest: &str) {
        let mut meta = self.meta.lock().expect("dtlto transient meta mutex poisoned");
        if self.cas.delete_if_unpinned_if(digest, || true) {
            meta.provenance.remove(digest);
        }
    }

    pub fn live_bytes(&self) -> u64 {
        self.cas.stats().total_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upload_bytes(
        store: &DtltoTransientStore,
        payload: &[u8],
        namespace: &str,
        worker_token_id: &str,
    ) -> Result<(String, PinGuard), String> {
        let digest = blake3::hash(payload).to_hex().to_string();
        let guard = store.reserve_upload_bytes(payload.len() as u64)?;
        let mut writer = store.begin_write(&digest).map_err(|e| e.to_string())?;
        writer.write_chunk(payload).map_err(|e| e.to_string())?;
        let pin = store
            .commit_and_pin(writer, guard, &digest, namespace, worker_token_id)
            .map_err(|e| e.to_string())?;
        Ok((digest, pin))
    }

    #[test]
    fn wipe_on_open_cap_enforcement_owner_provenance_and_eager_delete() {
        let dir = tempfile::tempdir().unwrap();
        let transient_dir = dir.path().join("dtlto-transient");
        fs::create_dir_all(transient_dir.join("blobs")).unwrap();
        let stale_file = transient_dir.join("blobs").join("stale_orphan.bc");
        fs::write(&stale_file, b"stale bytes from previous crash").unwrap();
        assert!(stale_file.exists());

        // 1. open_wiped wipes stale files on startup.
        let store = DtltoTransientStore::open_wiped(&transient_dir, 100).unwrap();
        assert!(!stale_file.exists());
        assert_eq!(store.live_bytes(), 0);
        assert_eq!(store.max_bytes(), 100);
        // Debug impl works cleanly without panicking or deadlocking.
        assert!(format!("{store:?}").contains("DtltoTransientStore"));

        // 2. Cap enforcement + RAII rollback on drop.
        let zero_store = DtltoTransientStore::open_temp(0).unwrap();
        assert!(zero_store.reserve_upload_bytes(1).is_err());

        let r1 = store.reserve_upload_bytes(60).unwrap();
        assert!(store.reserve_upload_bytes(41).is_err());
        drop(r1);
        // Reservation rolled back on drop -> full 100 bytes available again.
        let r2 = store.reserve_upload_bytes(100).unwrap();
        drop(r2);

        // 3. Upload 60 bytes for tenant-a / tok-a1; verify owner provenance isolation.
        let payload_a = vec![b'A'; 60];
        let (digest_a, pin_batch1) = upload_bytes(&store, &payload_a, "tenant-a", "tok-a1")
            .expect("upload within cap should succeed");
        assert_eq!(store.live_bytes(), 60);

        // Same owner hits; cross-tenant and cross-worker-token miss.
        let pin_batch2 = store
            .pin_present_for_owner(&digest_a, "tenant-a", "tok-a1")
            .expect("same owner should hit and pin");
        assert!(
            store
                .pin_present_for_owner(&digest_a, "tenant-b", "tok-a1")
                .is_none()
        );
        assert!(
            store
                .pin_present_for_owner(&digest_a, "tenant-a", "tok-a2")
                .is_none()
        );

        // 4. Overlapping batch release preserves blob & provenance while batch 2 still pins it.
        store.release_batch_pins(vec![pin_batch1], std::slice::from_ref(&digest_a));
        assert_eq!(store.live_bytes(), 60);
        assert!(
            store
                .pin_present_for_owner(&digest_a, "tenant-a", "tok-a1")
                .is_some()
        );
        // Actually drop the extra pin from the probe above while keeping pin_batch2.
        // Wait: release_batch_pins didn't delete because pin_batch2 (and probe) still held pins.
        // Now simulate active TransientDisk download opening digest_a while batch 2 is running.
        let (dl_path, dl_size, dl_pin) = store
            .open_for_download(&digest_a)
            .unwrap()
            .expect("open_for_download should succeed");
        assert!(dl_path.is_file());
        assert_eq!(dl_size, 60);

        // Release batch 2 while download pin is still held: blob must remain on disk!
        store.release_batch_pins(vec![pin_batch2], std::slice::from_ref(&digest_a));
        assert_eq!(store.live_bytes(), 60);
        assert!(dl_path.is_file());
        // Provenance must still be intact because delete_if_unpinned_if returned false!
        assert!(
            store
                .pin_present_for_owner(&digest_a, "tenant-a", "tok-a1")
                .is_some()
        );

        // 5. While download pin is held, try_delete_if_unpinned is a safe no-op.
        store.try_delete_if_unpinned(&digest_a);
        assert_eq!(store.live_bytes(), 60);

        // Once the last download PinGuard drops, try_delete_if_unpinned deletes blob + provenance.
        drop(dl_pin);
        store.try_delete_if_unpinned(&digest_a);
        assert_eq!(store.live_bytes(), 0);
        assert!(!dl_path.exists());
        assert!(
            store
                .pin_present_for_owner(&digest_a, "tenant-a", "tok-a1")
                .is_none()
        );
    }
}
