use std::fs;
use std::io::Write;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::Path;

/// Materializes `src_path` to `dest` atomically WITHOUT ever mutating, renaming,
/// `chmod`ing, `codesign`ing, or unlinking `src_path` (safe for read-only `0o444`/`0o555`
/// daemon-pinned CAS blobs).
///
/// Order of operations on the private temp copy in normalized `dest.parent()` (using `"."`
/// when `dest.parent()` is empty, e.g. bare relative filenames):
/// 1. CoW reflink (`FICLONE` on Linux, `clonefile(..., CLONE_NOFOLLOW)` on macOS)
///    with transparent fallback to `NamedTempFile` + `std::io::copy`.
/// 2. `set_permissions(0o755 if is_executable else 0o644)` BEFORE `codesign`
///    (required on macOS because `clonefile` copies `0o555` read-only CAS permissions).
/// 3. `crate::client::wrap_common::maybe_codesign_staged_macho(&tmp_path, is_executable)?`.
/// 4. Optional `set_times(FileTimes::new().set_modified(mtime))` AFTER `codesign`.
/// 5. Atomic `rename`/`persist` to `dest`.
///
/// Returns `Ok(mutated_by_postprocess)` (whether post-processing such as macOS ad-hoc
/// `codesign` mutated the materialized temp file prior to `rename`/`persist`).
pub(crate) fn reflink_or_copy_to_dest_atomic(
    src_path: &Path,
    dest: &Path,
    is_executable: bool,
    preserve_mtime: Option<std::time::SystemTime>,
) -> anyhow::Result<bool> {
    let dest_parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    #[cfg(target_os = "linux")]
    {
        const FICLONE: libc::Ioctl = 0x4004_9409u32 as libc::Ioctl;

        let mut src = fs::File::open(src_path)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dest_parent)?;
        let rc = unsafe { libc::ioctl(tmp.as_file().as_raw_fd(), FICLONE, src.as_raw_fd()) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(
                    libc::EOPNOTSUPP
                        | libc::EXDEV
                        | libc::EINVAL
                        | libc::ENOTTY
                        | libc::ENOSYS
                        | libc::ETXTBSY
                        | libc::EPERM
                        | libc::EACCES
                )
            ) {
                std::io::copy(&mut src, tmp.as_file_mut())?;
                tmp.as_file().flush()?;
            } else {
                return Err(err.into());
            }
        }

        let mode = if is_executable { 0o755 } else { 0o644 };
        crate::platform::set_file_unix_mode(tmp.as_file(), mode)?;
        let tmp_path = tmp.into_temp_path();
        let mutated_by_postprocess =
            crate::client::wrap_common::maybe_codesign_staged_macho(&tmp_path, is_executable)?;
        if let Some(mtime) = preserve_mtime {
            fs::OpenOptions::new()
                .write(true)
                .open(&tmp_path)?
                .set_times(fs::FileTimes::new().set_modified(mtime))?;
        }
        tmp_path.persist(dest).map_err(|e| e.error)?;
        Ok(mutated_by_postprocess)
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::path::PathBuf;

        unsafe extern "C" {
            fn clonefile(
                src: *const libc::c_char,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
        }
        const CLONE_NOFOLLOW: u32 = 0x0001;

        struct UnlinkOnDrop(Option<PathBuf>);
        impl Drop for UnlinkOnDrop {
            fn drop(&mut self) {
                if let Some(path) = self.0.take() {
                    let _ = fs::remove_file(path);
                }
            }
        }

        let tmp_path = dest_parent.join(format!(
            ".shardc-reflink-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let src_c = CString::new(src_path.as_os_str().as_bytes()).map_err(|e| {
            anyhow::anyhow!("invalid NUL byte in source path {}: {e}", src_path.display())
        })?;
        let tmp_c = CString::new(tmp_path.as_os_str().as_bytes()).map_err(|e| {
            anyhow::anyhow!("invalid NUL byte in temp path {}: {e}", tmp_path.display())
        })?;

        let rc = unsafe { clonefile(src_c.as_ptr(), tmp_c.as_ptr(), CLONE_NOFOLLOW) };
        if rc == 0 {
            let mut guard = UnlinkOnDrop(Some(tmp_path.clone()));
            let mode = if is_executable { 0o755 } else { 0o644 };
            crate::platform::set_unix_mode(&tmp_path, mode)?;
            let mutated_by_postprocess =
                crate::client::wrap_common::maybe_codesign_staged_macho(&tmp_path, is_executable)?;
            if let Some(mtime) = preserve_mtime {
                fs::OpenOptions::new()
                    .write(true)
                    .open(&tmp_path)?
                    .set_times(fs::FileTimes::new().set_modified(mtime))?;
            }
            fs::rename(&tmp_path, dest)?;
            guard.0 = None;
            return Ok(mutated_by_postprocess);
        }

        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(
                libc::ENOTSUP
                    | libc::EOPNOTSUPP
                    | libc::EXDEV
                    | libc::ENOSYS
                    | libc::EINVAL
                    | libc::EPERM
                    | libc::EACCES
                    | libc::EEXIST
            )
        ) {
            return streaming_copy_to_dest_atomic(
                src_path,
                dest,
                dest_parent,
                is_executable,
                preserve_mtime,
            );
        }
        Err(err.into())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        streaming_copy_to_dest_atomic(
            src_path,
            dest,
            dest_parent,
            is_executable,
            preserve_mtime,
        )
    }
}

#[cfg(not(target_os = "linux"))]
fn streaming_copy_to_dest_atomic(
    src_path: &Path,
    dest: &Path,
    dest_parent: &Path,
    is_executable: bool,
    preserve_mtime: Option<std::time::SystemTime>,
) -> anyhow::Result<bool> {
    let mut src = fs::File::open(src_path)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dest_parent)?;
    std::io::copy(&mut src, tmp.as_file_mut())?;
    tmp.as_file().flush()?;
    let mode = if is_executable { 0o755 } else { 0o644 };
    crate::platform::set_file_unix_mode(tmp.as_file(), mode)?;
    let tmp_path = tmp.into_temp_path();
    let mutated_by_postprocess =
        crate::client::wrap_common::maybe_codesign_staged_macho(&tmp_path, is_executable)?;
    if let Some(mtime) = preserve_mtime {
        fs::OpenOptions::new()
            .write(true)
            .open(&tmp_path)?
            .set_times(fs::FileTimes::new().set_modified(mtime))?;
    }
    tmp_path.persist(dest).map_err(|e| e.error)?;
    Ok(mutated_by_postprocess)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::time::{Duration, UNIX_EPOCH};
    use tempfile::TempDir;

    #[test]
    fn reflink_or_copy_preserves_readonly_source_inode_and_sets_dest_mode_and_mtime() {
        let dir = TempDir::new().unwrap();
        let cas_dir = dir.path().join("cas");
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&cas_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let src_mtime = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        let dest_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        for (name, is_exec, src_mode, expected_dest_mode, payload) in [
            (
                "libdemo.rlib",
                false,
                0o444u32,
                0o644u32,
                b"readonly-cas-rlib-bytes".as_slice(),
            ),
            (
                "demo-bin",
                true,
                0o555u32,
                0o755u32,
                b"#!/bin/sh\necho hi\n".as_slice(),
            ),
        ] {
            let src_path = cas_dir.join(name);
            fs::write(&src_path, payload).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(&src_path)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(src_mtime))
                .unwrap();
            fs::set_permissions(&src_path, fs::Permissions::from_mode(src_mode)).unwrap();

            let src_meta_before = fs::symlink_metadata(&src_path).unwrap();
            let dest_path = out_dir.join(name);
            let mutated =
                reflink_or_copy_to_dest_atomic(&src_path, &dest_path, is_exec, Some(dest_mtime))
                    .unwrap();
            assert!(!mutated);

            let src_meta_after = fs::symlink_metadata(&src_path).unwrap();
            assert_eq!(src_meta_after.ino(), src_meta_before.ino());
            assert_eq!(src_meta_after.permissions().mode() & 0o777, src_mode);
            assert_eq!(src_meta_after.modified().unwrap(), src_mtime);
            assert_eq!(fs::read(&src_path).unwrap(), payload);

            let dest_meta = fs::symlink_metadata(&dest_path).unwrap();
            assert_ne!(dest_meta.ino(), src_meta_before.ino());
            assert_eq!(dest_meta.permissions().mode() & 0o777, expected_dest_mode);
            assert_eq!(dest_meta.modified().unwrap(), dest_mtime);
            assert_eq!(fs::read(&dest_path).unwrap(), payload);
        }
    }

    #[test]
    fn reflink_or_copy_overwrites_existing_dest_atomically() {
        let dir = TempDir::new().unwrap();
        let cas_dir = dir.path().join("cas");
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&cas_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let src_path = cas_dir.join("blob.r");
        let new_bytes = b"fresh-materialized-payload";
        fs::write(&src_path, new_bytes).unwrap();
        fs::set_permissions(&src_path, fs::Permissions::from_mode(0o444)).unwrap();

        let dest_path = out_dir.join("target.rlib");
        fs::write(&dest_path, b"stale-old-content").unwrap();
        fs::set_permissions(&dest_path, fs::Permissions::from_mode(0o444)).unwrap();

        let mutated = reflink_or_copy_to_dest_atomic(&src_path, &dest_path, false, None).unwrap();
        assert!(!mutated);

        assert_eq!(fs::read(&dest_path).unwrap(), new_bytes);
        assert_eq!(
            fs::symlink_metadata(&dest_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_ne!(
            fs::symlink_metadata(&dest_path).unwrap().ino(),
            fs::symlink_metadata(&src_path).unwrap().ino()
        );
        assert_eq!(
            fs::symlink_metadata(&src_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444
        );

        let entries: Vec<_> = fs::read_dir(&out_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], "target.rlib");
    }
}
