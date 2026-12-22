use std::fs::File;
use std::io::{self, Read as _, Seek as _};
use std::path::{Component, Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::AtomicU64;

const MAX_REMOVE_DEPTH: usize = 64;

#[cfg(unix)]
static HARDLINK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn validate_rel_components(rel_path: &Path) -> io::Result<Vec<&std::ffi::OsStr>> {
    if rel_path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "confined path must not be empty",
        ));
    }
    let mut parts = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "confined path contains non-normal component: {}",
                        rel_path.display()
                    ),
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "confined path has no path components",
        ));
    }
    Ok(parts)
}

#[cfg(unix)]
mod imp {
    use std::ffi::{CStr, CString, OsStr};
    use std::fs::File;
    use std::io;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _, IntoRawFd as _, OwnedFd, RawFd};
    use std::path::Path;
    use std::sync::atomic::Ordering;

    fn os_str_to_cstr(s: &OsStr) -> io::Result<CString> {
        CString::new(s.as_bytes()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "path component contains NUL")
        })
    }

    fn open_with_retry<F: FnMut() -> libc::c_int>(mut f: F) -> io::Result<OwnedFd> {
        loop {
            let fd = f();
            if fd >= 0 {
                return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    pub(super) fn open_confined_regular_file(
        root_dir: &Path,
        rel_path: &Path,
        parts: &[&OsStr],
    ) -> io::Result<File> {
        let root_c = os_str_to_cstr(root_dir.as_os_str())?;
        let mut dir_fd = open_with_retry(|| unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        })?;

        let (last, parents) = parts
            .split_last()
            .expect("validated rel_path has >= 1 component");

        for seg in parents {
            let seg_c = os_str_to_cstr(seg)?;
            dir_fd = open_with_retry(|| unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    seg_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            })?;
        }

        let last_c = os_str_to_cstr(last)?;
        let file_fd = open_with_retry(|| unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                last_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        })?;

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file_fd.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("confined path {} is not a regular file", rel_path.display()),
            ));
        }

        Ok(File::from(file_fd))
    }

    pub(super) fn open_confined_dir_nofollow(
        root_dir: &Path,
        parts: &[&OsStr],
    ) -> io::Result<OwnedFd> {
        let root_c = os_str_to_cstr(root_dir.as_os_str())?;
        let mut dir_fd = open_with_retry(|| unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;

        for seg in parts {
            let seg_c = os_str_to_cstr(seg)?;
            dir_fd = open_with_retry(|| unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    seg_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            })?;
        }

        Ok(dir_fd)
    }

    pub(super) fn hardlink_confined_regular_file(
        src_root: &Path,
        src_rel: &Path,
        src_parts: &[&OsStr],
        dst_root: &Path,
        dst_parts: &[&OsStr],
        replace_existing: bool,
        enforce_readonly_0444: bool,
    ) -> io::Result<()> {
        let (dst_leaf, dst_parents) = dst_parts
            .split_last()
            .expect("validated dst_rel has >= 1 component");
        let dst_dir_fd = open_confined_dir_nofollow(dst_root, dst_parents)?;
        let src_file = open_confined_regular_file(src_root, src_rel, src_parts)?;

        let mut src_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(src_file.as_raw_fd(), &mut src_st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut dst_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dst_dir_fd.as_raw_fd(), &mut dst_st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if src_st.st_dev != dst_st.st_dev {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }

        if enforce_readonly_0444 {
            loop {
                let rc = unsafe { libc::fchmod(src_file.as_raw_fd(), 0o444 as libc::mode_t) };
                if rc == 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        }

        let dst_dir_raw = dst_dir_fd.as_raw_fd();

        #[cfg(target_os = "linux")]
        let link_to = {
            let proc_fd_c = CString::new(format!("/proc/self/fd/{}", src_file.as_raw_fd()))
                .expect("numeric fd path has no NUL");
            move |target_c: &CStr| -> io::Result<()> {
                let rc = unsafe {
                    libc::linkat(
                        libc::AT_FDCWD,
                        proc_fd_c.as_ptr(),
                        dst_dir_raw,
                        target_c.as_ptr(),
                        libc::AT_SYMLINK_FOLLOW,
                    )
                };
                if rc != 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            }
        };

        #[cfg(not(target_os = "linux"))]
        let link_to = {
            let (src_leaf, src_parents) = src_parts
                .split_last()
                .expect("validated src_rel has >= 1 component");
            let src_parent_fd = open_confined_dir_nofollow(src_root, src_parents)?;
            let src_leaf_c = os_str_to_cstr(src_leaf)?;
            move |target_c: &CStr| -> io::Result<()> {
                let rc = unsafe {
                    libc::linkat(
                        src_parent_fd.as_raw_fd(),
                        src_leaf_c.as_ptr(),
                        dst_dir_raw,
                        target_c.as_ptr(),
                        0,
                    )
                };
                if rc != 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            }
        };

        let dst_leaf_c = os_str_to_cstr(dst_leaf)?;
        if replace_existing {
            let seq = super::HARDLINK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(".tmp.{}.{}", std::process::id(), seq);
            let tmp_c = CString::new(tmp_name).expect("ascii tmp name has no NUL");
            link_to(&tmp_c)?;
            if unsafe {
                libc::renameat(
                    dst_dir_raw,
                    tmp_c.as_ptr(),
                    dst_dir_raw,
                    dst_leaf_c.as_ptr(),
                )
            } != 0
            {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::unlinkat(dst_dir_raw, tmp_c.as_ptr(), 0);
                }
                return Err(err);
            }
        } else {
            link_to(&dst_leaf_c)?;
        }
        drop(dst_dir_fd);

        Ok(())
    }

    struct DirGuard(*mut libc::DIR);

    impl Drop for DirGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }
    }

    #[inline]
    unsafe fn clear_errno() {
        #[cfg(target_os = "linux")]
        unsafe {
            *libc::__errno_location() = 0;
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "ios"))]
        unsafe {
            *libc::__error() = 0;
        }
    }

    fn remove_dir_children_and_self(
        parent_fd: RawFd,
        name_c: &CStr,
        dir_fd: OwnedFd,
        depth: usize,
    ) -> io::Result<()> {
        if depth >= super::MAX_REMOVE_DEPTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "confined directory removal exceeded maximum recursion depth",
            ));
        }

        let raw_dir_fd = dir_fd.into_raw_fd();
        let dir_ptr = unsafe { libc::fdopendir(raw_dir_fd) };
        if dir_ptr.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(raw_dir_fd);
            }
            return Err(err);
        }
        let dir_guard = DirGuard(dir_ptr);

        let mut children: Vec<CString> = Vec::new();
        loop {
            unsafe { clear_errno() };
            let entry = unsafe { libc::readdir(dir_guard.0) };
            if entry.is_null() {
                let err = io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    return Err(err);
                }
                break;
            }
            let entry_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let bytes = entry_name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            children.push(entry_name.to_owned());
        }

        let sub_fd = open_with_retry(|| unsafe {
            libc::fcntl(libc::dirfd(dir_guard.0), libc::F_DUPFD_CLOEXEC, 0)
        })?;
        drop(dir_guard);

        for child in &children {
            remove_entry_at(sub_fd.as_raw_fd(), child, depth + 1)?;
        }
        drop(sub_fd);

        if unsafe { libc::unlinkat(parent_fd, name_c.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(err);
            }
        }
        Ok(())
    }

    fn remove_entry_at(parent_fd: RawFd, name_c: &CStr, depth: usize) -> io::Result<()> {
        match open_with_retry(|| unsafe {
            libc::openat(
                parent_fd,
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        }) {
            Ok(dir_fd) => remove_dir_children_and_self(parent_fd, name_c, dir_fd, depth),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOTDIR) | Some(libc::ELOOP)
                ) =>
            {
                if unsafe { libc::unlinkat(parent_fd, name_c.as_ptr(), 0) } != 0 {
                    let uerr = io::Error::last_os_error();
                    if uerr.raw_os_error() == Some(libc::ENOENT) {
                        return Ok(());
                    }
                    if matches!(
                        uerr.raw_os_error(),
                        Some(libc::EISDIR) | Some(libc::EPERM)
                    ) {
                        // Entry raced into a directory between openat and unlinkat.
                        let dir_fd = open_with_retry(|| unsafe {
                            libc::openat(
                                parent_fd,
                                name_c.as_ptr(),
                                libc::O_RDONLY
                                    | libc::O_DIRECTORY
                                    | libc::O_NOFOLLOW
                                    | libc::O_CLOEXEC,
                            )
                        })?;
                        return remove_dir_children_and_self(parent_fd, name_c, dir_fd, depth);
                    }
                    return Err(uerr);
                }
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    pub(super) fn is_confined_dir_empty_nofollow(
        root_dir: &Path,
        parts: &[&OsStr],
    ) -> io::Result<bool> {
        let dir_fd = open_confined_dir_nofollow(root_dir, parts)?;
        let raw_dir_fd = dir_fd.into_raw_fd();
        let dir_ptr = unsafe { libc::fdopendir(raw_dir_fd) };
        if dir_ptr.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(raw_dir_fd);
            }
            return Err(err);
        }
        let dir_guard = DirGuard(dir_ptr);
        loop {
            unsafe { clear_errno() };
            let entry = unsafe { libc::readdir(dir_guard.0) };
            if entry.is_null() {
                let err = io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    return Err(err);
                }
                return Ok(true);
            }
            let entry_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let bytes = entry_name.to_bytes();
            if bytes != b"." && bytes != b".." {
                return Ok(false);
            }
        }
    }

    pub(super) fn remove_dir_all_confined(root_dir: &Path, parts: &[&OsStr]) -> io::Result<()> {
        let (leaf, parents) = parts
            .split_last()
            .expect("validated rel_path has >= 1 component");
        let parent_fd = match open_confined_dir_nofollow(root_dir, parents) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let leaf_c = os_str_to_cstr(leaf)?;
        remove_entry_at(parent_fd.as_raw_fd(), &leaf_c, 0)
    }

    fn prepare_confined_atomic_write(
        root_dir: &Path,
        parts: &[&OsStr],
        mode: u32,
        enforce_fchmod: bool,
    ) -> io::Result<(OwnedFd, CString, CString, File)> {
        let (leaf, parents) = parts
            .split_last()
            .expect("validated rel_path has >= 1 component");
        let dir_fd = open_confined_dir_nofollow(root_dir, parents)?;
        let dir_raw = dir_fd.as_raw_fd();
        let leaf_c = os_str_to_cstr(leaf)?;

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        loop {
            let rc = unsafe {
                libc::fstatat(
                    dir_raw,
                    leaf_c.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 {
                if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "target is not a regular file",
                    ));
                }
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.raw_os_error() == Some(libc::ENOENT) {
                break;
            }
            return Err(err);
        }

        let seq = super::HARDLINK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".tmp.write.{}.{}", std::process::id(), seq);
        let tmp_c = CString::new(tmp_name).expect("ascii tmp name has no NUL");
        let tmp_fd = open_with_retry(|| unsafe {
            libc::openat(
                dir_raw,
                tmp_c.as_ptr(),
                libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_WRONLY
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        })?;

        if enforce_fchmod {
            loop {
                let rc = unsafe { libc::fchmod(tmp_fd.as_raw_fd(), mode as libc::mode_t) };
                if rc == 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                drop(tmp_fd);
                unsafe {
                    libc::unlinkat(dir_raw, tmp_c.as_ptr(), 0);
                }
                return Err(err);
            }
        }

        Ok((dir_fd, leaf_c, tmp_c, File::from(tmp_fd)))
    }

    fn commit_confined_atomic_write(
        dir_fd: &OwnedFd,
        tmp_c: &CStr,
        leaf_c: &CStr,
        tmp_file: File,
        write_res: io::Result<()>,
    ) -> io::Result<()> {
        let dir_raw = dir_fd.as_raw_fd();
        drop(tmp_file);
        if let Err(err) = write_res {
            unsafe {
                libc::unlinkat(dir_raw, tmp_c.as_ptr(), 0);
            }
            return Err(err);
        }

        if unsafe { libc::renameat(dir_raw, tmp_c.as_ptr(), dir_raw, leaf_c.as_ptr()) } != 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::unlinkat(dir_raw, tmp_c.as_ptr(), 0);
            }
            return Err(err);
        }

        Ok(())
    }

    pub(super) fn write_confined_regular_file_atomic(
        root_dir: &Path,
        parts: &[&OsStr],
        bytes: &[u8],
        mode: u32,
    ) -> io::Result<()> {
        use std::io::Write as _;

        let (dir_fd, leaf_c, tmp_c, mut tmp_file) =
            prepare_confined_atomic_write(root_dir, parts, mode, false)?;
        let write_res = tmp_file.write_all(bytes);
        commit_confined_atomic_write(&dir_fd, &tmp_c, &leaf_c, tmp_file, write_res)
    }

    pub(super) fn write_confined_regular_file_atomic_from_reader<R, F>(
        root_dir: &Path,
        parts: &[&OsStr],
        reader: &mut R,
        expected_size: u64,
        expected_digest_hex: &str,
        mode: u32,
        validate_header: F,
    ) -> io::Result<()>
    where
        R: std::io::Read,
        F: FnOnce(&[u8]) -> Result<(), String>,
    {
        use std::io::Write as _;

        let (dir_fd, leaf_c, tmp_c, mut tmp_file) =
            prepare_confined_atomic_write(root_dir, parts, mode, true)?;

        let mut buf = vec![0u8; 64 * 1024];
        let mut header_prefix = [0u8; 64];
        let mut header_len = 0usize;
        let mut hasher = blake3::Hasher::new();
        let mut written = 0u64;

        let stream_res: io::Result<()> = (|| {
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                if written
                    .checked_add(n as u64)
                    .is_none_or(|next| next > expected_size)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "streamed file exceeds expected size {expected_size} (got at least {})",
                            written.saturating_add(n as u64)
                        ),
                    ));
                }
                if header_len < header_prefix.len() {
                    let take = (header_prefix.len() - header_len).min(n);
                    header_prefix[header_len..header_len + take].copy_from_slice(&buf[..take]);
                    header_len += take;
                }
                hasher.update(&buf[..n]);
                tmp_file.write_all(&buf[..n])?;
                written += n as u64;
            }
            if written != expected_size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "streamed file size mismatch: expected {expected_size}, got {written}"
                    ),
                ));
            }
            validate_header(&header_prefix[..header_len])
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
            let actual_digest = hasher.finalize();
            if actual_digest.to_hex().as_str() != expected_digest_hex {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "streamed file digest mismatch: expected {expected_digest_hex}, got {}",
                        actual_digest.to_hex()
                    ),
                ));
            }
            tmp_file.flush()?;
            Ok(())
        })();

        commit_confined_atomic_write(&dir_fd, &tmp_c, &leaf_c, tmp_file, stream_res)
    }

    pub(super) fn unlink_confined_file(root_dir: &Path, parts: &[&OsStr]) -> io::Result<()> {
        let (leaf, parents) = parts
            .split_last()
            .expect("validated rel_path has >= 1 component");
        let parent_fd = match open_confined_dir_nofollow(root_dir, parents) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let leaf_c = os_str_to_cstr(leaf)?;
        if unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf_c.as_ptr(), 0) } != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(err);
            }
        }
        Ok(())
    }

    pub(super) fn ensure_confined_dir_all(root_dir: &Path, parts: &[&OsStr]) -> io::Result<()> {
        let mut dir_fd = open_confined_dir_nofollow(root_dir, &[])?;
        for seg in parts {
            let seg_c = os_str_to_cstr(seg)?;
            loop {
                let rc = unsafe {
                    libc::mkdirat(dir_fd.as_raw_fd(), seg_c.as_ptr(), 0o755 as libc::mode_t)
                };
                if rc == 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.raw_os_error() == Some(libc::EEXIST) {
                    break;
                }
                return Err(err);
            }
            dir_fd = open_with_retry(|| unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    seg_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            })?;
        }
        Ok(())
    }

    pub(super) fn remove_empty_confined_dir(root_dir: &Path, parts: &[&OsStr]) -> io::Result<()> {
        let (leaf, parents) = parts
            .split_last()
            .expect("validated rel_dir has >= 1 component");
        let parent_fd = match open_confined_dir_nofollow(root_dir, parents) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let leaf_c = os_str_to_cstr(leaf)?;
        loop {
            let rc = unsafe {
                libc::unlinkat(parent_fd.as_raw_fd(), leaf_c.as_ptr(), libc::AT_REMOVEDIR)
            };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTEMPTY | libc::EEXIST)
            ) {
                return Ok(());
            }
            return Err(err);
        }
    }

    pub(super) fn connect_confined_unix_stream(
        root_dir: &Path,
        rel_path: &Path,
        parts: &[&OsStr],
    ) -> io::Result<std::os::unix::net::UnixStream> {
        let (leaf, parents) = parts
            .split_last()
            .expect("validated rel_path has >= 1 component");
        let parent_fd = open_confined_dir_nofollow(root_dir, parents)?;

        #[cfg(target_os = "linux")]
        {
            let leaf_c = os_str_to_cstr(leaf)?;
            let path_fd = open_with_retry(|| unsafe {
                libc::openat(
                    parent_fd.as_raw_fd(),
                    leaf_c.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            })?;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(path_fd.as_raw_fd(), &mut st) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("confined path {} is not a Unix socket", rel_path.display()),
                ));
            }
            let proc_path = format!("/proc/self/fd/{}", path_fd.as_raw_fd());
            std::os::unix::net::UnixStream::connect(proc_path)
        }

        #[cfg(not(target_os = "linux"))]
        {
            use std::os::unix::fs::FileTypeExt as _;
            let _ = leaf;
            drop(parent_fd);
            let mut cur = root_dir.to_path_buf();
            for seg in parts {
                cur.push(seg);
                let meta = std::fs::symlink_metadata(&cur)?;
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("confined path {} traverses symlink", rel_path.display()),
                    ));
                }
            }
            let leaf_meta = std::fs::symlink_metadata(&cur)?;
            if !leaf_meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("confined path {} is not a Unix socket", rel_path.display()),
                ));
            }
            std::os::unix::net::UnixStream::connect(cur)
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use std::ffi::OsStr;
    use std::fs::{self, File};
    use std::io;
    use std::path::Path;

    pub(super) fn open_confined_regular_file(
        root_dir: &Path,
        rel_path: &Path,
        parts: &[&OsStr],
    ) -> io::Result<File> {
        let mut cur = root_dir.to_path_buf();
        for seg in parts {
            if seg.to_string_lossy().contains('\0') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "path component contains NUL",
                ));
            }
            cur.push(seg);
            let meta = fs::symlink_metadata(&cur)?;
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("confined path {} traverses symlink", rel_path.display()),
                ));
            }
        }
        let file = File::open(&cur)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("confined path {} is not a regular file", rel_path.display()),
            ));
        }
        Ok(file)
    }

    pub(super) fn hardlink_confined_regular_file(
        _src_root: &Path,
        _src_rel: &Path,
        _src_parts: &[&OsStr],
        _dst_root: &Path,
        _dst_parts: &[&OsStr],
        _replace_existing: bool,
        _enforce_readonly_0444: bool,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "hardlink_confined_regular_file is only supported on Unix",
        ))
    }

    pub(super) fn remove_dir_all_confined(_root_dir: &Path, _parts: &[&OsStr]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "remove_dir_all_confined is only supported on Unix",
        ))
    }

    pub(super) fn write_confined_regular_file_atomic(
        _root_dir: &Path,
        _parts: &[&OsStr],
        _bytes: &[u8],
        _mode: u32,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "write_confined_regular_file_atomic is only supported on Unix",
        ))
    }

    pub(super) fn write_confined_regular_file_atomic_from_reader<R, F>(
        _root_dir: &Path,
        _parts: &[&OsStr],
        _reader: &mut R,
        _expected_size: u64,
        _expected_digest_hex: &str,
        _mode: u32,
        _validate_header: F,
    ) -> io::Result<()>
    where
        R: std::io::Read,
        F: FnOnce(&[u8]) -> Result<(), String>,
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "write_confined_regular_file_atomic_from_reader is only supported on Unix",
        ))
    }

    pub(super) fn unlink_confined_file(_root_dir: &Path, _parts: &[&OsStr]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unlink_confined_file is only supported on Unix",
        ))
    }

    pub(super) fn ensure_confined_dir_all(_root_dir: &Path, _parts: &[&OsStr]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ensure_confined_dir_all is only supported on Unix",
        ))
    }

    pub(super) fn remove_empty_confined_dir(
        _root_dir: &Path,
        _parts: &[&OsStr],
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "remove_empty_confined_dir is only supported on Unix",
        ))
    }
}

/// Opens `rel_path` strictly beneath `root_dir` as a directory fd using
/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` at every component.
/// Supports `rel_path == Path::new("")` (opening `root_dir` itself with `O_DIRECTORY | O_NOFOLLOW`).
#[cfg(unix)]
pub fn open_confined_dir_nofollow(
    root_dir: &Path,
    rel_path: &Path,
) -> io::Result<std::os::fd::OwnedFd> {
    if rel_path.as_os_str().is_empty() {
        return imp::open_confined_dir_nofollow(root_dir, &[]);
    }
    let parts = validate_rel_components(rel_path)?;
    imp::open_confined_dir_nofollow(root_dir, &parts)
}

/// Checks whether `rel_path` strictly beneath `root_dir` is an empty directory without following
/// symlinks at any component (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`).
/// Supports `rel_path == Path::new("")` (checking `root_dir` itself).
#[cfg(unix)]
pub fn is_confined_dir_empty_nofollow(root_dir: &Path, rel_path: &Path) -> io::Result<bool> {
    if rel_path.as_os_str().is_empty() {
        return imp::is_confined_dir_empty_nofollow(root_dir, &[]);
    }
    let parts = validate_rel_components(rel_path)?;
    imp::is_confined_dir_empty_nofollow(root_dir, &parts)
}

/// Verifies `src_rel` under `src_root` is a regular file (`open_confined_regular_file`: `O_NOFOLLOW`, `S_IFREG`)
/// on the exact same filesystem (`st_dev`) as `dst_root`'s parent dir (returning `EXDEV` if mismatched).
/// Parent directory of `dst_rel` under `dst_root` MUST already exist (opened via `open_confined_dir_nofollow`).
/// If `enforce_readonly_0444`, calls `fchmod(src_fd, 0o444)` on the verified open fd.
/// Atomically installs a hardlink at `dst_rel` under `dst_root`.
pub fn hardlink_confined_regular_file(
    src_root: &Path,
    src_rel: &Path,
    dst_root: &Path,
    dst_rel: &Path,
    replace_existing: bool,
    enforce_readonly_0444: bool,
) -> io::Result<()> {
    let src_parts = validate_rel_components(src_rel)?;
    let dst_parts = validate_rel_components(dst_rel)?;
    imp::hardlink_confined_regular_file(
        src_root,
        src_rel,
        &src_parts,
        dst_root,
        &dst_parts,
        replace_existing,
        enforce_readonly_0444,
    )
}

/// Symlink-safely removes `rel_path` (directory tree or single non-directory entry/symlink) strictly
/// beneath `root_dir` using `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` + `fdopendir` +
/// `readdir` + `unlinkat(0 | AT_REMOVEDIR)` with a hard recursion cap (`MAX_REMOVE_DEPTH = 64`).
/// Rejects empty `rel_path` (never removes `root_dir` itself) or non-`Normal` components.
/// Returns `Ok(())` if `rel_path` does not exist (`ENOENT`).
pub fn remove_dir_all_confined(root_dir: &Path, rel_path: &Path) -> io::Result<()> {
    let parts = validate_rel_components(rel_path)?;
    imp::remove_dir_all_confined(root_dir, &parts)
}

/// Atomically writes `bytes` to a regular file at `rel_path` strictly beneath `root_dir`,
/// requiring the parent directory to already exist (`open_confined_dir_nofollow`), rejecting
/// pre-existing symlinks or non-regular targets (`fstatat(AT_SYMLINK_NOFOLLOW)`), writing to a
/// unique `O_CREAT | O_EXCL | O_NOFOLLOW` sibling temp file with `mode`, and replacing via
/// `renameat`.
pub fn write_confined_regular_file_atomic(
    root_dir: &Path,
    rel_path: &Path,
    bytes: &[u8],
    mode: u32,
) -> io::Result<()> {
    let parts = validate_rel_components(rel_path)?;
    imp::write_confined_regular_file_atomic(root_dir, &parts, bytes, mode)
}

/// Streams bytes from `reader` (in 64 KiB chunks) into a unique `O_CREAT | O_EXCL | O_NOFOLLOW`
/// sibling temp file beneath `root_dir` at `rel_path`, verifying:
/// 1. Exact byte length == `expected_size` (fails with `InvalidData` BEFORE writing if `written + n > expected_size`),
/// 2. First `<= 64` bytes satisfy `validate_header(&header_prefix[..header_len])` (fails with `InvalidData`),
/// 3. Streaming BLAKE3 digest equals `expected_digest_hex` (fails with `InvalidData`).
/// Only after all three checks pass does it flush, close the temp file, and atomically `renameat`
/// into `rel_path`. On ANY error, unlinks the temp file before returning `Err`.
pub fn write_confined_regular_file_atomic_from_reader<R, F>(
    root_dir: &Path,
    rel_path: &Path,
    reader: &mut R,
    expected_size: u64,
    expected_digest_hex: &str,
    mode: u32,
    validate_header: F,
) -> io::Result<()>
where
    R: std::io::Read,
    F: FnOnce(&[u8]) -> Result<(), String>,
{
    let parts = validate_rel_components(rel_path)?;
    imp::write_confined_regular_file_atomic_from_reader(
        root_dir,
        &parts,
        reader,
        expected_size,
        expected_digest_hex,
        mode,
        validate_header,
    )
}

/// Symlink-safely unlinks a non-directory entry at `rel_path` strictly beneath `root_dir`,
/// treating missing parent directories (`NotFound`) and missing targets (`ENOENT`) as `Ok(())`.
pub fn unlink_confined_file(root_dir: &Path, rel_path: &Path) -> io::Result<()> {
    let parts = validate_rel_components(rel_path)?;
    imp::unlink_confined_file(root_dir, &parts)
}

/// Creates all relative directory components of `rel_dir` under `root_dir` using per-component
/// `mkdirat` (ignoring `EEXIST`) followed by `openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
/// so symlinks or path traversals can never escape `root_dir`.
/// Rejects empty, absolute, `..`, or `.` components via `validate_rel_components`.
pub fn ensure_confined_dir_all(root_dir: &Path, rel_dir: &Path) -> io::Result<()> {
    let parts = validate_rel_components(rel_dir)?;
    imp::ensure_confined_dir_all(root_dir, &parts)
}

/// Removes `rel_dir` strictly beneath `root_dir` iff it is an empty directory via
/// `open_confined_dir_nofollow(root_dir, parents)` + `unlinkat(..., AT_REMOVEDIR)`.
/// Missing parent or missing leaf (`ENOENT`) and non-empty directory (`ENOTEMPTY` / `EEXIST`)
/// return `Ok(())`. Symlinks or non-directory leaves (`ELOOP` / `ENOTDIR`) return `Err`.
/// Rejects empty, absolute, `..`, or `.` components via `validate_rel_components`.
pub fn remove_empty_confined_dir(root_dir: &Path, rel_dir: &Path) -> io::Result<()> {
    let parts = validate_rel_components(rel_dir)?;
    imp::remove_empty_confined_dir(root_dir, &parts)
}

/// Race-free, symlink-proof Unix Domain Socket connect strictly beneath `root_dir`.
#[cfg(unix)]
pub fn connect_confined_unix_stream(
    root_dir: &Path,
    rel_path: &Path,
) -> io::Result<std::os::unix::net::UnixStream> {
    let parts = validate_rel_components(rel_path)?;
    imp::connect_confined_unix_stream(root_dir, rel_path, &parts)
}

/// Safely opens a regular file strictly beneath `root_dir` at relative path `rel_path`,
/// rejecting symlinks at EVERY path component, `..`/absolute/root/NUL components,
/// and non-regular files (FIFOs, sockets, devices, directories).
pub fn open_confined_regular_file(root_dir: &Path, rel_path: &Path) -> io::Result<File> {
    let parts = validate_rel_components(rel_path)?;
    imp::open_confined_regular_file(root_dir, rel_path, &parts)
}

/// Reads up to `max_bytes` from an already-opened verified `File` using `Read::take(max_bytes + 1)`.
pub fn read_opened_file_bounded(file: &mut File, max_bytes: usize) -> io::Result<Vec<u8>> {
    file.seek(io::SeekFrom::Start(0))?;
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.by_ref().take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("confined file exceeds max size of {max_bytes} bytes"),
        ));
    }
    Ok(buf)
}

/// Reads up to `max_bytes` from a confined regular file using `Read::take(max_bytes + 1)`
/// (never trusting `fstat.st_size` to pre-allocate; errors with `InvalidData` if > `max_bytes`).
pub fn read_confined_bytes(
    root_dir: &Path,
    rel_path: &Path,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut file = open_confined_regular_file(root_dir, rel_path)?;
    read_opened_file_bounded(&mut file, max_bytes)
}

/// Reads at most `max_bytes` UTF-8-lossy text from a confined regular file via `Read::take(max_bytes)`
/// (truncating cleanly at `max_bytes`; intended for sentinel diagnostic files).
pub fn read_confined_string_capped(
    root_dir: &Path,
    rel_path: &Path,
    max_bytes: usize,
) -> io::Result<String> {
    let file = open_confined_regular_file(root_dir, rel_path)?;
    let mut buf = Vec::new();
    file.take(max_bytes as u64).read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Streams BLAKE3 hash + exact byte count strictly from an already-opened verified `File` fd
/// (rewinding to 0 first). Uses parallel `pread` subtree hashing (`blake3::hazmat`) for files
/// `> 16 MiB`, rayon-parallel BLAKE3 (`update_rayon`) on `2 MiB` chunks for `2..=16 MiB`, and
/// a `64 KiB` buffer for small files.
pub fn hash_opened_file_streaming(file: &mut File) -> anyhow::Result<(String, u64)> {
    const PARALLEL_PREAD_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;
    const PARALLEL_HASH_THRESHOLD_BYTES: u64 = 2 * 1024 * 1024;
    const PARALLEL_HASH_CHUNK_BYTES: usize = 2 * 1024 * 1024;

    let hint_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if hint_len > PARALLEL_PREAD_THRESHOLD_BYTES {
        let max_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(16);
        if max_threads > 1 {
            let hash = crate::binary_delta::hash_file_parallel_pread(file, hint_len, max_threads)?;
            // Re-verify immutable regular file length after hashing.
            if file.metadata().map(|m| m.len()).unwrap_or(0) == hint_len {
                return Ok((hash.to_hex().to_string(), hint_len));
            }
        }
    }

    file.seek(io::SeekFrom::Start(0))?;
    let mut hasher = blake3::Hasher::new();
    let mut total_bytes = 0u64;

    if hint_len >= PARALLEL_HASH_THRESHOLD_BYTES {
        let mut buf = vec![0u8; PARALLEL_HASH_CHUNK_BYTES];
        loop {
            let mut filled = 0usize;
            while filled < buf.len() {
                match file.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            if filled == 0 {
                break;
            }
            hasher.update_rayon(&buf[..filled]);
            total_bytes = total_bytes.saturating_add(filled as u64);
        }
    } else {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buf[..n]);
                    total_bytes = total_bytes.saturating_add(n as u64);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok((hasher.finalize().to_hex().to_string(), total_bytes))
}

/// Opens a confined regular file and streams its BLAKE3 hash + exact byte count from the verified fd
/// (used by `collect_shard_blob` large-file path in `executor.rs`).
pub fn hash_confined_file_streaming(
    root_dir: &Path,
    rel_path: &Path,
) -> anyhow::Result<(String, u64)> {
    let mut file = open_confined_regular_file(root_dir, rel_path)?;
    hash_opened_file_streaming(&mut file)
}

/// Resolves an arbitrary path `candidate` (either host path under `host_root` or canonical
/// `/__shardc__/<subdir>/...`) into a safe relative path beneath `host_root`, returning `None`
/// if it escapes or contains non-Normal components.
pub fn resolve_rel_under_root(
    host_root: &Path,
    canonical_root: &str,
    candidate: &Path,
) -> Option<PathBuf> {
    let rel = candidate.strip_prefix(host_root).ok().or_else(|| {
        if canonical_root.is_empty() {
            None
        } else {
            candidate.strip_prefix(Path::new(canonical_root)).ok()
        }
    })?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(rel.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_symlinks_intermediate_symlinks_traversal_and_fifos() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();

        // Legitimate regular file in nested directory
        let nested_dir = root.join("nested/sub");
        std::fs::create_dir_all(&nested_dir).expect("create nested");
        let reg_path = nested_dir.join("ok.bin");
        let payload = b"hello safe_fs world!";
        std::fs::write(&reg_path, payload).expect("write ok.bin");

        // Regular open + bounded read + capped string + streaming hash all succeed
        let mut opened = open_confined_regular_file(root, Path::new("nested/sub/ok.bin"))
            .expect("open regular file");
        let read_back = read_opened_file_bounded(&mut opened, 1024).expect("read bounded");
        assert_eq!(read_back, payload);

        let err_too_big = read_confined_bytes(root, Path::new("nested/sub/ok.bin"), 4)
            .expect_err("oversized read must fail");
        assert_eq!(err_too_big.kind(), io::ErrorKind::InvalidData);

        let capped = read_confined_string_capped(root, Path::new("nested/sub/ok.bin"), 5)
            .expect("read capped");
        assert_eq!(capped, "hello");

        let (digest, size) =
            hash_confined_file_streaming(root, Path::new("nested/sub/ok.bin")).expect("hash");
        assert_eq!(size, payload.len() as u64);
        assert_eq!(digest, blake3::hash(payload).to_hex().as_str());

        // Traversal / empty / absolute / curdir rejections
        for bad_rel in [
            "",
            ".",
            "..",
            "nested/../nested/sub/ok.bin",
            "/etc/passwd",
            "./nested/sub/ok.bin",
        ] {
            let err = open_confined_regular_file(root, Path::new(bad_rel))
                .expect_err("non-normal path must be rejected");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "for {bad_rel}");
        }

        // Directory itself rejected as non-regular
        assert!(open_confined_regular_file(root, Path::new("nested")).is_err());

        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt as _;
            use std::os::unix::fs::symlink;

            // 1. Direct symlink to /etc/passwd
            let sym_file = root.join("passwd_link");
            symlink("/etc/passwd", &sym_file).expect("symlink passwd");
            assert!(
                open_confined_regular_file(root, Path::new("passwd_link")).is_err(),
                "direct symlink must be rejected"
            );

            // 2. Intermediate symlinked directory
            let outside_dir = tempfile::tempdir().expect("outside tempdir");
            std::fs::write(outside_dir.path().join("secret.txt"), b"secret").expect("write secret");
            let sym_dir = root.join("dir_link");
            symlink(outside_dir.path(), &sym_dir).expect("symlink dir");
            assert!(
                open_confined_regular_file(root, Path::new("dir_link/secret.txt")).is_err(),
                "intermediate symlink dir must be rejected"
            );

            // 3. Real mkfifo inside root
            let fifo_path = root.join("pipe.fifo");
            let fifo_c = CString::new(fifo_path.as_os_str().as_bytes()).expect("cstr");
            let rc = unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo failed: {}", io::Error::last_os_error());
            let fifo_err = open_confined_regular_file(root, Path::new("pipe.fifo"))
                .expect_err("FIFO must be rejected");
            assert_eq!(fifo_err.kind(), io::ErrorKind::InvalidInput);
        }

        // resolve_rel_under_root checks
        assert_eq!(
            resolve_rel_under_root(
                root,
                "/__shardc__/emit",
                &root.join("sub/libfoo.rmeta"),
            ),
            Some(PathBuf::from("sub/libfoo.rmeta"))
        );
        assert_eq!(
            resolve_rel_under_root(
                root,
                "/__shardc__/emit",
                Path::new("/__shardc__/emit/libfoo.rmeta"),
            ),
            Some(PathBuf::from("libfoo.rmeta"))
        );
        assert_eq!(
            resolve_rel_under_root(
                root,
                "/__shardc__/emit",
                Path::new("/__shardc__/emit/../src/lib.rs"),
            ),
            None
        );
        assert_eq!(
            resolve_rel_under_root(root, "/__shardc__/emit", Path::new("/etc/passwd")),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_connect_and_remove_dir_all_confined_reject_symlink_escapes() {
        use std::io::Write as _;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
        use std::os::unix::net::UnixListener;

        let dir = tempfile::Builder::new()
            .prefix("sfs-")
            .tempdir_in("/tmp")
            .expect("tempdir");
        let root = dir.path();

        let src_dir = root.join("src");
        let dst_dir = root.join("dst");
        let outside_dir = tempfile::Builder::new()
            .prefix("sfs-out-")
            .tempdir_in("/tmp")
            .expect("outside tempdir");
        std::fs::create_dir_all(src_dir.join("sub")).unwrap();
        std::fs::create_dir_all(dst_dir.join("drives")).unwrap();

        let tc1 = src_dir.join("sub/tc1.erofs");
        let tc2 = src_dir.join("sub/tc2.erofs");
        std::fs::write(&tc1, b"erofs-v1").unwrap();
        std::fs::write(&tc2, b"erofs-v2").unwrap();

        // 1. hardlink_confined_regular_file enforces 0444 and rejects EEXIST when replace_existing = false.
        hardlink_confined_regular_file(
            &src_dir,
            Path::new("sub/tc1.erofs"),
            &dst_dir,
            Path::new("drives/tc0.erofs"),
            false,
            true,
        )
        .expect("initial hardlink");

        let linked_meta = std::fs::symlink_metadata(dst_dir.join("drives/tc0.erofs")).unwrap();
        assert_eq!(linked_meta.permissions().mode() & 0o777, 0o444);
        assert_eq!(
            linked_meta.ino(),
            std::fs::symlink_metadata(&tc1).unwrap().ino()
        );

        let eexist = hardlink_confined_regular_file(
            &src_dir,
            Path::new("sub/tc2.erofs"),
            &dst_dir,
            Path::new("drives/tc0.erofs"),
            false,
            true,
        )
        .expect_err("duplicate without replace_existing must fail");
        assert_eq!(eexist.kind(), io::ErrorKind::AlreadyExists);

        // 2. Atomic replace_existing = true swaps inode cleanly.
        hardlink_confined_regular_file(
            &src_dir,
            Path::new("sub/tc2.erofs"),
            &dst_dir,
            Path::new("drives/tc0.erofs"),
            true,
            true,
        )
        .expect("atomic replace");
        assert_eq!(
            std::fs::read(dst_dir.join("drives/tc0.erofs")).unwrap(),
            b"erofs-v2"
        );
        assert_eq!(
            std::fs::symlink_metadata(dst_dir.join("drives/tc0.erofs"))
                .unwrap()
                .ino(),
            std::fs::symlink_metadata(&tc2).unwrap().ino()
        );

        // 3. Symlink src and symlink dst parent dir are rejected.
        std::fs::write(outside_dir.path().join("outside.erofs"), b"outside").unwrap();
        symlink(
            outside_dir.path().join("outside.erofs"),
            src_dir.join("sub/sym.erofs"),
        )
        .unwrap();
        assert!(
            hardlink_confined_regular_file(
                &src_dir,
                Path::new("sub/sym.erofs"),
                &dst_dir,
                Path::new("drives/sym.erofs"),
                false,
                true,
            )
            .is_err()
        );
        symlink(outside_dir.path(), dst_dir.join("sym_dir")).unwrap();
        assert!(
            hardlink_confined_regular_file(
                &src_dir,
                Path::new("sub/tc1.erofs"),
                &dst_dir,
                Path::new("sym_dir/escape.erofs"),
                false,
                true,
            )
            .is_err()
        );

        // 4. connect_confined_unix_stream connects to a confined socket and rejects a symlink to an outside listener.
        let run_dir = dst_dir.join("run");
        std::fs::create_dir_all(&run_dir).unwrap();
        let sock_path = run_dir.join("api.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let accept_thread = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            conn.write_all(b"pong").unwrap();
        });
        let mut client =
            connect_confined_unix_stream(&dst_dir, Path::new("run/api.sock")).expect("connect UDS");
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"pong");
        accept_thread.join().unwrap();

        let outside_sock_path = outside_dir.path().join("outside.sock");
        let _outside_listener = UnixListener::bind(&outside_sock_path).unwrap();
        symlink(&outside_sock_path, run_dir.join("escape.sock")).unwrap();
        let sym_sock_err = connect_confined_unix_stream(&dst_dir, Path::new("run/escape.sock"))
            .expect_err("symlinked UDS must be rejected");
        assert_eq!(sym_sock_err.kind(), io::ErrorKind::InvalidInput);

        // Regular file is also rejected by connect_confined_unix_stream.
        std::fs::write(run_dir.join("not_a_sock"), b"hi").unwrap();
        let reg_sock_err = connect_confined_unix_stream(&dst_dir, Path::new("run/not_a_sock"))
            .expect_err("regular file must be rejected as UDS");
        assert_eq!(reg_sock_err.kind(), io::ErrorKind::InvalidInput);

        // 5. remove_dir_all_confined rejects empty/traversal, handles ENOENT, removes single non-dir/symlink,
        // and removes nested tree containing symlink to outside dir WITHOUT touching outside canary!
        assert_eq!(
            remove_dir_all_confined(&dst_dir, Path::new(""))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            remove_dir_all_confined(&dst_dir, Path::new("../outside"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        remove_dir_all_confined(&dst_dir, Path::new("does_not_exist"))
            .expect("ENOENT returns Ok(())");

        let canary = outside_dir.path().join("canary.txt");
        std::fs::write(&canary, b"keep-me").unwrap();
        let tree = dst_dir.join("vm_tree/nested");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("state"), b"abc").unwrap();
        symlink(outside_dir.path(), tree.join("escape_link")).unwrap();
        symlink(&canary, dst_dir.join("vm_tree/canary_link")).unwrap();

        remove_dir_all_confined(&dst_dir, Path::new("vm_tree")).expect("remove tree");
        assert!(!dst_dir.join("vm_tree").exists());
        assert_eq!(std::fs::read(&canary).unwrap(), b"keep-me");

        // Single file and single symlink removal.
        std::fs::write(dst_dir.join("single.txt"), b"x").unwrap();
        symlink(&canary, dst_dir.join("single_sym")).unwrap();
        remove_dir_all_confined(&dst_dir, Path::new("single.txt")).unwrap();
        remove_dir_all_confined(&dst_dir, Path::new("single_sym")).unwrap();
        assert!(!dst_dir.join("single.txt").exists());
        assert!(!dst_dir.join("single_sym").exists());
        assert_eq!(std::fs::read(&canary).unwrap(), b"keep-me");
    }

    #[cfg(unix)]
    #[test]
    fn write_confined_regular_file_atomic_and_unlink_reject_symlinks_and_traversal() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = tempfile::Builder::new()
            .prefix("sfs-atomic-")
            .tempdir_in("/tmp")
            .expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("sub")).unwrap();

        let outside = tempfile::Builder::new()
            .prefix("sfs-atomic-out-")
            .tempdir_in("/tmp")
            .expect("outside tempdir");
        let outside_canary = outside.path().join("canary.txt");
        std::fs::write(&outside_canary, b"untouched").unwrap();

        // 1. Atomic create & regular-file overwrite
        write_confined_regular_file_atomic(root, Path::new("sub/out.o"), b"v1-bytes", 0o644)
            .expect("atomic create");
        assert_eq!(std::fs::read(root.join("sub/out.o")).unwrap(), b"v1-bytes");
        let mode = std::fs::symlink_metadata(root.join("sub/out.o"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_ne!(mode & 0o400, 0);

        write_confined_regular_file_atomic(root, Path::new("sub/out.o"), b"v2-longer", 0o644)
            .expect("atomic overwrite");
        assert_eq!(std::fs::read(root.join("sub/out.o")).unwrap(), b"v2-longer");

        // 2. Missing parent directory fails with ENOENT (NotFound)
        let missing_parent = write_confined_regular_file_atomic(
            root,
            Path::new("missing_dir/out.o"),
            b"abc",
            0o644,
        )
        .expect_err("missing parent must fail");
        assert_eq!(missing_parent.kind(), io::ErrorKind::NotFound);

        // 3. Pre-existing symlink target is rejected with InvalidInput (never clobbers outside file)
        symlink(&outside_canary, root.join("sub/sym_target")).unwrap();
        let sym_target_err = write_confined_regular_file_atomic(
            root,
            Path::new("sub/sym_target"),
            b"pwned",
            0o644,
        )
        .expect_err("symlink target must be rejected");
        assert_eq!(sym_target_err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&outside_canary).unwrap(), b"untouched");

        // Pre-existing directory target is also rejected with InvalidInput
        std::fs::create_dir_all(root.join("sub/existing_dir")).unwrap();
        let dir_target_err = write_confined_regular_file_atomic(
            root,
            Path::new("sub/existing_dir"),
            b"pwned",
            0o644,
        )
        .expect_err("directory target must be rejected");
        assert_eq!(dir_target_err.kind(), io::ErrorKind::InvalidInput);

        // 4. Symlink parent directory is rejected with ENOTDIR (Linux) or ELOOP (BSD/macOS)
        symlink(outside.path(), root.join("sym_parent")).unwrap();
        let sym_parent_err = write_confined_regular_file_atomic(
            root,
            Path::new("sym_parent/escape.o"),
            b"pwned",
            0o644,
        )
        .expect_err("symlink parent must be rejected");
        assert!(
            matches!(
                sym_parent_err.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ),
            "unexpected errno: {sym_parent_err:?}"
        );
        assert!(!outside.path().join("escape.o").exists());

        // 5. Traversal / non-normal paths rejected for both write and unlink
        for bad in ["", ".", "..", "sub/../sub/out.o", "/tmp/abs.o", "./sub/out.o"] {
            assert_eq!(
                write_confined_regular_file_atomic(root, Path::new(bad), b"x", 0o644)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                unlink_confined_file(root, Path::new(bad))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }

        // 6. unlink_confined_file removes existing file and is idempotent on missing file / missing parent
        unlink_confined_file(root, Path::new("sub/out.o")).expect("unlink existing");
        assert!(!root.join("sub/out.o").exists());
        unlink_confined_file(root, Path::new("sub/out.o")).expect("unlink missing file -> Ok");
        unlink_confined_file(root, Path::new("no_such_parent/file.o"))
            .expect("unlink missing parent -> Ok");

        // Unlinking through a symlink parent is still rejected with ENOTDIR (Linux) or ELOOP
        let unlink_sym_parent = unlink_confined_file(root, Path::new("sym_parent/canary.txt"))
            .expect_err("unlink via symlink parent must fail");
        assert!(
            matches!(
                unlink_sym_parent.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ),
            "unexpected errno: {unlink_sym_parent:?}"
        );
        assert_eq!(std::fs::read(&outside_canary).unwrap(), b"untouched");
    }

    #[cfg(unix)]
    #[test]
    fn write_confined_from_reader_verifies_size_digest_header_and_cleans_tmp() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        struct ChunkedReader<'a> {
            data: &'a [u8],
            pos: usize,
            chunk_size: usize,
        }

        impl std::io::Read for ChunkedReader<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let take = out
                    .len()
                    .min(self.chunk_size)
                    .min(self.data.len() - self.pos);
                out[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
                self.pos += take;
                Ok(take)
            }
        }

        let dir = tempfile::Builder::new()
            .prefix("sfs-stream-")
            .tempdir_in("/tmp")
            .expect("tempdir");
        let root = dir.path();
        let sub_dir = root.join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();

        let assert_no_leftovers = |dir_path: &Path, forbidden_target: Option<&str>| {
            for entry in std::fs::read_dir(dir_path).unwrap() {
                let name = entry.unwrap().file_name();
                let name_str = name.to_string_lossy();
                assert!(
                    !name_str.starts_with(".tmp.write."),
                    "unexpected leftover temp file: {name_str}"
                );
                if let Some(target) = forbidden_target {
                    assert_ne!(name_str, target, "target {target} must not exist");
                }
            }
        };

        // Valid 128 KiB ELF64 x86_64 relocatable payload read in 17 KiB chunks.
        let mut payload = vec![0xABu8; 128 * 1024];
        payload[0..4].copy_from_slice(b"\x7fELF");
        payload[4] = 2;
        payload[5] = 1;
        payload[6] = 1;
        payload[16..18].copy_from_slice(&1u16.to_le_bytes());
        payload[18..20].copy_from_slice(&62u16.to_le_bytes());
        payload[20..24].copy_from_slice(&1u32.to_le_bytes());
        let expected_digest = blake3::hash(&payload).to_hex().to_string();

        // 1. Happy path: 128 KiB multi-chunk ELF file written atomically with exact 0o644 mode.
        let mut ok_reader = ChunkedReader {
            data: &payload,
            pos: 0,
            chunk_size: 17 * 1024,
        };
        write_confined_regular_file_atomic_from_reader(
            root,
            Path::new("sub/ok.o"),
            &mut ok_reader,
            payload.len() as u64,
            &expected_digest,
            0o644,
            |hdr| {
                if crate::worker::clang::is_valid_object_for_target(
                    hdr,
                    "x86_64-unknown-linux-gnu",
                ) {
                    Ok(())
                } else {
                    Err("invalid ELF header".to_string())
                }
            },
        )
        .expect("happy path streaming write must succeed");
        assert_eq!(std::fs::read(sub_dir.join("ok.o")).unwrap(), payload);
        let mode = std::fs::symlink_metadata(sub_dir.join("ok.o"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644);
        assert_no_leftovers(&sub_dir, None);

        // 2a. Shorter than expected_size -> InvalidData and zero leftovers.
        let mut short_reader = ChunkedReader {
            data: &payload[..payload.len() - 1],
            pos: 0,
            chunk_size: 17 * 1024,
        };
        let short_err = write_confined_regular_file_atomic_from_reader(
            root,
            Path::new("sub/short.o"),
            &mut short_reader,
            payload.len() as u64,
            &expected_digest,
            0o644,
            |_| Ok(()),
        )
        .expect_err("short stream must fail");
        assert_eq!(short_err.kind(), io::ErrorKind::InvalidData);
        assert_no_leftovers(&sub_dir, Some("short.o"));

        // 2b. Longer than expected_size -> InvalidData and zero leftovers.
        let mut long_payload = payload.clone();
        long_payload.push(0xFF);
        let mut long_reader = ChunkedReader {
            data: &long_payload,
            pos: 0,
            chunk_size: 17 * 1024,
        };
        let long_err = write_confined_regular_file_atomic_from_reader(
            root,
            Path::new("sub/long.o"),
            &mut long_reader,
            payload.len() as u64,
            &expected_digest,
            0o644,
            |_| Ok(()),
        )
        .expect_err("long stream must fail");
        assert_eq!(long_err.kind(), io::ErrorKind::InvalidData);
        assert_no_leftovers(&sub_dir, Some("long.o"));

        // 3. BLAKE3 mismatch -> InvalidData and zero leftovers.
        let mut bad_digest_reader = ChunkedReader {
            data: &payload,
            pos: 0,
            chunk_size: 32 * 1024,
        };
        let bad_digest_err = write_confined_regular_file_atomic_from_reader(
            root,
            Path::new("sub/bad_digest.o"),
            &mut bad_digest_reader,
            payload.len() as u64,
            &"0".repeat(64),
            0o644,
            |_| Ok(()),
        )
        .expect_err("digest mismatch must fail");
        assert_eq!(bad_digest_err.kind(), io::ErrorKind::InvalidData);
        assert_no_leftovers(&sub_dir, Some("bad_digest.o"));

        // 4. Header validator failure -> InvalidData and zero leftovers.
        let mut bad_hdr_reader = ChunkedReader {
            data: &payload,
            pos: 0,
            chunk_size: 32 * 1024,
        };
        let bad_hdr_err = write_confined_regular_file_atomic_from_reader(
            root,
            Path::new("sub/bad_hdr.o"),
            &mut bad_hdr_reader,
            payload.len() as u64,
            &expected_digest,
            0o644,
            |_| Err("bad header".to_string()),
        )
        .expect_err("header validator failure must fail");
        assert_eq!(bad_hdr_err.kind(), io::ErrorKind::InvalidData);
        assert_no_leftovers(&sub_dir, Some("bad_hdr.o"));

        // 5. Pre-existing symlink target is rejected (InvalidInput) without following symlink.
        let outside = tempfile::Builder::new()
            .prefix("sfs-stream-out-")
            .tempdir_in("/tmp")
            .expect("outside tempdir");
        let outside_canary = outside.path().join("canary.o");
        std::fs::write(&outside_canary, b"untouched").unwrap();
        symlink(&outside_canary, sub_dir.join("sym.o")).unwrap();
        let mut sym_reader = ChunkedReader {
            data: &payload,
            pos: 0,
            chunk_size: 32 * 1024,
        };
        let sym_err = write_confined_regular_file_atomic_from_reader(
            root,
            Path::new("sub/sym.o"),
            &mut sym_reader,
            payload.len() as u64,
            &expected_digest,
            0o644,
            |_| Ok(()),
        )
        .expect_err("pre-existing symlink target must fail");
        assert_eq!(sym_err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&outside_canary).unwrap(), b"untouched");
        assert_no_leftovers(&sub_dir, None);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_confined_dir_all_and_remove_empty_confined_dir() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::Builder::new()
            .prefix("sfs-dir-")
            .tempdir_in("/tmp")
            .expect("tempdir");
        let root = dir.path();

        // 1. Nested creation & idempotency.
        ensure_confined_dir_all(root, Path::new("dwo/app-123")).expect("create nested dir");
        assert!(root.join("dwo/app-123").is_dir());
        ensure_confined_dir_all(root, Path::new("dwo/app-123")).expect("idempotent create");

        // 2. Rejects empty, absolute, `.`, and `..` components.
        for bad in ["", "/abs", ".", "dwo/../escape", "../escape"] {
            let err_mk = ensure_confined_dir_all(root, Path::new(bad))
                .expect_err("bad rel_dir must fail ensure_confined_dir_all");
            assert_eq!(err_mk.kind(), io::ErrorKind::InvalidInput, "bad={bad}");
            let err_rm = remove_empty_confined_dir(root, Path::new(bad))
                .expect_err("bad rel_dir must fail remove_empty_confined_dir");
            assert_eq!(err_rm.kind(), io::ErrorKind::InvalidInput, "bad={bad}");
        }

        // 3. Rejects symlinks (intermediate and leaf) without escaping.
        let outside = tempfile::Builder::new()
            .prefix("sfs-dir-out-")
            .tempdir_in("/tmp")
            .expect("outside tempdir");
        symlink(outside.path(), root.join("sym_parent")).expect("symlink parent");
        let sym_mk = ensure_confined_dir_all(root, Path::new("sym_parent/sub"))
            .expect_err("symlink parent must fail ensure_confined_dir_all");
        assert!(
            matches!(
                sym_mk.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ),
            "unexpected errno: {sym_mk:?}"
        );
        assert!(!outside.path().join("sub").exists());

        symlink(outside.path(), root.join("dwo/sym_leaf")).expect("symlink leaf");
        let sym_leaf_mk = ensure_confined_dir_all(root, Path::new("dwo/sym_leaf"))
            .expect_err("symlink leaf must fail ensure_confined_dir_all");
        assert!(
            matches!(
                sym_leaf_mk.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ),
            "unexpected errno: {sym_leaf_mk:?}"
        );
        let sym_leaf_rm = remove_empty_confined_dir(root, Path::new("dwo/sym_leaf"))
            .expect_err("symlink leaf must fail remove_empty_confined_dir");
        assert!(
            matches!(
                sym_leaf_rm.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ),
            "unexpected errno: {sym_leaf_rm:?}"
        );

        // 4. Rejects regular file leaf in both helpers.
        std::fs::write(root.join("dwo/regular.txt"), b"hello").unwrap();
        let file_mk = ensure_confined_dir_all(root, Path::new("dwo/regular.txt"))
            .expect_err("regular file leaf must fail ensure_confined_dir_all");
        assert_eq!(file_mk.raw_os_error(), Some(libc::ENOTDIR));
        let file_rm = remove_empty_confined_dir(root, Path::new("dwo/regular.txt"))
            .expect_err("regular file leaf must fail remove_empty_confined_dir");
        assert_eq!(file_rm.raw_os_error(), Some(libc::ENOTDIR));

        // 5. remove_empty_confined_dir removes empty leaf while leaving non-empty parent intact.
        remove_empty_confined_dir(root, Path::new("dwo/app-123")).expect("remove empty leaf");
        assert!(!root.join("dwo/app-123").exists());
        assert!(root.join("dwo").is_dir());

        // Non-empty parent returns Ok(()) without removing it.
        remove_empty_confined_dir(root, Path::new("dwo")).expect("non-empty dir returns Ok(())");
        assert!(root.join("dwo").is_dir());
        assert!(root.join("dwo/regular.txt").is_file());

        // 6. Missing parent or missing leaf returns Ok(()).
        remove_empty_confined_dir(root, Path::new("missing/nested/leaf"))
            .expect("missing parent returns Ok(())");
        remove_empty_confined_dir(root, Path::new("dwo/does_not_exist"))
            .expect("missing leaf returns Ok(())");

        // 7. Once parent is emptied, remove_empty_confined_dir removes it too.
        std::fs::remove_file(root.join("dwo/sym_leaf")).unwrap();
        std::fs::remove_file(root.join("dwo/regular.txt")).unwrap();
        remove_empty_confined_dir(root, Path::new("dwo")).expect("remove now-empty parent");
        assert!(!root.join("dwo").exists());
    }
}
