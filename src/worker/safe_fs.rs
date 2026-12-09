use std::fs::File;
use std::io::{self, Read as _, Seek as _};
use std::path::{Component, Path, PathBuf};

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
    use std::ffi::{CString, OsStr};
    use std::fs::File;
    use std::io;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::path::Path;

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
/// (rewinding to 0 first).
pub fn hash_opened_file_streaming(file: &mut File) -> anyhow::Result<(String, u64)> {
    file.seek(io::SeekFrom::Start(0))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total_bytes = 0u64;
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
/// `/__many_rusts__/<subdir>/...`) into a safe relative path beneath `host_root`, returning `None`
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
                "/__many_rusts__/emit",
                &root.join("sub/libfoo.rmeta"),
            ),
            Some(PathBuf::from("sub/libfoo.rmeta"))
        );
        assert_eq!(
            resolve_rel_under_root(
                root,
                "/__many_rusts__/emit",
                Path::new("/__many_rusts__/emit/libfoo.rmeta"),
            ),
            Some(PathBuf::from("libfoo.rmeta"))
        );
        assert_eq!(
            resolve_rel_under_root(
                root,
                "/__many_rusts__/emit",
                Path::new("/__many_rusts__/emit/../src/lib.rs"),
            ),
            None
        );
        assert_eq!(
            resolve_rel_under_root(root, "/__many_rusts__/emit", Path::new("/etc/passwd")),
            None
        );
    }
}
