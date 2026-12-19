use std::fs::{File, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;

#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER,
    ERROR_NOT_SAME_DEVICE, ERROR_TOO_MANY_LINKS, GetLastError, HANDLE, HLOCAL, LocalFree,
    STILL_ACTIVE,
};
#[cfg(windows)]
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
#[cfg(windows)]
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, DETACHED_PROCESS, GetCurrentProcess, GetExitCodeProcess, OpenProcess,
    OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
}

/// For driver/tool PATH lookups (`rustc`, `cc`, etc.):
/// Unix: regular file with `(mode & 0o111) != 0`.
/// Windows: any existing regular file (`.exe`/`.cmd` resolution is refined in W1a-2).
pub fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        std::fs::metadata(path)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        std::fs::metadata(path)
            .map(|m| m.is_file())
            .unwrap_or(false)
    }
}

/// For input-manifest / artifact metadata (`DepFileInfo`, `InputFile`, `tree_bundle`):
/// Unix: `(meta.permissions().mode() & 0o111) != 0`.
/// Windows: `false` (never falsely marks `.rlib`/`.rmeta`/`.rs` as Unix-executable, preserving AC key parity).
pub fn metadata_is_unix_executable(meta: &Metadata) -> bool {
    #[cfg(unix)]
    {
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

/// Sets Unix permission mode bits on `path`. No-op on Windows (keeps CAS blobs writable).
pub fn set_unix_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// Sets Unix permission mode bits on an open `File`. No-op on Windows.
pub fn set_file_unix_mode(file: &File, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        file.set_permissions(std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode);
        Ok(())
    }
}

/// Returns true iff `status` terminated due to a Unix signal (always false on Windows).
pub fn exit_status_signal_killed(status: &ExitStatus) -> bool {
    #[cfg(unix)]
    {
        status.signal().is_some()
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        false
    }
}

/// Converts `ExitStatus` into a process exit code (Unix: code or 128 + signal or 1; Windows: code or 1).
pub fn exit_code_from_status(status: &ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        status
            .code()
            .unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(1))
    }
    #[cfg(not(unix))]
    {
        status.code().unwrap_or(1)
    }
}

/// Reads bytes from `file` at `offset` (Unix: `std::os::unix::fs::FileExt::read_at`;
/// Windows: `std::os::windows::fs::FileExt::seek_read`).
pub fn file_read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::FileExt::seek_read(file, buf, offset)
    }
}

/// Reads exactly `buf.len()` bytes starting at `offset`, retrying `Interrupted` and returning
/// `ErrorKind::UnexpectedEof` on premature `Ok(0)`.
pub fn file_read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match file_read_at(file, buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                offset = offset.checked_add(n as u64).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "file offset overflow")
                })?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Unix: `EXDEV`. Windows: `ERROR_NOT_SAME_DEVICE` (17).
pub fn is_cross_device_link_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EXDEV)
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(ERROR_NOT_SAME_DEVICE as i32)
    }
}

/// Unix: `EXDEV | EMLINK | EPERM | EACCES | EOPNOTSUPP`.
/// Windows: `ERROR_NOT_SAME_DEVICE | ERROR_TOO_MANY_LINKS | ERROR_ACCESS_DENIED` or `ErrorKind::PermissionDenied`.
pub fn is_hardlink_fallback_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::EXDEV | libc::EMLINK | libc::EPERM | libc::EACCES | libc::EOPNOTSUPP)
        )
    }
    #[cfg(windows)]
    {
        matches!(
            err.raw_os_error(),
            Some(code)
                if code == ERROR_NOT_SAME_DEVICE as i32
                    || code == ERROR_TOO_MANY_LINKS as i32
                    || code == ERROR_ACCESS_DENIED as i32
        ) || err.kind() == io::ErrorKind::PermissionDenied
    }
}

/// Acquires an exclusive advisory OS file lock via `file.lock()` (stdlib >= 1.89), retrying `Interrupted`.
pub fn lock_file_exclusive(file: &File) -> io::Result<()> {
    loop {
        match file.lock() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Returns true iff `pid` is definitively no longer alive.
pub fn is_pid_dead(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(pid_t) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if pid_t <= 0 {
            return false;
        }
        // SAFETY: kill(pid, 0) probes process liveness without delivering a signal.
        let rc = unsafe { libc::kill(pid_t, 0) };
        rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }
    #[cfg(windows)]
    {
        // SAFETY: OpenProcess returns either NULL or an owned process handle closed before return.
        unsafe {
            let handle: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return GetLastError() == ERROR_INVALID_PARAMETER;
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut exit_code);
            CloseHandle(handle);
            ok != 0 && exit_code != STILL_ACTIVE as u32
        }
    }
}

/// Configures `cmd` to run detached in its own session without a console window.
pub fn configure_detached_command(cmd: &mut tokio::process::Command) {
    #[cfg(unix)]
    {
        // SAFETY: setsid() is async-signal-safe and detaches the child into a new session.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }
}

/// Queries `(dev, ino, nlink)` for an open `File` (Unix: `MetadataExt`; Windows: `GetFileInformationByHandle`).
pub fn file_identity_from_file(file: &File) -> io::Result<FileIdentity> {
    #[cfg(unix)]
    {
        let meta = file.metadata()?;
        Ok(FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
            nlink: meta.nlink(),
        })
    }
    #[cfg(windows)]
    {
        // SAFETY: `file.as_raw_handle()` is valid for the duration of the call and `info` is stack-allocated.
        unsafe {
            let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            let handle = file.as_raw_handle();
            let ok = GetFileInformationByHandle(handle, &mut info);
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(FileIdentity {
                dev: info.dwVolumeSerialNumber as u64,
                ino: ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64),
                nlink: info.nNumberOfLinks as u64,
            })
        }
    }
}

/// Queries `(dev, ino, nlink)` for `path` (follows symlinks; Unix: `fs::metadata`; Windows: opens file + `file_identity_from_file`).
pub fn file_identity_from_path(path: &Path) -> io::Result<FileIdentity> {
    #[cfg(unix)]
    {
        let meta = std::fs::metadata(path)?;
        Ok(FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
            nlink: meta.nlink(),
        })
    }
    #[cfg(windows)]
    {
        let file = File::open(path)?;
        file_identity_from_file(&file)
    }
}

#[cfg(any(windows, test))]
fn strip_windows_verbatim_str(s: &str) -> Option<String> {
    if let Some(prefix) = s.get(..8)
        && prefix.eq_ignore_ascii_case(r"\\?\UNC\")
    {
        return Some(format!(r"\\{}", &s[8..]));
    }
    s.strip_prefix(r"\\?\").map(str::to_string)
}

/// Strips Windows verbatim `\\?\` (and `\\?\UNC\` -> `\\`) prefixes on Windows; identity on Unix.
pub fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str()
            && let Some(stripped) = strip_windows_verbatim_str(s)
        {
            return PathBuf::from(stripped);
        }
        path
    }
    #[cfg(not(windows))]
    {
        path
    }
}

/// Calls `std::fs::canonicalize(path)` and passes the result through `strip_verbatim_prefix`.
pub fn canonicalize_clean(path: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(path).map(strip_verbatim_prefix)
}

/// Returns current user SID string on Windows (`S-1-5-21-...`, via `OpenProcessToken` +
/// `GetTokenInformation(TokenUser)` + `ConvertSidToStringSidW` + `LocalFree`) or `None`.
#[cfg(windows)]
pub fn current_user_sid_string() -> Option<String> {
    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned Win32 token handle.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMemGuard(*mut u16);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertSidToStringSidW`.
                unsafe {
                    LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    // SAFETY: Win32 token/SID queries with RAII cleanup guards on all return paths.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return None;
        }
        let _token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        let ok = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if ok != 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER || needed == 0 {
            return None;
        }

        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        let mut ret_len: u32 = 0;
        if GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            (words * std::mem::size_of::<u64>()) as u32,
            &mut ret_len,
        ) == 0
        {
            return None;
        }

        let token_user = &*(buf.as_ptr().cast::<TOKEN_USER>());
        let mut wide_ptr: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut wide_ptr) == 0 || wide_ptr.is_null() {
            return None;
        }
        let _wide_guard = LocalMemGuard(wide_ptr);

        let mut len = 0usize;
        while *wide_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(wide_ptr, len);
        Some(String::from_utf16_lossy(slice))
    }
}

/// Returns a short pipe-safe user tag:
/// Unix: `geteuid().to_string()`.
/// Windows: 16-hex BLAKE3 hash of `current_user_sid_string()` (fallback: `%USERNAME%` or `"user"`).
pub fn current_user_tag() -> String {
    #[cfg(unix)]
    {
        // SAFETY: geteuid() is always safe and infallible.
        unsafe { libc::geteuid() }.to_string()
    }
    #[cfg(windows)]
    {
        if let Some(sid) = current_user_sid_string() {
            let hex = blake3::hash(sid.as_bytes()).to_hex();
            return hex[..16].to_string();
        }
        let raw = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
        let sanitized: String = raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(16)
            .collect();
        if sanitized.is_empty() {
            "user".to_string()
        } else {
            sanitized
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn strip_verbatim_prefix_handles_standard_and_unc_paths() {
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\C:\src\main.rs").as_deref(),
            Some(r"C:\src\main.rs")
        );
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\UNC\server\share\file.rs").as_deref(),
            Some(r"\\server\share\file.rs")
        );
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\unc\server\share\file.rs").as_deref(),
            Some(r"\\server\share\file.rs")
        );
        assert_eq!(strip_windows_verbatim_str(r"C:\src\main.rs"), None);
        assert_eq!(strip_windows_verbatim_str(r"\\?\D:\é").as_deref(), Some(r"D:\é"));
        assert_eq!(strip_windows_verbatim_str(r"C:\äää"), None);

        #[cfg(windows)]
        {
            assert_eq!(
                strip_verbatim_prefix(PathBuf::from(r"\\?\C:\src\main.rs")),
                PathBuf::from(r"C:\src\main.rs")
            );
            assert_eq!(
                strip_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share\file.rs")),
                PathBuf::from(r"\\server\share\file.rs")
            );
            assert_eq!(
                strip_verbatim_prefix(PathBuf::from(r"C:\src\main.rs")),
                PathBuf::from(r"C:\src\main.rs")
            );
        }
        #[cfg(not(windows))]
        {
            assert_eq!(
                strip_verbatim_prefix(PathBuf::from("/tmp/example")),
                PathBuf::from("/tmp/example")
            );
        }
    }

    #[test]
    fn file_read_at_and_exact_at_read_offsets_and_handle_eof() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("data.bin");
        {
            let mut f = File::create(&path).unwrap();
            f.write_all(b"0123456789abcdef").unwrap();
        }
        let f = File::open(&path).unwrap();

        let mut small = [0u8; 4];
        let n = file_read_at(&f, &mut small, 6).unwrap();
        assert!(n > 0);
        assert_eq!(&small[..n], &b"6789"[..n]);

        let mut exact = [0u8; 6];
        file_read_exact_at(&f, &mut exact, 10).unwrap();
        assert_eq!(&exact, b"abcdef");

        let mut past_eof = [0u8; 8];
        let err = file_read_exact_at(&f, &mut past_eof, 12).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn file_identity_matches_hardlinked_file_and_reports_nlink() {
        let dir = tempdir().unwrap();
        let a = dir.path().join("a.txt");
        let b = dir.path().join("b.txt");
        std::fs::write(&a, b"hello").unwrap();

        let id_a_1 = file_identity_from_path(&a).unwrap();
        assert_eq!(id_a_1.nlink, 1);

        std::fs::hard_link(&a, &b).unwrap();
        let id_a_2 = file_identity_from_path(&a).unwrap();
        let id_b = file_identity_from_path(&b).unwrap();
        let f_b = File::open(&b).unwrap();
        let id_b_file = file_identity_from_file(&f_b).unwrap();

        assert_eq!(id_a_2.dev, id_b.dev);
        assert_eq!(id_a_2.ino, id_b.ino);
        assert_eq!(id_a_2.nlink, 2);
        assert_eq!(id_b, id_b_file);
    }

    #[test]
    fn lock_file_exclusive_acquires_and_releases_cleanly() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("lockfile");
        let f1 = File::create(&path).unwrap();
        lock_file_exclusive(&f1).unwrap();
        drop(f1);

        let f2 = File::open(&path).unwrap();
        lock_file_exclusive(&f2).unwrap();
    }

    #[test]
    fn is_pid_dead_reports_current_process_alive() {
        let pid = std::process::id();
        assert!(!is_pid_dead(pid));
    }

    #[test]
    fn current_user_tag_is_non_empty_and_pipe_safe() {
        let tag = current_user_tag();
        assert!(!tag.is_empty());
        assert!(
            tag.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
            "unexpected characters in user tag: {tag}"
        );
    }
}
