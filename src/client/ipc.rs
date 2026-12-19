use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions,
};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, LocalFree};
#[cfg(windows)]
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
#[cfg(windows)]
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

#[cfg(unix)]
#[derive(Debug)]
pub struct IpcStream(tokio::net::UnixStream);

#[cfg(windows)]
#[derive(Debug)]
enum IpcStreamInner {
    Server(NamedPipeServer),
    Client(NamedPipeClient),
}

#[cfg(windows)]
#[derive(Debug)]
pub struct IpcStream(IpcStreamInner);

#[cfg(unix)]
#[derive(Debug)]
pub struct IpcReadHalf(tokio::net::unix::OwnedReadHalf);

#[cfg(windows)]
#[derive(Debug)]
pub struct IpcReadHalf(tokio::io::ReadHalf<IpcStream>);

#[cfg(unix)]
#[derive(Debug)]
pub struct IpcWriteHalf(tokio::net::unix::OwnedWriteHalf);

#[cfg(windows)]
#[derive(Debug)]
pub struct IpcWriteHalf(tokio::io::WriteHalf<IpcStream>);

#[cfg(unix)]
#[derive(Debug)]
pub struct IpcListener(tokio::net::UnixListener);

#[cfg(windows)]
#[derive(Debug)]
pub struct IpcListener {
    pipe_name: PathBuf,
    next_server: Option<NamedPipeServer>,
    sddl_wide: Vec<u16>,
}

#[cfg(unix)]
impl From<tokio::net::UnixStream> for IpcStream {
    fn from(s: tokio::net::UnixStream) -> Self {
        Self(s)
    }
}

impl AsyncRead for IpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
        }
        #[cfg(windows)]
        {
            match &mut self.get_mut().0 {
                IpcStreamInner::Server(s) => Pin::new(s).poll_read(cx, buf),
                IpcStreamInner::Client(c) => Pin::new(c).poll_read(cx, buf),
            }
        }
    }
}

impl AsyncWrite for IpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
        }
        #[cfg(windows)]
        {
            match &mut self.get_mut().0 {
                IpcStreamInner::Server(s) => Pin::new(s).poll_write(cx, buf),
                IpcStreamInner::Client(c) => Pin::new(c).poll_write(cx, buf),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.get_mut().0).poll_flush(cx)
        }
        #[cfg(windows)]
        {
            match &mut self.get_mut().0 {
                IpcStreamInner::Server(s) => Pin::new(s).poll_flush(cx),
                IpcStreamInner::Client(c) => Pin::new(c).poll_flush(cx),
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
        }
        #[cfg(windows)]
        {
            match &mut self.get_mut().0 {
                IpcStreamInner::Server(s) => Pin::new(s).poll_shutdown(cx),
                IpcStreamInner::Client(c) => Pin::new(c).poll_shutdown(cx),
            }
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.get_mut().0).poll_write_vectored(cx, bufs)
        }
        #[cfg(windows)]
        {
            match &mut self.get_mut().0 {
                IpcStreamInner::Server(s) => Pin::new(s).poll_write_vectored(cx, bufs),
                IpcStreamInner::Client(c) => Pin::new(c).poll_write_vectored(cx, bufs),
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        #[cfg(unix)]
        {
            self.0.is_write_vectored()
        }
        #[cfg(windows)]
        {
            match &self.0 {
                IpcStreamInner::Server(s) => s.is_write_vectored(),
                IpcStreamInner::Client(c) => c.is_write_vectored(),
            }
        }
    }
}

impl AsyncRead for IpcReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for IpcWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}

impl IpcStream {
    pub fn into_split(self) -> (IpcReadHalf, IpcWriteHalf) {
        #[cfg(unix)]
        {
            let (r, w) = self.0.into_split();
            (IpcReadHalf(r), IpcWriteHalf(w))
        }
        #[cfg(windows)]
        {
            let (r, w) = tokio::io::split(self);
            (IpcReadHalf(r), IpcWriteHalf(w))
        }
    }

    pub async fn connect(addr: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            tokio::net::UnixStream::connect(addr).await.map(Self)
        }
        #[cfg(windows)]
        {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut backoff = std::time::Duration::from_millis(2);
            loop {
                match ClientOptions::new().open(addr) {
                    Ok(client) => return Ok(Self(IpcStreamInner::Client(client))),
                    Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                        let now = tokio::time::Instant::now();
                        if now >= deadline {
                            return Err(err);
                        }
                        let sleep_dur = backoff.min(deadline - now);
                        tokio::time::sleep(sleep_dur).await;
                        backoff = (backoff * 2).min(std::time::Duration::from_millis(50));
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }
}

#[cfg(windows)]
struct OwnedSecurityDescriptor {
    ptr: PSECURITY_DESCRIPTOR,
}

#[cfg(windows)]
impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                LocalFree(self.ptr);
            }
        }
    }
}

#[cfg(windows)]
fn create_pipe_server(
    addr: &Path,
    sddl_wide: &[u16],
    first_pipe_instance: bool,
) -> io::Result<NamedPipeServer> {
    let mut sd_ptr: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `sddl_wide` is NUL-terminated UTF-16 and `sd_ptr` receives an allocated SD freed on Drop.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_ptr,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd_ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    let sd = OwnedSecurityDescriptor { ptr: sd_ptr };
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.ptr,
        bInheritHandle: 0,
    };
    // SAFETY: `sa` and `sd.ptr` remain valid for the synchronous duration of CreateNamedPipeW.
    unsafe {
        ServerOptions::new()
            .pipe_mode(PipeMode::Byte)
            .first_pipe_instance(first_pipe_instance)
            .create_with_security_attributes_raw(addr, (&raw mut sa).cast::<c_void>())
    }
}

impl IpcListener {
    pub fn bind(addr: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            tokio::net::UnixListener::bind(addr).map(Self)
        }
        #[cfg(windows)]
        {
            let sid = crate::platform::current_user_sid_string().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "failed to resolve current Windows user SID for private named pipe DACL",
                )
            })?;
            let sddl = format!("D:P(A;;GA;;;{sid})");
            let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
            let server = create_pipe_server(addr, &sddl_wide, true)?;
            Ok(Self {
                pipe_name: addr.to_path_buf(),
                next_server: Some(server),
                sddl_wide,
            })
        }
    }

    /// Accepts the next client connection.
    ///
    /// On Windows, this awaits `NamedPipeServer::connect(&self)` without taking
    /// `self.next_server` first, preserving cancel-safety across `tokio::select!`.
    pub async fn accept(&mut self) -> io::Result<IpcStream> {
        #[cfg(unix)]
        {
            self.0.accept().await.map(|(s, _)| IpcStream(s))
        }
        #[cfg(windows)]
        {
            if self.next_server.is_none() {
                self.next_server = Some(create_pipe_server(&self.pipe_name, &self.sddl_wide, false)?);
            }
            if let Err(e) = self
                .next_server
                .as_ref()
                .expect("pipe instance present")
                .connect()
                .await
            {
                let replacement =
                    create_pipe_server(&self.pipe_name, &self.sddl_wide, false).ok();
                drop(self.next_server.take());
                self.next_server = replacement;
                return Err(e);
            }
            let connected = self.next_server.take().expect("pipe instance present");
            let replacement = create_pipe_server(&self.pipe_name, &self.sddl_wide, false)?;
            self.next_server = Some(replacement);
            Ok(IpcStream(IpcStreamInner::Server(connected)))
        }
    }
}

pub fn is_windows_named_pipe_path(path: &Path) -> bool {
    path.to_string_lossy()
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case(r"\\.\pipe\"))
}

pub fn is_not_running_io_err(err: &io::Error) -> bool {
    #[cfg(windows)]
    if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
        return true;
    }
    matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    )
}

pub fn daemon_autostart_lock_path(addr: &Path, fallback_lock_dir: &Path) -> PathBuf {
    if cfg!(windows) || is_windows_named_pipe_path(addr) {
        let normalized = addr.to_string_lossy().to_ascii_lowercase();
        let hex = blake3::hash(normalized.as_bytes()).to_hex();
        fallback_lock_dir.join(format!("daemon-{}.lock", &hex[..16]))
    } else {
        let parent = addr
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut name = addr
            .file_name()
            .filter(|n| !n.is_empty())
            .map(|n| n.to_os_string())
            .unwrap_or_else(|| std::ffi::OsString::from("daemon"));
        name.push(".lock");
        parent.join(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_ipc_endpoint(label: &str) -> (Option<tempfile::TempDir>, PathBuf) {
        #[cfg(windows)]
        {
            let pipe = PathBuf::from(format!(
                r"\\.\pipe\shardc-test-{label}-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4().simple()
            ));
            (None, pipe)
        }
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(format!("{label}.sock"));
            (Some(dir), path)
        }
    }

    #[tokio::test]
    async fn ipc_listener_and_client_roundtrip_split_and_multiple_clients() {
        let (_dir, endpoint) = test_ipc_endpoint("roundtrip");
        let mut listener = IpcListener::bind(&endpoint).unwrap();

        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let stream = listener.accept().await.unwrap();
                let (mut r, mut w) = stream.into_split();
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let n = r.read(&mut buf).await.unwrap();
                    w.write_all(&buf[..n]).await.unwrap();
                    w.flush().await.unwrap();
                });
            }
        });

        for payload in [b"hello-1".as_slice(), b"hello-2".as_slice()] {
            let client = IpcStream::connect(&endpoint).await.unwrap();
            let (mut cr, mut cw) = client.into_split();
            cw.write_all(payload).await.unwrap();
            cw.flush().await.unwrap();
            let mut reply = vec![0u8; payload.len()];
            cr.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, payload);
        }

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn ipc_listener_accept_is_cancel_safe_across_select_timeouts() {
        let (_dir, endpoint) = test_ipc_endpoint("cancel-safe");
        let mut listener = IpcListener::bind(&endpoint).unwrap();

        for _ in 0..3 {
            tokio::select! {
                _ = listener.accept() => panic!("no client connected yet"),
                () = tokio::time::sleep(std::time::Duration::from_millis(10)) => {}
            }
        }

        let ep = endpoint.clone();
        let client_task = tokio::spawn(async move {
            let mut client = IpcStream::connect(&ep).await.unwrap();
            client.write_all(b"ping").await.unwrap();
            client.flush().await.unwrap();
            let mut buf = [0u8; 4];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
        });

        let mut server_stream = listener.accept().await.unwrap();
        let mut buf = [0u8; 4];
        server_stream.read_exact(&mut buf).await.unwrap();
        server_stream.write_all(&buf).await.unwrap();
        server_stream.flush().await.unwrap();

        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn ipc_connect_to_missing_endpoint_reports_not_running() {
        let (_dir, endpoint) = test_ipc_endpoint("missing");
        let err = IpcStream::connect(&endpoint).await.unwrap_err();
        assert!(
            is_not_running_io_err(&err),
            "expected not-running IO error, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn ipc_second_bind_on_active_endpoint_fails() {
        let (_dir, endpoint) = test_ipc_endpoint("double-bind");
        let _listener = IpcListener::bind(&endpoint).unwrap();
        let err = IpcListener::bind(&endpoint).unwrap_err();
        assert!(
            err.kind() == io::ErrorKind::AddrInUse
                || err.kind() == io::ErrorKind::PermissionDenied
                || err.raw_os_error().is_some(),
            "expected second bind failure, got: {err:?}"
        );
    }

    #[test]
    fn daemon_autostart_lock_path_uses_fallback_dir_for_windows_pipe() {
        let fallback = Path::new("/tmp/shardc-locks-fallback");
        let pipe = Path::new(r"\\.\pipe\shardc-user123");
        let pipe_upper = Path::new(r"\\.\PIPE\shardc-user123");
        assert!(is_windows_named_pipe_path(pipe));
        assert!(is_windows_named_pipe_path(pipe_upper));

        let lock = daemon_autostart_lock_path(pipe, fallback);
        assert_eq!(lock.parent(), Some(fallback));
        let fname = lock.file_name().unwrap().to_str().unwrap();
        assert!(fname.starts_with("daemon-"));
        assert!(fname.ends_with(".lock"));
        assert_eq!(
            daemon_autostart_lock_path(Path::new(r"\\.\pipe\shardc-Foo"), fallback),
            daemon_autostart_lock_path(Path::new(r"\\.\PIPE\SHARDC-FOO"), fallback),
        );

        #[cfg(unix)]
        {
            let sock = Path::new("/run/user/1000/shardc/daemon.sock");
            assert_eq!(
                daemon_autostart_lock_path(sock, fallback),
                Path::new("/run/user/1000/shardc/daemon.sock.lock")
            );
            let rel = Path::new("daemon.sock");
            assert_eq!(
                daemon_autostart_lock_path(rel, fallback),
                Path::new("./daemon.sock.lock")
            );
        }
    }
}
