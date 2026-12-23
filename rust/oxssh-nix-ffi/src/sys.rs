//! Thin POSIX file descriptor, socket, pipe, and `poll` helpers.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::error::{Error, Result};

pub type InterruptCheck<'a> = &'a dyn Fn() -> bool;

pub fn no_interrupt() -> bool {
    false
}

fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

pub fn set_cloexec(fd: RawFd) -> Result<()> {
    // SAFETY: `fcntl(F_GETFD/F_SETFD)` on an open fd has no memory-safety hazard.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 {
            return Err(Error::Io(io::Error::last_os_error().to_string()));
        }
        if libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
            return Err(Error::Io(io::Error::last_os_error().to_string()));
        }
    }
    Ok(())
}

pub fn set_nonblocking(fd: RawFd, nonblocking: bool) -> Result<()> {
    // SAFETY: `fcntl(F_GETFL/F_SETFL)` on an open fd has no memory-safety hazard.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(Error::Io(io::Error::last_os_error().to_string()));
        }
        let next = if nonblocking {
            flags | libc::O_NONBLOCK
        } else {
            flags & !libc::O_NONBLOCK
        };
        if libc::fcntl(fd, libc::F_SETFL, next) < 0 {
            return Err(Error::Io(io::Error::last_os_error().to_string()));
        }
    }
    Ok(())
}

pub fn pipe_cloexec() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` points to valid writable storage for two `c_int` values.
    unsafe {
        #[cfg(target_os = "linux")]
        let rc = libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC);
        #[cfg(not(target_os = "linux"))]
        let rc = libc::pipe(fds.as_mut_ptr());
        if rc != 0 {
            return Err(Error::Io(io::Error::last_os_error().to_string()));
        }
        let r = OwnedFd::from_raw_fd(fds[0]);
        let w = OwnedFd::from_raw_fd(fds[1]);
        #[cfg(not(target_os = "linux"))]
        {
            set_cloexec(r.as_raw_fd())?;
            set_cloexec(w.as_raw_fd())?;
        }
        Ok((r, w))
    }
}

pub fn unix_socketpair_cloexec() -> Result<(OwnedFd, OwnedFd)> {
    let mut sv = [-1i32; 2];
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;
    // SAFETY: `sv` points to valid writable storage for two `c_int` values.
    unsafe {
        if libc::socketpair(libc::AF_UNIX, sock_type, 0, sv.as_mut_ptr()) != 0 {
            return Err(Error::Io(io::Error::last_os_error().to_string()));
        }
        let a = OwnedFd::from_raw_fd(sv[0]);
        let b = OwnedFd::from_raw_fd(sv[1]);
        #[cfg(not(target_os = "linux"))]
        {
            set_cloexec(a.as_raw_fd())?;
            set_cloexec(b.as_raw_fd())?;
        }
        Ok((a, b))
    }
}

pub fn validate_unix_stream_fd(fd: RawFd) -> bool {
    if fd < 3 {
        return false;
    }
    // SAFETY: POSIX `fstat`, `getsockopt`, and `getpeername` on candidate fd with valid stack buffers.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd, &mut st) != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return false;
        }
        let mut sock_type: libc::c_int = 0;
        let mut opt_len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut sock_type as *mut libc::c_int).cast(),
            &mut opt_len,
        ) != 0
            || sock_type != libc::SOCK_STREAM
        {
            return false;
        }
        let mut peer: libc::sockaddr_storage = std::mem::zeroed();
        let mut peer_len: libc::socklen_t =
            std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        libc::getpeername(
            fd,
            (&mut peer as *mut libc::sockaddr_storage).cast(),
            &mut peer_len,
        ) == 0
            && i32::from(peer.ss_family) == libc::AF_UNIX
    }
}

pub fn connect_unix_socket(path: &str) -> Result<OwnedFd> {
    if !path.starts_with('/') {
        return Err(Error::InvalidArg(
            "Unix socket path must be absolute".into(),
        ));
    }
    let cpath =
        CString::new(path).map_err(|_| Error::InvalidArg("NUL byte in socket path".into()))?;
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;
    // SAFETY: standard POSIX `socket` + `connect` into zero-initialized `sockaddr_un`.
    unsafe {
        let raw = libc::socket(libc::AF_UNIX, sock_type, 0);
        if raw < 0 {
            return Err(Error::Io(io::Error::last_os_error().to_string()));
        }
        let fd = OwnedFd::from_raw_fd(raw);
        #[cfg(not(target_os = "linux"))]
        set_cloexec(fd.as_raw_fd())?;

        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = cpath.as_bytes_with_nul();
        if bytes.len() > addr.sun_path.len() {
            return Err(Error::InvalidArg("Unix socket path too long".into()));
        }
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr().cast::<libc::c_char>(),
            addr.sun_path.as_mut_ptr(),
            bytes.len(),
        );
        let addr_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
        if libc::connect(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            addr_len,
        ) != 0
        {
            return Err(Error::Io(io::Error::last_os_error().to_string()));
        }
        Ok(fd)
    }
}

pub fn take_raw_fd(raw: RawFd) -> Result<OwnedFd> {
    if raw < 0 {
        return Err(Error::InvalidArg("invalid file descriptor".into()));
    }
    // SAFETY: Caller transfers ownership of an open Unix file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

pub fn shutdown_fd(fd: RawFd, how: libc::c_int) {
    if fd >= 0 {
        // SAFETY: Best-effort POSIX `shutdown` on a socket fd.
        unsafe {
            let _ = libc::shutdown(fd, how);
        }
    }
}

pub fn poll_slice(pfds: &mut [libc::pollfd], timeout_ms: i32) -> Result<usize> {
    // SAFETY: `pfds` is a valid mutable slice of initialized `libc::pollfd`.
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
    if rc < 0 {
        if last_errno() == libc::EINTR {
            return Ok(0);
        }
        return Err(Error::Io(io::Error::last_os_error().to_string()));
    }
    Ok(rc as usize)
}

pub fn poll_two(
    fd0: RawFd,
    events0: i16,
    fd1: Option<(RawFd, i16)>,
    timeout_ms: i32,
) -> Result<(i16, i16)> {
    let mut pfds = [
        libc::pollfd {
            fd: fd0,
            events: events0,
            revents: 0,
        },
        libc::pollfd {
            fd: fd1.map_or(-1, |x| x.0),
            events: fd1.map_or(0, |x| x.1),
            revents: 0,
        },
    ];
    let nfds: libc::nfds_t = if fd1.is_some() { 2 } else { 1 };
    // SAFETY: `pfds` holds `nfds` initialized `pollfd` entries.
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
    if rc < 0 {
        if last_errno() == libc::EINTR {
            return Ok((0, 0));
        }
        return Err(Error::Io(io::Error::last_os_error().to_string()));
    }
    Ok((pfds[0].revents, pfds[1].revents))
}

pub fn has_readable(fd: RawFd) -> bool {
    if fd < 0 {
        return false;
    }
    match poll_two(fd, libc::POLLIN, None, 0) {
        Ok((rev, _)) => (rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0,
        Err(_) => true,
    }
}

pub fn send_all_socket(
    fd: RawFd,
    mut buf: &[u8],
    is_interrupted: InterruptCheck<'_>,
) -> Result<()> {
    if fd < 0 {
        return Err(Error::Io("rich transport socket is closed".into()));
    }
    while !buf.is_empty() {
        if is_interrupted() {
            return Err(Error::Interrupted);
        }
        #[cfg(target_os = "linux")]
        let n = unsafe { libc::send(fd, buf.as_ptr().cast(), buf.len(), libc::MSG_NOSIGNAL) };
        #[cfg(not(target_os = "linux"))]
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                let _ = poll_two(fd, libc::POLLOUT, None, 50)?;
                continue;
            }
            return Err(Error::Io(io::Error::from_raw_os_error(err).to_string()));
        }
        if n == 0 {
            return Err(Error::Eof(
                "OxSSH rich transport socket closed during write".into(),
            ));
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

pub fn recv_exact(fd: RawFd, dst: &mut [u8], is_interrupted: InterruptCheck<'_>) -> Result<()> {
    if fd < 0 {
        return Err(Error::Eof("OxSSH rich transport socket is closed".into()));
    }
    let mut got = 0;
    while got < dst.len() {
        if is_interrupted() {
            return Err(Error::Interrupted);
        }
        let (rev, _) = poll_two(fd, libc::POLLIN, None, 50)?;
        if rev == 0 {
            continue;
        }
        // SAFETY: Writing within `dst[got..]`.
        let n = unsafe { libc::read(fd, dst[got..].as_mut_ptr().cast(), dst.len() - got) };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR || err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                continue;
            }
            return Err(Error::Io(io::Error::from_raw_os_error(err).to_string()));
        }
        if n == 0 {
            return Err(Error::Eof(
                "OxSSH rich transport closed unexpectedly".into(),
            ));
        }
        got += n as usize;
    }
    Ok(())
}

pub fn write_byte_nonblocking(fd: RawFd, byte: u8) {
    if fd < 0 {
        return;
    }
    // SAFETY: Writing 1 byte from a valid stack address to a non-blocking pipe fd.
    unsafe {
        let _ = libc::write(fd, (&byte as *const u8).cast(), 1);
    }
}

pub fn read_nonblocking(fd: RawFd, dst: &mut [u8]) -> Result<Option<usize>> {
    loop {
        // SAFETY: Writing within `dst`.
        let n = unsafe { libc::read(fd, dst.as_mut_ptr().cast(), dst.len()) };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                return Ok(None);
            }
            return Err(Error::Io(io::Error::from_raw_os_error(err).to_string()));
        }
        return Ok(Some(n as usize));
    }
}
