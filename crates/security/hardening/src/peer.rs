//! Who is on the other end of a connected Unix socket (T-10, M-15).
//!
//! The kernel records the peer's user and group at `connect` and a handle to the peer process
//! itself (a pidfd, `SO_PEERPIDFD`, Linux 6.5). A pidfd names one process for good, so unlike a
//! process ID it cannot come to name another process after the peer exits. Both are read here
//! and nothing is guessed: any step that fails is an error, and the caller refuses the peer.

#![expect(unsafe_code, reason = "one getsockopt call that rustix does not wrap")]

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// What the kernel recorded of the peer at connect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCredentials {
    /// The peer's process ID (racy by itself: use the pidfd).
    pub pid: u32,
    /// The peer's effective user ID at connect.
    pub uid: u32,
    /// The peer's effective group ID at connect.
    pub gid: u32,
}

/// The peer's credentials.
///
/// # Errors
///
/// The system's error.
pub fn peer_credentials(socket: BorrowedFd<'_>) -> io::Result<PeerCredentials> {
    let creds = rustix::net::sockopt::socket_peercred(socket)?;
    Ok(PeerCredentials {
        pid: creds.pid.as_raw_nonzero().get().unsigned_abs(),
        uid: creds.uid.as_raw(),
        gid: creds.gid.as_raw(),
    })
}

/// A pidfd of the peer process, taken by the kernel at connect.
///
/// # Errors
///
/// The system's error: `ENOPROTOOPT` on a kernel before 6.5, `ESRCH` when the peer is already
/// gone. Never a fallback to a pid-based guess.
pub fn peer_pidfd(socket: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    let mut fd: libc::c_int = -1;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: `fd` and `len` are live, properly sized and aligned for the whole call; the kernel
    // writes one `c_int` at most (`len` bounds it), and `socket` is a valid open descriptor for
    // the call because it is borrowed.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            std::ptr::from_mut(&mut fd).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if fd < 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    // SAFETY: on success the kernel installed a new descriptor that nothing else owns; this
    // takes the only ownership of it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The process ID a pidfd names, `None` once that process has exited and been reaped.
///
/// # Errors
///
/// If the pidfd's `fdinfo` cannot be read or has no `Pid` line.
pub fn pidfd_pid(pidfd: BorrowedFd<'_>) -> io::Result<Option<u32>> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    let line = info
        .lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    let pid: i64 = line
        .trim()
        .parse()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    // The kernel shows -1 for a process that has exited and 0 for one in another pid namespace
    // that this one cannot name; neither is a process this daemon can identify.
    Ok(u32::try_from(pid).ok().filter(|p| *p != 0))
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn credentials_of_a_socket_pair_are_this_process() {
        let (a, _b) = UnixStream::pair().expect("pair");
        let c = peer_credentials(a.as_fd()).expect("creds");
        assert_eq!(c.pid, std::process::id());
        assert_eq!(c.uid, rustix::process::geteuid().as_raw());
        assert_eq!(c.gid, rustix::process::getegid().as_raw());
    }

    #[test]
    fn the_pidfd_of_a_socket_pair_names_this_process() {
        let (a, _b) = UnixStream::pair().expect("pair");
        let fd = peer_pidfd(a.as_fd()).expect("pidfd");
        assert_eq!(
            pidfd_pid(fd.as_fd()).expect("pid"),
            Some(std::process::id())
        );
    }

    #[test]
    fn a_pidfd_of_a_reaped_child_names_nobody() {
        let mut child = std::process::Command::new("true").spawn().expect("spawn");
        let pidfd = rustix::process::pidfd_open(
            rustix::process::Pid::from_raw(i32::try_from(child.id()).expect("pid")).expect("pid"),
            rustix::process::PidfdFlags::empty(),
        )
        .expect("pidfd_open");
        assert_eq!(pidfd_pid(pidfd.as_fd()).expect("pid"), Some(child.id()));
        child.wait().expect("reaped");
        assert_eq!(pidfd_pid(pidfd.as_fd()).expect("pid"), None);
    }

    #[test]
    fn a_descriptor_that_is_not_a_socket_is_an_error_not_a_guess() {
        let file = std::fs::File::open("/dev/null").expect("open");
        assert!(peer_credentials(file.as_fd()).is_err());
        assert!(peer_pidfd(file.as_fd()).is_err());
    }

    #[test]
    fn a_socket_that_is_not_a_unix_stream_has_no_peer_pidfd() {
        let sock = rustix::net::socket(
            rustix::net::AddressFamily::INET,
            rustix::net::SocketType::STREAM,
            None,
        )
        .expect("tcp socket");
        assert!(peer_pidfd(sock.as_fd()).is_err());
    }
}
