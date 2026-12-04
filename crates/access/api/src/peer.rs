//! Admitting a caller of the socket (T-10, T-19, M-15).
//!
//! A caller is admitted when the kernel's record of its user at connect is the vault's owner, a
//! pidfd of the peer process was taken by the kernel at connect (so a process ID that is reused
//! later cannot stand in for it) and that pidfd names the process the credentials name. Every
//! step that fails refuses the caller: there is no fallback that serves anyway (fail closed).
//! The check is repeated for every request, since the peer can exit and the descriptor can be
//! passed on.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use crypthix_hardening::peer::{PeerCredentials, peer_credentials, peer_pidfd, pidfd_pid};

/// Why a caller was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The credentials could not be read.
    NoCredentials,
    /// The kernel gave no pidfd for the peer (too old a kernel, or the peer is gone).
    NoPidfd,
    /// The pidfd names another process than the credentials do, or none.
    PidMismatch,
    /// The peer process has exited.
    PeerGone,
    /// The caller is not the vault's owner.
    WrongUser,
}

/// Where the facts about a peer come from. The socket is the one real source; a test gives
/// others to show that every failure refuses.
pub trait PeerSource {
    /// The credentials the kernel recorded at connect.
    ///
    /// # Errors
    ///
    /// Any failure to read them.
    fn credentials(&self) -> std::io::Result<PeerCredentials>;
    /// A pidfd of the peer process.
    ///
    /// # Errors
    ///
    /// Any failure to get it.
    fn pidfd(&self) -> std::io::Result<OwnedFd>;
    /// The process the pidfd names, `None` if it has exited.
    ///
    /// # Errors
    ///
    /// Any failure to read it.
    fn pid_of(&self, pidfd: BorrowedFd<'_>) -> std::io::Result<Option<u32>>;
}

/// The real source: a connected Unix socket.
pub struct SocketSource<'a>(pub &'a UnixStream);

impl PeerSource for SocketSource<'_> {
    fn credentials(&self) -> std::io::Result<PeerCredentials> {
        peer_credentials(self.0.as_fd())
    }
    fn pidfd(&self) -> std::io::Result<OwnedFd> {
        peer_pidfd(self.0.as_fd())
    }
    fn pid_of(&self, pidfd: BorrowedFd<'_>) -> std::io::Result<Option<u32>> {
        pidfd_pid(pidfd)
    }
}

/// An admitted caller.
#[derive(Debug)]
pub struct Peer {
    credentials: PeerCredentials,
    pidfd: OwnedFd,
}

impl Peer {
    /// Admits the caller behind `source` if it is the owner.
    ///
    /// # Errors
    ///
    /// [`Refusal`].
    pub fn admit(source: &dyn PeerSource, owner_uid: u32) -> Result<Self, Refusal> {
        let credentials = source.credentials().map_err(|_| Refusal::NoCredentials)?;
        if credentials.uid != owner_uid {
            return Err(Refusal::WrongUser);
        }
        let pidfd = source.pidfd().map_err(|_| Refusal::NoPidfd)?;
        match source.pid_of(pidfd.as_fd()) {
            Ok(Some(pid)) if pid == credentials.pid => Ok(Self { credentials, pidfd }),
            Ok(None) => Err(Refusal::PeerGone),
            Ok(Some(_)) | Err(_) => Err(Refusal::PidMismatch),
        }
    }

    /// The caller's user.
    #[must_use]
    pub const fn uid(&self) -> u32 {
        self.credentials.uid
    }

    /// The caller's group at connect: the mount lets in only processes of this user and group.
    #[must_use]
    pub const fn gid(&self) -> u32 {
        self.credentials.gid
    }

    /// The caller's process ID at connect (informational: the pidfd is the identity).
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.credentials.pid
    }

    /// The pidfd, for the identity items that come later.
    #[must_use]
    pub fn pidfd(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }

    /// Checks again, for one request: the user is still the owner and the peer process still
    /// exists.
    ///
    /// # Errors
    ///
    /// [`Refusal`].
    pub fn recheck(&self, source: &dyn PeerSource, owner_uid: u32) -> Result<(), Refusal> {
        let credentials = source.credentials().map_err(|_| Refusal::NoCredentials)?;
        if credentials.uid != owner_uid || credentials.uid != self.credentials.uid {
            return Err(Refusal::WrongUser);
        }
        match source.pid_of(self.pidfd.as_fd()) {
            Ok(Some(pid)) if pid == self.credentials.pid => Ok(()),
            Ok(None) => Err(Refusal::PeerGone),
            Ok(Some(_)) | Err(_) => Err(Refusal::PidMismatch),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    struct Fake {
        creds: Option<PeerCredentials>,
        has_pidfd: bool,
        pid: Result<Option<u32>, ()>,
    }

    impl PeerSource for Fake {
        fn credentials(&self) -> io::Result<PeerCredentials> {
            self.creds.ok_or_else(|| io::Error::other("no creds"))
        }
        fn pidfd(&self) -> io::Result<OwnedFd> {
            if self.has_pidfd {
                Ok(OwnedFd::from(
                    std::fs::File::open("/dev/null").expect("open"),
                ))
            } else {
                Err(io::Error::from_raw_os_error(92))
            }
        }
        fn pid_of(&self, _: BorrowedFd<'_>) -> io::Result<Option<u32>> {
            self.pid.map_err(|()| io::Error::other("no fdinfo"))
        }
    }

    const CREDS: PeerCredentials = PeerCredentials {
        pid: 4242,
        uid: 1000,
        gid: 1000,
    };

    fn good() -> Fake {
        Fake {
            creds: Some(CREDS),
            has_pidfd: true,
            pid: Ok(Some(4242)),
        }
    }

    #[test]
    fn the_owner_with_a_matching_pidfd_is_admitted() {
        let peer = Peer::admit(&good(), 1000).expect("admitted");
        assert_eq!((peer.uid(), peer.pid()), (1000, 4242));
        assert!(peer.recheck(&good(), 1000).is_ok());
    }

    #[test]
    fn another_user_is_refused_even_root() {
        assert_eq!(Peer::admit(&good(), 1001).err(), Some(Refusal::WrongUser));
        let root = Fake {
            creds: Some(PeerCredentials { uid: 0, ..CREDS }),
            ..good()
        };
        assert_eq!(Peer::admit(&root, 1000).err(), Some(Refusal::WrongUser));
    }

    #[test]
    fn every_failed_step_refuses() {
        let none = Fake {
            creds: None,
            ..good()
        };
        assert_eq!(Peer::admit(&none, 1000).err(), Some(Refusal::NoCredentials));
        let nofd = Fake {
            has_pidfd: false,
            ..good()
        };
        assert_eq!(Peer::admit(&nofd, 1000).err(), Some(Refusal::NoPidfd));
        let other = Fake {
            pid: Ok(Some(4243)),
            ..good()
        };
        assert_eq!(Peer::admit(&other, 1000).err(), Some(Refusal::PidMismatch));
        let gone = Fake {
            pid: Ok(None),
            ..good()
        };
        assert_eq!(Peer::admit(&gone, 1000).err(), Some(Refusal::PeerGone));
        let unreadable = Fake {
            pid: Err(()),
            ..good()
        };
        assert_eq!(
            Peer::admit(&unreadable, 1000).err(),
            Some(Refusal::PidMismatch)
        );
    }

    #[test]
    fn a_request_after_the_peer_left_or_changed_is_refused() {
        let peer = Peer::admit(&good(), 1000).expect("admitted");
        let gone = Fake {
            pid: Ok(None),
            ..good()
        };
        assert_eq!(peer.recheck(&gone, 1000), Err(Refusal::PeerGone));
        let swapped = Fake {
            creds: Some(PeerCredentials { uid: 1001, ..CREDS }),
            ..good()
        };
        assert_eq!(peer.recheck(&swapped, 1000), Err(Refusal::WrongUser));
        let other = Fake {
            pid: Ok(Some(1)),
            ..good()
        };
        assert_eq!(peer.recheck(&other, 1000), Err(Refusal::PidMismatch));
        let broken = Fake {
            creds: None,
            ..good()
        };
        assert_eq!(peer.recheck(&broken, 1000), Err(Refusal::NoCredentials));
        assert_eq!(peer.recheck(&good(), 1001), Err(Refusal::WrongUser));
    }

    #[test]
    fn a_real_socket_pair_is_admitted_for_its_own_user_only() {
        let (a, _b) = UnixStream::pair().expect("pair");
        let me = rustix::process::geteuid().as_raw();
        let peer = Peer::admit(&SocketSource(&a), me).expect("admitted");
        assert_eq!(peer.pid(), std::process::id());
        assert_eq!(
            Peer::admit(&SocketSource(&a), me.wrapping_add(1)).err(),
            Some(Refusal::WrongUser)
        );
    }
}
