//! The root helper's logic: refuse everything except "mount this user's vault at this user's
//! mount point" (and take down its own mounts), asked by the daemon and nobody else (M-21,
//! M-20's neighbour, T-62).
//!
//! The order of checks is the order of cost and of trust: who asks (the kernel's record of the
//! peer at connect, a pidfd of that process, and optionally its executable), then what is asked
//! (a bounded frame, exactly a request), then the user's vault folder (owned by the daemon's
//! user, mode `0700`, a real directory), then the mount point (opened through no link, owned by
//! the user, writable by nobody else), and only then the mount. The helper holds no state: an
//! unmount finds the mount in the system's own table.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use crypthix_api::fds;
use crypthix_hardening::peer;

use crate::helper_proto::{MAX_REPLY, MAX_REQUEST, Operation, Request, Status};
use crate::mountpoint::open_mountpoint;
use crate::mounts::{MountOps, UnmountError};

/// What the helper is told when it starts.
#[derive(Clone, Debug)]
pub struct HelperConfig {
    /// The folder that holds every user's folder of vaults (`/var/lib/crypthix`).
    pub store_root: PathBuf,
    /// The user that owns the store: its folders are the ones a user's vault may live in.
    pub store_uid: u32,
    /// The only user whose requests are taken: the daemon's.
    pub daemon_uid: u32,
    /// If given, the executable the daemon must be running.
    pub daemon_exe: Option<PathBuf>,
}

/// Who asked, as the kernel records it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Peer {
    /// The user.
    pub uid: u32,
    /// The process.
    pub pid: u32,
}

/// What the helper answers.
#[derive(Debug)]
pub struct Reply {
    /// The status.
    pub status: Status,
    /// The `/dev/fuse` descriptor of a mount that was made.
    pub device: Option<OwnedFd>,
}

impl Reply {
    const fn refused(status: Status) -> Self {
        Self {
            status,
            device: None,
        }
    }
}

/// Whether the other end of `stream` is the daemon: its user as the kernel recorded it at
/// connect, a pidfd the kernel took then that names the same process, and, if configured, the
/// executable that process runs. A kernel without the pidfd refuses everyone.
///
/// # Errors
///
/// [`Status::NotAllowed`].
pub fn admit(stream: &UnixStream, config: &HelperConfig) -> Result<Peer, Status> {
    let refused = |_| Status::NotAllowed;
    let creds = peer::peer_credentials(stream.as_fd()).map_err(refused)?;
    if creds.uid != config.daemon_uid {
        return Err(Status::NotAllowed);
    }
    let pidfd = peer::peer_pidfd(stream.as_fd()).map_err(refused)?;
    let same = || peer::pidfd_pid(pidfd.as_fd()).is_ok_and(|pid| pid == Some(creds.pid));
    if !same() {
        return Err(Status::NotAllowed);
    }
    if let Some(exe) = &config.daemon_exe {
        let running = std::fs::read_link(format!("/proc/{}/exe", creds.pid)).map_err(refused)?;
        // The process is still the one the connection named after its program was read.
        if running != *exe || !same() {
            return Err(Status::NotAllowed);
        }
    }
    Ok(Peer {
        uid: creds.uid,
        pid: creds.pid,
    })
}

/// The helper: the checks, and the system calls behind a [`MountOps`].
pub struct Helper<M> {
    config: HelperConfig,
    mounts: M,
}

impl<M: MountOps> Helper<M> {
    /// A helper with `config`, acting through `mounts`.
    pub const fn new(config: HelperConfig, mounts: M) -> Self {
        Self { config, mounts }
    }

    /// Whether `user` has a vault folder of the shape the daemon makes: below a store that the
    /// store's owner keeps to itself, a real directory of the store's owner, mode `0700`
    /// (format spec 18). The daemon's own user is no human.
    fn has_vault_folder(&self, user: u32) -> bool {
        let owned = |meta: &std::fs::Metadata| {
            meta.is_dir() && meta.uid() == self.config.store_uid && meta.mode() & 0o7777 == 0o700
        };
        user != self.config.daemon_uid
            && std::fs::symlink_metadata(&self.config.store_root).is_ok_and(|m| owned(&m))
            && std::fs::symlink_metadata(self.config.store_root.join(user.to_string()))
                .is_ok_and(|m| owned(&m))
    }

    /// Answers one request of `peer`.
    pub fn handle(&mut self, peer: &Peer, request: &Request) -> Reply {
        if peer.uid != self.config.daemon_uid {
            return Reply::refused(Status::NotAllowed);
        }
        if !self.has_vault_folder(request.user) {
            return Reply::refused(Status::NoVault);
        }
        match request.operation {
            Operation::Mount => {
                let Ok(point) = open_mountpoint(&request.path, request.user) else {
                    return Reply::refused(Status::BadMountpoint);
                };
                match self.mounts.mount(&point, request.user, request.group) {
                    Ok(device) => Reply {
                        status: Status::Ok,
                        device: Some(device),
                    },
                    Err(_) => Reply::refused(Status::MountFailed),
                }
            }
            Operation::Unmount => match self.mounts.unmount(request.user, &request.path) {
                Ok(()) => Reply::refused(Status::Ok),
                Err(UnmountError::NotMounted) => Reply::refused(Status::NotMounted),
                Err(UnmountError::Failed(_)) => Reply::refused(Status::MountFailed),
            },
        }
    }

    /// Takes one request from `stream` and answers it.
    ///
    /// # Errors
    ///
    /// The connection's error, or a frame over the limit; the caller drops the connection.
    pub fn serve(&mut self, stream: &UnixStream) -> io::Result<()> {
        let reply = match admit(stream, &self.config) {
            // A stranger's bytes are not read.
            Err(status) => Reply::refused(status),
            Ok(peer) => {
                let (body, descriptors) = fds::recv_frame(stream, MAX_REQUEST, 0)
                    .map_err(|_| io::Error::other("a frame the helper does not take"))?;
                debug_assert!(descriptors.is_empty());
                match Request::decode(&body) {
                    Ok(request) => self.handle(&peer, &request),
                    Err(_) => Reply::refused(Status::BadRequest),
                }
            }
        };
        let body = [reply.status.code()];
        debug_assert_eq!(body.len(), MAX_REPLY);
        match &reply.device {
            Some(device) => fds::send_frame(stream, &body, &[device.as_fd()]),
            None => fds::send_frame(stream, &body, &[]),
        }
    }
}

impl std::fmt::Display for UnmountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotMounted => f.write_str("nothing of the helper's is mounted there"),
            Self::Failed(error) => write!(f, "the system refused to unmount: {error}"),
        }
    }
}
