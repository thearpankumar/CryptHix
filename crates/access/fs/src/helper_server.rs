//! The root helper's logic: refuse everything except "mount this user's vault at this user's
//! mount point" (and take down its own mounts), asked by the daemon and nobody else (M-21,
//! M-20's neighbour, T-62).
//!
//! The order of checks is the order of cost and of trust: who asks (the kernel's record of the
//! peer at connect, a pidfd of that process, and optionally its executable), then what is asked
//! (a bounded frame, exactly a request), then the user's vault folder (owned by the daemon's
//! user, mode `0700`, a real directory), then the mount point (opened through no link, owned by
//! the user, writable by nobody else), and only then the mount. The helper holds no state: an
//! unmount finds the mount in the system's own table. A mount or an unmount is taken only from
//! the key holder, which registers itself at its start: the other processes of the daemon may
//! ask what the guard shows and nothing more.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use crypthix_api::fds;
use crypthix_hardening::peer;

use crate::guard_proto::{GuardQueries, Query, encode_record, encode_status};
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

/// The answer to a question about the guard: the status byte and the payload.
fn answer_query(body: &[u8], guard: Option<&mut dyn GuardQueries>) -> Vec<u8> {
    let with = |status: Status, payload: Vec<u8>| [vec![status.code()], payload].concat();
    let Ok(query) = Query::decode(body) else {
        return with(Status::BadRequest, Vec::new());
    };
    let Some(guard) = guard else {
        return match query {
            Query::GuardStatus => with(
                Status::Ok,
                encode_status(false, "the root helper has no BPF guard"),
            ),
            _ => with(Status::NoGuard, Vec::new()),
        };
    };
    match query {
        Query::GuardStatus => {
            let (whole, reason) = guard.guard_status();
            with(Status::Ok, encode_status(whole, &reason))
        }
        Query::ExecRecord { tgid, start_ticks } => match guard.exec_record(tgid, start_ticks) {
            Ok(record) => with(Status::Ok, encode_record(record.as_ref())),
            Err(_) => with(Status::NoGuard, Vec::new()),
        },
        Query::Telemetry => match guard.telemetry() {
            Ok(snapshot) => with(Status::Ok, snapshot.to_bytes()),
            Err(_) => with(Status::NoGuard, Vec::new()),
        },
        // Answered before this, by the helper that knows who is asking.
        Query::RegisterHolder => with(Status::BadRequest, Vec::new()),
    }
}

/// What one connection was.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Served {
    /// A question about the guard: the mount table did not change.
    Query,
    /// A request, a mount or an unmount, or one that was refused: the table may have changed.
    Request,
}

/// The helper: the checks, and the system calls behind a [`MountOps`].
pub struct Helper<M> {
    config: HelperConfig,
    mounts: M,
    /// The key holder, the one process that may ask for a mount or an unmount: its pidfd and
    /// its number, taken from the first process that registers while none is alive. The decider
    /// and the front run as the same user and from the same executable, so neither the user nor
    /// the executable tells them from the key holder, and the decider, which reads every caller's
    /// identity, must not be able to mount anything.
    holder: Option<(OwnedFd, u32)>,
    /// The helper's own start, in clock ticks since boot: only a process that began after it (a
    /// later tick) may register. A helper that restarted under a running daemon therefore takes no key holder
    /// from that daemon's processes (the decider among them), and mounts are refused until the
    /// daemon restarts and its new key holder registers at its start.
    since: Option<u64>,
}

/// When process `pid` started, in clock ticks since boot (`/proc/<pid>/stat`, field 22).
fn start_ticks(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

impl<M: MountOps> Helper<M> {
    /// A helper with `config`, acting through `mounts`.
    pub fn new(config: HelperConfig, mounts: M) -> Self {
        Self {
            config,
            mounts,
            holder: None,
            since: start_ticks(std::process::id()),
        }
    }

    /// The same helper taking a key holder from any process that began after the tick `since`
    /// (clock ticks since boot): for tests that play the key holder from the test's own process,
    /// which began before the helper they build.
    #[must_use]
    #[doc(hidden)]
    pub const fn with_holder_start_after(mut self, since: u64) -> Self {
        self.since = Some(since);
        self
    }

    /// Whether the process `pid` is the registered key holder, and is still the process it was
    /// when it registered (its pidfd names it for good).
    fn is_holder(&self, pid: u32) -> bool {
        self.holder.as_ref().is_some_and(|(pidfd, holder)| {
            *holder == pid && peer::pidfd_pid(pidfd.as_fd()).is_ok_and(|now| now == Some(pid))
        })
    }

    /// Takes `peer` (admitted as the daemon's, `pidfd` taken from its connection) as the key
    /// holder, if none is alive, the pidfd names the process the connection named and that
    /// process began after the helper did. The
    /// registered holder registering again is answered `Ok` and changes nothing.
    pub fn register_holder(&mut self, peer: &Peer, pidfd: OwnedFd) -> Status {
        let names_peer = peer::pidfd_pid(pidfd.as_fd()).is_ok_and(|pid| pid == Some(peer.pid));
        let held_by_another = self
            .holder
            .as_ref()
            .is_some_and(|(_, holder)| *holder != peer.pid && self.is_holder(*holder));
        // Unreadable times refuse: a registration that cannot be dated is not taken.
        let after_start = self
            .since
            .zip(start_ticks(peer.pid))
            .is_some_and(|(since, began)| began > since);
        if peer.uid != self.config.daemon_uid || !names_peer || held_by_another || !after_start {
            return Status::NotAllowed;
        }
        self.holder = Some((pidfd, peer.pid));
        Status::Ok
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

    /// [`serve_with`](Self::serve_with) for a helper with no BPF guard.
    ///
    /// # Errors
    ///
    /// The connection's error, or a frame over the limit; the caller drops the connection.
    pub fn serve(&mut self, stream: &UnixStream) -> io::Result<()> {
        self.serve_with(stream, None).map(|_| ())
    }

    /// Takes one request from `stream` and answers it. A question about the BPF guard is
    /// answered from `guard` (none: the helper has no guard), after the same check of the peer
    /// as a mount; a stranger's bytes are not read.
    ///
    /// # Errors
    ///
    /// The connection's error, or a frame over the limit; the caller drops the connection.
    pub fn serve_with(
        &mut self,
        stream: &UnixStream,
        guard: Option<&mut dyn GuardQueries>,
    ) -> io::Result<Served> {
        let mut mounted: Option<(u32, Vec<u8>)> = None;
        let reply = match admit(stream, &self.config) {
            // A stranger's bytes are not read.
            Err(status) => Reply::refused(status),
            Ok(peer) => {
                let (body, descriptors) = fds::recv_frame(stream, MAX_REQUEST, 0)
                    .map_err(|_| io::Error::other("a frame the helper does not take"))?;
                debug_assert!(descriptors.is_empty());
                if Query::decode(&body) == Ok(Query::RegisterHolder) {
                    let status = peer::peer_pidfd(stream.as_fd())
                        .map_or(Status::NotAllowed, |pidfd| {
                            self.register_holder(&peer, pidfd)
                        });
                    return fds::send_frame(stream, &[status.code()], &[]).map(|()| Served::Query);
                }
                if Query::is_query(&body) {
                    return fds::send_frame(stream, &answer_query(&body, guard), &[])
                        .map(|()| Served::Query);
                }
                match Request::decode(&body) {
                    // Only the key holder asks for a mount (M-21, R-36 (11)).
                    Ok(_) if !self.is_holder(peer.pid) => Reply::refused(Status::NotAllowed),
                    Ok(request) => {
                        let reply = self.handle(&peer, &request);
                        if request.operation == Operation::Mount && reply.device.is_some() {
                            mounted = Some((request.user, request.path));
                        }
                        reply
                    }
                    Err(_) => Reply::refused(Status::BadRequest),
                }
            }
        };
        self.deliver(stream, &reply, mounted)?;
        Ok(Served::Request)
    }

    /// Sends the answer. A mount whose descriptor did not reach the daemon has nothing serving
    /// it: it is taken down at once, so no dead mount is left on the user's directory.
    fn deliver(
        &mut self,
        stream: &UnixStream,
        reply: &Reply,
        mounted: Option<(u32, Vec<u8>)>,
    ) -> io::Result<()> {
        let body = [reply.status.code()];
        debug_assert_eq!(body.len(), MAX_REPLY);
        let sent = match &reply.device {
            Some(device) => fds::send_frame(stream, &body, &[device.as_fd()]),
            None => fds::send_frame(stream, &body, &[]),
        };
        if sent.is_err()
            && let Some((user, path)) = mounted
        {
            let _ = self.mounts.unmount(user, &path);
        }
        sent
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Taken(Arc<Mutex<Vec<Unmounted>>>);

    type Unmounted = (u32, Vec<u8>);

    impl MountOps for Taken {
        fn mount(&mut self, _: &OwnedFd, _: u32, _: u32) -> io::Result<OwnedFd> {
            Err(io::Error::other("not used"))
        }

        fn unmount(&mut self, user: u32, path: &[u8]) -> Result<(), UnmountError> {
            self.0.lock().expect("lock").push((user, path.to_vec()));
            Ok(())
        }
    }

    fn mounted_reply() -> Reply {
        Reply {
            status: Status::Ok,
            device: Some(OwnedFd::from(File::open("/dev/null").expect("open"))),
        }
    }

    fn helper(taken: &Taken) -> Helper<Taken> {
        Helper::new(
            HelperConfig {
                store_root: PathBuf::from("/nonexistent"),
                store_uid: 0,
                daemon_uid: 0,
                daemon_exe: None,
            },
            taken.clone(),
        )
    }

    #[test]
    fn a_mount_whose_descriptor_did_not_arrive_is_taken_down_and_one_that_arrived_is_kept() {
        let taken = Taken::default();
        let (client, server) = UnixStream::pair().expect("pair");
        drop(client);
        let reply = mounted_reply();
        let sent = helper(&taken).deliver(&server, &reply, Some((1000, b"/home/u/v".to_vec())));
        assert!(sent.is_err(), "nobody is there to read it");
        assert_eq!(
            *taken.0.lock().expect("lock"),
            [(1000, b"/home/u/v".to_vec())]
        );
        let taken = Taken::default();
        let (client, server) = UnixStream::pair().expect("pair");
        helper(&taken)
            .deliver(&server, &reply, Some((1000, b"/home/u/v".to_vec())))
            .expect("sent");
        drop(client);
        assert!(taken.0.lock().expect("lock").is_empty());
    }
}
