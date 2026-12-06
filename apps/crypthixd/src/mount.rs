//! The mount, as the key holder takes part in it (A1, M-21, M-29, M-56, TB-13).
//!
//! **Which process serves the kernel's requests.** The mount process does, and it holds no key
//! ([`crate::mountproc`]). The key holder never reads `/dev/fuse` and never parses a request of
//! the kernel: it asks the root helper for the mount, passes the descriptor on to the mount
//! process with one end of a socket pair, and answers that mount's channel from the vault with
//! [`crypthix_fs::remote::serve`], whose messages are fixed, bounded and checked
//! ([`crypthix_api::vault_channel`]). A channel speaks for the one vault it was made for.
//!
//! **Who mounts.** The root helper does. The daemon never mounts and holds no capability for it:
//! the key holder asks the helper to mount the caller's vault on the caller's own directory and
//! receives the `/dev/fuse` descriptor. `user_allow_other` is never set.
//!
//! **Policy.** The mount process decides every request of the kernel with the user's policy
//! ([`crate::policy`]); the key holder answers what it is asked about the mounted vault.

use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crypthix_api::fds::{recv_frame, send_frame};
use crypthix_api::internal::{HolderReply, HolderRequest, MAX_FRAME};
use crypthix_api::request::{ErrorCode, Request};
use crypthix_fs::helper_client::{self, ClientError};
use crypthix_fs::helper_proto::Status;
use crypthix_fs::remote::{COMMIT_WAIT, Limits, PULL_WAIT, serve};
use crypthix_fs::vault_backend::{SharedVault, VaultBackend};

/// The most bytes of changes one mount holds staged, over all its files: the mount process
/// stages no more, and the key holder pulls no more in one commit.
pub const STAGING_BYTES: u64 = 2 << 30;
/// The largest file written through a mount, on both sides of the channel.
pub const MAX_FILE: u64 = 2 << 30;
/// What bounds a commit the key holder pulls from the mount process.
pub const LIMITS: Limits = Limits {
    pull_wait: PULL_WAIT,
    commit_wait: COMMIT_WAIT,
    max_file: MAX_FILE,
    max_total: STAGING_BYTES,
};

/// How long the key holder waits for the mount process to answer an order.
pub const MOUNT_WAIT: Duration = Duration::from_secs(10);

/// The key holder's channel to the mount process: one order at a time, each answered within
/// [`MOUNT_WAIT`]. A channel that fails or is late is dropped, so the mount process, which
/// exits when it closes, takes its mounts with it and the daemon stops (it cannot serve a mount
/// without it).
#[derive(Default)]
pub struct Mounter(Mutex<Option<UnixStream>>);

impl Mounter {
    /// Takes the channel the front passed on; `false` when there is one already (the front
    /// starts one mount process).
    pub fn attach(&self, stream: UnixStream) -> bool {
        match self.0.lock() {
            Ok(mut held) if held.is_none() => {
                *held = Some(stream);
                true
            }
            _ => false,
        }
    }

    /// Whether there is a mount process to send orders to.
    pub fn present(&self) -> bool {
        self.0.lock().is_ok_and(|held| held.is_some())
    }

    /// Sends `order` with `fds` and waits for the answer.
    ///
    /// # Errors
    ///
    /// The reply to give the caller when there is no mount process or it did not answer.
    pub fn order(
        &self,
        order: &HolderRequest,
        fds: &[BorrowedFd<'_>],
    ) -> Result<HolderReply, HolderReply> {
        let gone = || fail(ErrorCode::Unavailable, "the mount process is not running");
        let mut held = self.0.lock().map_err(|_| gone())?;
        let stream = held.as_ref().ok_or_else(gone)?;
        let answer = (|| {
            stream.set_read_timeout(Some(MOUNT_WAIT)).ok()?;
            send_frame(stream, &order.encode().ok()?, fds).ok()?;
            let (body, _) = recv_frame(stream, MAX_FRAME, 0).ok()?;
            HolderReply::decode(&body).ok()
        })();
        answer.ok_or_else(|| {
            *held = None;
            gone()
        })
    }
}

/// A vault that is mounted: where, and the thread that answers its channel.
pub struct Mounted {
    /// The mount point the caller named.
    pub path: String,
    pub(crate) server: Option<JoinHandle<()>>,
}

impl Mounted {
    /// Whether the thread that answers the mount's channel has ended: the mount process let go
    /// of it (the kernel closed the connection, an unmount from outside, the mount process's
    /// end), so nothing serves the directory any more.
    pub fn ended(&self) -> bool {
        self.server.as_ref().is_some_and(JoinHandle::is_finished)
    }
}

fn fail(code: ErrorCode, message: &str) -> HolderReply {
    HolderReply::failure(code, message)
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What the helper's refusal means to the caller.
fn refusal(error: &ClientError) -> HolderReply {
    match error {
        ClientError::Refused(Status::BadMountpoint) => fail(
            ErrorCode::Usage,
            "the mount point must be a directory of yours that nobody else can write, with nothing mounted on it, reached through no link",
        ),
        ClientError::Refused(Status::NoVault) => fail(
            ErrorCode::Refused,
            "the helper finds no vault folder for this user",
        ),
        ClientError::Refused(Status::NotMounted) => {
            fail(ErrorCode::Usage, "nothing is mounted there")
        }
        ClientError::Refused(_) | ClientError::Garbled => fail(
            ErrorCode::Failed,
            "the root helper refused or could not mount",
        ),
        // `Io` and any kind a later version adds: the helper could not be reached.
        _ => fail(ErrorCode::Unavailable, "the root helper is not running"),
    }
}

/// Mounts `vault` at `path` for `owner` through the helper, hands the mount to the mount
/// process and answers its channel from the vault.
///
/// # Errors
///
/// The reply to give the caller. A mount the mount process did not take is taken down again.
pub fn start(
    helper: &Path,
    mounter: &Mounter,
    vault: SharedVault,
    owner: (u32, u32),
    path: &str,
) -> Result<Mounted, HolderReply> {
    let ask = || helper_client::request_mount(helper, owner.0, owner.1, path.as_bytes());
    // A helper that was restarted forgot the key holder: this process says who it is again and
    // asks once more. Another key holder being alive keeps the refusal.
    let device = match ask() {
        Err(ClientError::Refused(Status::NotAllowed))
            if crypthix_fs::helper_client::register_holder(helper).is_ok() =>
        {
            ask()
        }
        asked => asked,
    }
    .map_err(|e| refusal(&e))?;
    let server = UnixStream::pair()
        .map_err(|_| fail(ErrorCode::Failed, "no room for the mount's channel"))
        .and_then(|(ours, theirs)| {
            let order = HolderRequest {
                uid: owner.0,
                gid: owner.1,
                pid: 0,
                start_ticks: 0,
                request: Request::Mount {
                    path: path.to_owned(),
                },
            };
            let reply = mounter.order(&order, &[device.as_fd(), theirs.as_fd()])?;
            if !reply.ok {
                return Err(reply);
            }
            std::thread::Builder::new()
                .name("vault-channel".to_owned())
                .spawn(move || {
                    // Its end is noticed through `Mounted::ended`; a broken channel says
                    // nothing the caller could use.
                    let _ = serve(&ours, &VaultBackend::new(vault, unix_seconds), &LIMITS);
                })
                .map_err(|_| fail(ErrorCode::Failed, "cannot start the thread of the mount"))
        });
    // The key holder keeps no copy of the kernel's end: only the mount process reads it.
    drop(device);
    match server {
        Ok(server) => Ok(Mounted {
            path: path.to_owned(),
            server: Some(server),
        }),
        Err(reply) => {
            // Nothing serves the mount: the helper takes it down, as far as it can.
            let _ = helper_client::request_unmount(helper, owner.0, owner.1, path.as_bytes());
            Err(reply)
        }
    }
}

impl Mounted {
    /// Takes the mount down through the helper and waits a moment for the thread of its
    /// channel, which ends when the mount process lets go once the kernel closed the connection;
    /// what was written and not committed is committed first (the file system's last act).
    ///
    /// # Errors
    ///
    /// The reply to give the caller; the mount stays when the helper could not unmount it.
    pub fn stop(&mut self, helper: &Path, owner: (u32, u32)) -> Result<(), HolderReply> {
        match helper_client::request_unmount(helper, owner.0, owner.1, self.path.as_bytes()) {
            // Taken down from outside already: there is nothing left to take down.
            Ok(()) | Err(ClientError::Refused(Status::NotMounted)) => {}
            Err(error) => return Err(refusal(&error)),
        }
        if let Some(server) = self.server.take() {
            // The helper's unmount is lazy: the serving ends once the last program that has a
            // file or a working directory in the mount lets go. Waiting a moment, at most two
            // seconds, lets the usual case end cleanly, and what is still held is left running.
            for _ in 0..200 {
                if server.is_finished() {
                    let _ = server.join();
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        Ok(())
    }
}
