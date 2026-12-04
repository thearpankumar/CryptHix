//! The mount, as the key holder serves it (A1, M-21, M-29).
//!
//! **Which process serves the kernel's requests.** The key holder does: it is the one process
//! that holds the vault's keys and the plaintext, a request of the kernel needs both at once, and
//! a front that asked the key holder for each read would have to hold the plaintext as well (the
//! kernel's buffers are in whatever process reads `/dev/fuse`) without any key to check it with.
//! What a caller can steer in a request of the kernel is a name, a size or an offset, and every
//! one is checked by `crypthix_fs::request` before anything is allocated or looked up; the
//! bytes themselves are the kernel's own, not a caller's. The residual (T-74: the process that
//! parses the kernel's protocol holds every key of every unlocked user) is in the threat model.
//!
//! **Who mounts.** The root helper does. The daemon never mounts and holds no capability for it:
//! it asks the helper to mount the caller's vault on the caller's own directory, receives the
//! `/dev/fuse` descriptor, and serves it. `user_allow_other` is never set.
//!
//! **Policy.** Every request of the kernel goes through a [`Decision`]. The per-program policy
//! engine is a later item, so the daemon has none: [`NotWired`] gives none, and a mount request is
//! refused with the reason. No implementation that allows everything exists here.

use std::os::fd::OwnedFd;
use std::path::Path;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crypthix_api::internal::HolderReply;
use crypthix_api::request::ErrorCode;
use crypthix_fs::decision::Decision;
use crypthix_fs::fuse::{FuseFs, session};
use crypthix_fs::handlers::{FsConfig, FsCore};
use crypthix_fs::helper_client::{self, ClientError};
use crypthix_fs::helper_proto::Status;
use crypthix_fs::vault_backend::{SharedVault, VaultBackend};

/// Why no vault is mounted by this build.
pub const NOT_WIRED: &str = "the per-program policy engine is not wired into this build, so no vault is mounted: a mount that every program could read would give up the access control the mount exists for";

/// The most bytes of changes one mount holds staged, over all its files.
pub const STAGING_BYTES: u64 = 2 << 30;
/// The largest file written through a mount.
pub const MAX_FILE: u64 = 2 << 30;

/// Where the decisions come from.
pub trait Wiring: Send + Sync {
    /// The decision for the vault of `uid`, or `None` when there is no policy engine.
    fn decision(&self, uid: u32) -> Option<Box<dyn Decision>>;
}

/// No policy engine: nothing is mounted.
#[derive(Clone, Copy, Debug, Default)]
pub struct NotWired;

impl Wiring for NotWired {
    fn decision(&self, _uid: u32) -> Option<Box<dyn Decision>> {
        None
    }
}

/// A vault that is mounted: where, and the thread that serves it.
pub struct Mounted {
    /// The mount point the caller named.
    pub path: String,
    pub(crate) server: Option<JoinHandle<()>>,
}

impl Mounted {
    /// Whether the thread that serves the mount has ended: the kernel closed the connection (an
    /// unmount from outside, a session error), so nothing serves the directory any more.
    pub fn ended(&self) -> bool {
        self.server.as_ref().is_some_and(JoinHandle::is_finished)
    }
}

fn fail(code: ErrorCode, message: &str) -> HolderReply {
    HolderReply::failure(code, message)
}

fn unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

fn unix_seconds() -> u64 {
    unix_nanos() / 1_000_000_000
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

/// Mounts `vault` at `path` for `uid`, through the helper, and starts serving it.
///
/// # Errors
///
/// The reply to give the caller.
pub fn start(
    helper: &Path,
    vault: SharedVault,
    decision: Box<dyn Decision>,
    owner: (u32, u32),
    path: &str,
) -> Result<Mounted, HolderReply> {
    let device: OwnedFd = helper_client::request_mount(helper, owner.0, owner.1, path.as_bytes())
        .map_err(|e| refusal(&e))?;
    let core = FsCore::new(
        VaultBackend::new(vault, unix_seconds),
        decision,
        FsConfig {
            owner_uid: owner.0,
            owner_gid: owner.1,
            block: crypthix_fs::staging::BLOCK,
            staging_bytes: STAGING_BYTES,
            max_file: MAX_FILE,
            clock: unix_nanos,
        },
    );
    let kernel_session = session(FuseFs::new(core), device)
        .map_err(|_| fail(ErrorCode::Failed, "the kernel did not start the mount"))?;
    let server = std::thread::Builder::new()
        .name("fuse".to_owned())
        .spawn(move || {
            // Its end is noticed through `Mounted::ended`; the session's own error says nothing
            // the caller could use.
            let _ = kernel_session.run();
        })
        .map_err(|_| {
            fail(
                ErrorCode::Failed,
                "cannot start the thread that serves the mount",
            )
        })?;
    Ok(Mounted {
        path: path.to_owned(),
        server: Some(server),
    })
}

impl Mounted {
    /// Takes the mount down through the helper and waits a moment for the serving thread, which
    /// ends when the kernel closes the connection; what was written and not committed is
    /// committed first (the file system's last act).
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
            // The helper's unmount is lazy: the serving thread ends once the last program that
            // has a file or a working directory in the mount lets go. Waiting a moment lets the
            // usual case end cleanly, and what is still held is left running, found again by
            // `Mounted::ended` through the table's entry no longer being there.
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
