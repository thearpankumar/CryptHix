//! The mount process (A1, M-29, M-56, TB-13): it serves the kernel's file-system protocol and
//! holds no key.
//!
//! The front starts it with `exec` (`crypthixd mount-server --store-root DIR`) before it starts
//! the key holder, so no key exists anywhere when it is made. Its one channel is its standard
//! input, whose other end the key holder holds: the key holder sends it, as the fixed binary
//! messages of [`crypthix_api::internal`], the `/dev/fuse` descriptor of a mount the root helper
//! made together with a socket pair end for that mount, or a status question. For each mount it
//! loads the user's policy, parses every request of the kernel through `crypthix_fs`, decides it
//! with the policy, and asks the key holder over the mount's own channel
//! ([`crypthix_fs::remote`]) for each `stat`, listing, ranged read, link and commit. The bytes of
//! a read arrive in protected memory and are wiped when they are dropped; what a program writes
//! is staged in protected memory too, and the key holder pulls it at the commit.
//!
//! It never makes a key and never asks for one: its key pool is never set up for a key (status
//! shows its key slots at 0). It keeps `CAP_SYS_PTRACE` if the service grants it, which reading
//! a caller's identity from `/proc` needs in Degraded mode (M-20, R-36 (1)), and exits when its
//! channel closes.

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crypthix_api::fds::{recv_frame, send_frame};
use crypthix_api::internal::{HolderReply, HolderRequest, MAX_FRAME};
use crypthix_api::request::{ErrorCode, Field, Request};
use crypthix_fs::fuse::{FuseFs, session};
use crypthix_fs::handlers::{FsConfig, FsCore};
use crypthix_fs::remote::RemoteBackend;

use crate::layout::StoreRoot;
use crate::policy::PolicyDecision;

/// The most bytes of changes one mount holds staged, over all its files.
pub const STAGING_BYTES: u64 = 2 << 30;
/// The largest file written through a mount.
pub const MAX_FILE: u64 = 2 << 30;

fn fail(code: ErrorCode, message: &str) -> HolderReply {
    HolderReply::failure(code, message)
}

fn success(fields: Vec<(String, Field)>) -> HolderReply {
    HolderReply {
        ok: true,
        code: None,
        message: String::new(),
        fields,
    }
}

fn send_reply(stream: &UnixStream, reply: &HolderReply) -> std::io::Result<()> {
    let body = reply
        .encode()
        .or_else(|_| fail(ErrorCode::Internal, "the reply was over a limit").encode())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    send_frame(stream, &body, &[])
}

fn unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// What this process holds: no key, its pool for plaintext buffers only, and no core dump.
fn status() -> HolderReply {
    let memory = crypthix_crypto::secure_mem::status();
    success(vec![
        (
            "mount_key_slots".to_owned(),
            Field::Int(memory.key_slots_used as u64),
        ),
        (
            "mount_core_dumps".to_owned(),
            Field::Bool(
                crypthix_hardening::process::dump_state()
                    .is_ok_and(|d| d.dumpable || d.core_limit != Some(0)),
            ),
        ),
    ])
}

/// The policy of `uid`'s vault: `config/policy.toml` in the vault folder.
fn decision_for(root: &StoreRoot, uid: u32) -> Result<PolicyDecision, String> {
    let layout = |e| format!("the store folder is not usable: {e:?}");
    let user_dir = root.user_dir(uid).map_err(layout)?;
    let (_, vault) = root.the_vault(&user_dir).map_err(layout)?;
    let owner = rustix::process::geteuid().as_raw();
    PolicyDecision::load(&vault.join("config").join("policy.toml"), owner)
}

/// Starts serving a mount: `device` is the kernel's end, `channel` the way to the vault.
fn serve(root: &StoreRoot, uid: u32, gid: u32, device: OwnedFd, channel: OwnedFd) -> HolderReply {
    let decision = match decision_for(root, uid) {
        Ok(decision) => decision,
        Err(why) => return fail(ErrorCode::Refused, &why),
    };
    let core = FsCore::new(
        RemoteBackend::new(UnixStream::from(channel)),
        decision,
        FsConfig {
            owner_uid: uid,
            owner_gid: gid,
            block: crypthix_fs::staging::BLOCK,
            staging_bytes: STAGING_BYTES,
            max_file: MAX_FILE,
            clock: unix_nanos,
        },
    );
    let Ok(kernel_session) = session(FuseFs::new(core), device) else {
        return fail(ErrorCode::Failed, "the kernel did not start the mount");
    };
    let started = std::thread::Builder::new()
        .name("fuse".to_owned())
        .spawn(move || {
            // When it ends the mount's channel closes, which the key holder sees.
            let _ = kernel_session.run();
        });
    match started {
        Ok(_) => success(Vec::new()),
        Err(_) => fail(
            ErrorCode::Failed,
            "cannot start the thread that serves the mount",
        ),
    }
}

/// The mount process's main. Its channel to the key holder is its standard input; it returns
/// when that closes, and every mount it serves ends with it.
///
/// # Errors
///
/// The reason it could not start, also sent on the channel, or a message that is not an order
/// of the key holder's.
pub fn run(store_root: PathBuf) -> Result<(), String> {
    let control = UnixStream::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("no channel: {}", e.kind()))?,
    );
    let started = crypthix_hardening::process::harden();
    let ready = match &started {
        Ok(()) => success(Vec::new()),
        Err(reason) => fail(ErrorCode::Startup, reason),
    };
    send_reply(&control, &ready).map_err(|e| format!("channel: {}", e.kind()))?;
    started?;
    let root = StoreRoot::new(store_root, rustix::process::geteuid().as_raw());
    loop {
        let Ok((body, mut fds)) = recv_frame(&control, MAX_FRAME, 2) else {
            // The key holder is gone: leave, and every mount with this process.
            return Ok(());
        };
        let reply = match HolderRequest::decode(&body) {
            Ok(HolderRequest {
                request: Request::Status,
                ..
            }) if fds.is_empty() => status(),
            Ok(HolderRequest {
                uid,
                gid,
                request: Request::Mount { .. },
            }) if fds.len() == 2 => {
                let (Some(channel), Some(device)) = (fds.pop(), fds.pop()) else {
                    return Err("a mount order without its descriptors".to_owned());
                };
                serve(&root, uid, gid, device, channel)
            }
            _ => return Err("the key holder sent a message that is not an order".to_owned()),
        };
        send_reply(&control, &reply).map_err(|e| format!("channel: {}", e.kind()))?;
    }
}
