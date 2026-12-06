//! The mount process (A1, M-29, M-56, TB-13): it serves the kernel's file-system protocol and
//! holds no key and no capability.
//!
//! The front starts it with `exec` (`crypthixd mount-server --store-root DIR`) after the decider
//! and before the key holder, so no key exists anywhere when it is made, and after the front
//! dropped `CAP_SYS_PTRACE`, so it starts with none; it drops every capability again itself,
//! makes itself non-dumpable and sets a seccomp filter that takes away `ptrace`,
//! `process_vm_readv`, `process_vm_writev` and `pidfd_getfd`, before it reads a byte. The key
//! holder runs as the same user, is non-dumpable and holds no capability either, so a bug that
//! runs code here cannot reach into it.
//!
//! Its channel is its standard input. The first message on it is the front's, carrying the
//! channel to the decider ([`crate::decider`]); then the front hands the channel's other end to
//! the key holder, which sends, as the fixed binary messages of [`crypthix_api::internal`], the
//! `/dev/fuse` descriptor of a mount the root helper made together with a socket pair end for
//! that mount, or a status question. For each mount it opens a channel to the decider, which
//! loads the user's policy and decides each request (the decider reads the caller's identity
//! from `/proc`; this process never does), parses every request of the kernel through
//! `crypthix_fs`, and asks the key holder over the mount's own channel
//! ([`crypthix_fs::remote`]) for each `stat`, listing, ranged read, link and commit. The bytes of
//! a read arrive in protected memory and are wiped when they are dropped; what a program writes
//! is staged in protected memory too, and the key holder pulls it at the commit.
//!
//! It never makes a key and never asks for one: its key pool is never set up for a key (status
//! shows its key slots at 0 and that it holds no capability). It exits when its channel closes.

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crypthix_api::fds::{recv_frame, send_frame};
use crypthix_api::internal::{HolderReply, HolderRequest, MAX_FRAME};
use crypthix_api::request::{ErrorCode, Field, Request};
use crypthix_fs::fuse::{FuseFs, session};
use crypthix_fs::handlers::{FsConfig, FsCore, GroupCommit};
use crypthix_fs::remote::RemoteBackend;

use crate::decider::AskedDecision;
use crate::mount::{MAX_FILE, STAGING_BYTES};

/// The first message of the front: it carries the channel to the decider.
pub const DECIDER_MARKER: &[u8] = b"d";

/// How the mount groups the commits of the files that were written and closed (R-36 (6)): a
/// file waits at most one second (and the time of the commit) for its root, and the group is
/// committed as soon as it holds 64 MiB of staged blocks or 4,096 closed files, whichever comes
/// first. `fsync`, `fsyncdir` and the unmount commit at
/// once. One second is a tenth or less of the time a root costs (a root took 12 ms with the
/// store on memory and about 100 ms on a disk), so grouping adds at most the cost of a root a
/// second, and a crash loses at most the last second of files that were never `fsync`ed.
pub const GROUP: GroupCommit = GroupCommit {
    window_ns: 1_000_000_000,
    held_bytes: 64 << 20,
    held_files: 4096,
    clock: monotonic_nanos,
};

/// Nanoseconds from the first call, on the clock that never goes back, so a clock set back
/// cannot stretch the window of a group (T-77). The mount process is one process: the start is
/// kept here, in the app, and not in a library.
fn monotonic_nanos() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_nanos()).unwrap_or(u64::MAX)
}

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

/// What this process holds: no key, its pool for plaintext buffers only, no capability and no
/// core dump.
fn status() -> HolderReply {
    let memory = crypthix_crypto::secure_mem::status();
    success(vec![
        (
            "mount_key_slots".to_owned(),
            Field::Int(memory.key_slots_used as u64),
        ),
        (
            "mount_capabilities".to_owned(),
            Field::Bool(crypthix_hardening::process::holds_any_capability().unwrap_or(true)),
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

/// Starts serving a mount: `device` is the kernel's end, `channel` the way to the vault.
fn serve(
    decider: &UnixStream,
    uid: u32,
    gid: u32,
    device: OwnedFd,
    channel: OwnedFd,
) -> HolderReply {
    let decision = match AskedDecision::open(decider, uid) {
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
            group: GROUP,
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
#[expect(
    clippy::needless_pass_by_value,
    reason = "the same signature as the other processes' mains"
)]
pub fn run(store_root: PathBuf, require: crate::sandbox::Require) -> Result<(), String> {
    let control = UnixStream::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("no channel: {}", e.kind()))?,
    );
    // Before any thread: capabilities and the filter are per thread, and inherited by the
    // threads started after.
    let started = crypthix_hardening::process::drop_all_capabilities()
        .and_then(|()| crypthix_hardening::process::harden())
        .and_then(|()| {
            crate::sandbox::settle(crate::sandbox::Role::MountProcess, &store_root, require)
        });
    let ready = match &started {
        Ok(fields) => success(fields.clone()),
        Err(reason) => fail(ErrorCode::Startup, reason),
    };
    send_reply(&control, &ready).map_err(|e| format!("channel: {}", e.kind()))?;
    started?;
    let decider = match recv_frame(&control, MAX_FRAME, 1) {
        Ok((body, mut fds)) if body == DECIDER_MARKER && fds.len() == 1 => {
            UnixStream::from(fds.pop().ok_or("no decider channel")?)
        }
        _ => return Err("the front sent no decider channel".to_owned()),
    };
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
                pid: _,
                start_ticks: _,
                request: Request::Mount { .. },
            }) if fds.len() == 2 => {
                let (Some(channel), Some(device)) = (fds.pop(), fds.pop()) else {
                    return Err("a mount order without its descriptors".to_owned());
                };
                serve(&decider, uid, gid, device, channel)
            }
            _ => return Err("the key holder sent a message that is not an order".to_owned()),
        };
        send_reply(&control, &reply).map_err(|e| format!("channel: {}", e.kind()))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_group_is_what_the_docs_say() {
        // Threat model M-108, R-87 and the benchmark `mount_group_commit` quote these.
        assert_eq!(GROUP.window_ns, 1_000_000_000);
        assert_eq!(GROUP.held_bytes, 64 << 20);
        assert_eq!(GROUP.held_files, 4096);
        assert_eq!(GROUP.held_files, crypthix_fs::handlers::MAX_GROUP_FILES);
    }

    #[test]
    fn the_groups_clock_never_goes_back() {
        let mut last = (GROUP.clock)();
        for _ in 0..1000 {
            let now = (GROUP.clock)();
            assert!(now >= last);
            last = now;
        }
    }
}
