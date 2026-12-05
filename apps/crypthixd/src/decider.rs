//! The decider (A2, M-20, M-29, M-56, TB-13): the one process of the daemon that reads a
//! caller's identity from `/proc`, which needs `CAP_SYS_PTRACE` in Degraded mode.
//!
//! The front starts it first, with `exec` (`crypthixd decider --store-root DIR`), before any key
//! exists, and it keeps the capability the unit grants; the front then drops it, so the mount
//! process and the key holder are started without it. The decider never sees the kernel's
//! file-system protocol, a key or a byte of a file. Its one input is its channel to the mount
//! process: for each mount the mount process sends [`Question::Load`] with one end of a socket
//! pair, the decider loads that user's policy ([`PolicyDecision::load`]) and answers that
//! channel's [`Question::Decide`] and [`Question::Classify`] with fixed, bounded messages
//! ([`crypthix_api::vault_channel`]). It sets the same seccomp filter as the mount process, so
//! it cannot `ptrace` either, and exits when its channel closes.
//!
//! [`AskedDecision`] is the mount process's side: the [`Decision`] the handlers call. A
//! question that is not answered in [`DECIDE_WAIT`], or an answer that is not exactly one of the
//! protocol, closes that mount's channel, and every later request of the mount is refused.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crypthix_api::fds::{recv_frame, send_frame};
use crypthix_api::internal::HolderReply;
use crypthix_api::request::ErrorCode;
use crypthix_api::vault_channel::{MAX_QUESTION, MAX_REASON, MAX_RULING, Question, Ruling};
use crypthix_fs::decision::{Caller, Decision, Operation, PathClass, Verdict};

use crate::layout::StoreRoot;
use crate::policy::PolicyDecision;

/// How long the mount process waits for the decider to answer one question: less than the key
/// holder waits for a mount order, so a decider that does not load a policy fails that mount
/// alone instead of the channel to the mount process.
pub const DECIDE_WAIT: Duration = Duration::from_secs(5);
const _: () = assert!(DECIDE_WAIT.as_secs() < crate::mount::MOUNT_WAIT.as_secs());
/// The most mount channels the decider answers at once: one thread each.
pub const MAX_CHANNELS: usize = 1024;

/// The operations in the order of their codes on the channel.
const OPS: [Operation; 10] = [
    Operation::Lookup,
    Operation::GetAttr,
    Operation::List,
    Operation::Read,
    Operation::Write,
    Operation::Create,
    Operation::Remove,
    Operation::Rename,
    Operation::ReadLink,
    Operation::GetXattr,
];

/// The code of `op`, or `None` for one the channel has no code for (it is refused).
fn op_code(op: Operation) -> Option<u8> {
    OPS.iter()
        .position(|o| *o == op)
        .and_then(|i| u8::try_from(i).ok())
}

/// The policy of `uid`'s vault: `config/policy.toml` in the vault folder.
fn decision_for(root: &StoreRoot, uid: u32) -> Result<PolicyDecision, String> {
    let layout = |e| format!("the store folder is not usable: {e:?}");
    let user_dir = root.user_dir(uid).map_err(layout)?;
    let (_, vault) = root.the_vault(&user_dir).map_err(layout)?;
    let owner = rustix::process::geteuid().as_raw();
    PolicyDecision::load(&vault.join("config").join("policy.toml"), owner)
}

fn send(
    stream: &UnixStream,
    ruling: &Ruling,
    fds: &[std::os::fd::BorrowedFd<'_>],
) -> io::Result<()> {
    let body = ruling
        .encode()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    send_frame(stream, &body, fds)
}

/// Answers one mount's questions on `stream` with `decision` until the channel closes. A
/// message that is not a question of a mount's channel ends it.
///
/// # Errors
///
/// The channel's error, or `InvalidData` for a message that breaks the protocol.
pub fn answer<D: Decision>(stream: &UnixStream, decision: &D) -> io::Result<()> {
    loop {
        let Ok((body, _)) = recv_frame(stream, MAX_QUESTION, 0) else {
            return Ok(());
        };
        let ruling = match Question::decode(&body) {
            Ok(Question::Decide {
                pid,
                uid,
                gid,
                op,
                path,
            }) => {
                let caller = Caller { pid, uid, gid };
                let verdict = OPS
                    .get(usize::from(op))
                    .map_or(Verdict::Deny, |op| decision.decide(&caller, &path, *op));
                match verdict {
                    Verdict::Allow => Ruling::Allow,
                    Verdict::Ask => Ruling::Ask,
                    _ => Ruling::Deny,
                }
            }
            Ok(Question::Classify(path)) => match decision.class_of(&path) {
                PathClass::Ordinary => Ruling::Ordinary,
                _ => Ruling::Secret,
            },
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        send(stream, &ruling, &[])?;
    }
}

/// A reason cut to what a ruling carries, on a character boundary.
fn reason(why: &str) -> String {
    let mut end = why.len().min(MAX_REASON);
    while !why.is_char_boundary(end) {
        end -= 1;
    }
    why[..end].to_owned()
}

fn send_ready(stream: &UnixStream, reply: &HolderReply) -> Result<(), String> {
    let body = reply
        .encode()
        .map_err(|_| "the start reply is over a limit".to_owned())?;
    send_frame(stream, &body, &[]).map_err(|e| format!("channel: {}", e.kind()))
}

/// The decider's main. Its channel to the mount process is its standard input; it returns when
/// that closes.
///
/// # Errors
///
/// The reason it could not start, also sent on the channel, or a message that is not a
/// question of the mount process's.
pub fn run(store_root: PathBuf) -> Result<(), String> {
    let control = UnixStream::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("no channel: {}", e.kind()))?,
    );
    // The capability stays effective for reading /proc; nothing this process starts gets it.
    let started = crypthix_hardening::process::harden()
        .and_then(|()| {
            rustix::thread::clear_ambient_capability_set()
                .map_err(|e| format!("cannot clear the ambient capabilities: {e}"))
        })
        .and_then(|()| crypthix_hardening::seccomp::deny_process_access());
    let ready = match &started {
        Ok(()) => HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: Vec::new(),
        },
        Err(reason) => HolderReply::failure(ErrorCode::Startup, reason),
    };
    send_ready(&control, &ready)?;
    started?;
    let root = Arc::new(StoreRoot::new(
        store_root,
        rustix::process::geteuid().as_raw(),
    ));
    let live = Arc::new(AtomicUsize::new(0));
    loop {
        let Ok((body, mut fds)) = recv_frame(&control, MAX_QUESTION, 1) else {
            return Ok(());
        };
        let (Ok(Question::Load { owner }), Some(channel)) = (Question::decode(&body), fds.pop())
        else {
            return Err("the mount process sent a message that is not a load".to_owned());
        };
        let ruling = load(&root, &live, owner, channel);
        send(&control, &ruling, &[]).map_err(|e| format!("channel: {}", e.kind()))?;
    }
}

/// Loads `owner`'s policy and starts answering `channel` with it.
fn load(root: &StoreRoot, live: &Arc<AtomicUsize>, owner: u32, channel: OwnedFd) -> Ruling {
    if live.fetch_add(1, Ordering::SeqCst) >= MAX_CHANNELS {
        live.fetch_sub(1, Ordering::SeqCst);
        return Ruling::Refused("the decider serves too many mounts".to_owned());
    }
    let decision = match decision_for(root, owner) {
        Ok(decision) => decision,
        Err(why) => {
            live.fetch_sub(1, Ordering::SeqCst);
            return Ruling::Refused(reason(&why));
        }
    };
    let held = Arc::clone(live);
    let started = std::thread::Builder::new()
        .name("decide".to_owned())
        .spawn(move || {
            let _ = answer(&UnixStream::from(channel), &decision);
            held.fetch_sub(1, Ordering::SeqCst);
        });
    if started.is_err() {
        live.fetch_sub(1, Ordering::SeqCst);
        return Ruling::Refused("cannot start the thread that decides the mount".to_owned());
    }
    Ruling::Loaded
}

/// The mount process's [`Decision`]: each question goes to the decider over the mount's own
/// channel. A channel that fails is closed for good, and every later question is refused.
pub struct AskedDecision {
    channel: Mutex<Option<UnixStream>>,
}

impl AskedDecision {
    /// Opens a channel for `owner`'s mount: the decider loads that user's policy for it.
    ///
    /// # Errors
    ///
    /// The decider's reason (a policy file it refused, a vault folder it cannot read), or a
    /// text when it did not answer.
    pub fn open(decider: &UnixStream, owner: u32) -> Result<Self, String> {
        let (ours, theirs) =
            UnixStream::pair().map_err(|e| format!("no room for a channel: {}", e.kind()))?;
        ours.set_read_timeout(Some(DECIDE_WAIT))
            .and_then(|()| decider.set_read_timeout(Some(DECIDE_WAIT)))
            .map_err(|e| format!("{}", e.kind()))?;
        let unanswered = || "the decider did not answer".to_owned();
        let body = Question::Load { owner }
            .encode()
            .map_err(|_| unanswered())?;
        send_frame(decider, &body, &[theirs.as_fd()]).map_err(|_| unanswered())?;
        drop(theirs);
        let (body, _) = recv_frame(decider, MAX_RULING, 0).map_err(|_| unanswered())?;
        match Ruling::decode(&body) {
            Ok(Ruling::Loaded) => Ok(Self::over(ours)),
            Ok(Ruling::Refused(why)) => Err(why),
            _ => Err(unanswered()),
        }
    }

    /// A decision asked over `channel`, whose other end answers with [`answer`].
    #[must_use]
    pub const fn over(channel: UnixStream) -> Self {
        Self {
            channel: Mutex::new(Some(channel)),
        }
    }

    fn ask(&self, question: &Question) -> Option<Ruling> {
        let mut held = self.channel.lock().ok()?;
        let stream = held.as_ref()?;
        let ruling = (|| {
            send_frame(stream, &question.encode().ok()?, &[]).ok()?;
            let (body, _) = recv_frame(stream, MAX_RULING, 0).ok()?;
            Ruling::decode(&body).ok()
        })();
        if ruling.is_none() {
            *held = None;
        }
        ruling
    }
}

impl Decision for AskedDecision {
    fn decide(&self, caller: &Caller, path: &[u8], operation: Operation) -> Verdict {
        let Some(op) = op_code(operation) else {
            return Verdict::Deny;
        };
        let question = Question::Decide {
            pid: caller.pid,
            uid: caller.uid,
            gid: caller.gid,
            op,
            path: path.to_vec(),
        };
        match self.ask(&question) {
            Some(Ruling::Allow) => Verdict::Allow,
            Some(Ruling::Ask) => Verdict::Ask,
            Some(Ruling::Deny) => Verdict::Deny,
            // Anything else breaks the protocol: the channel is closed for good.
            _ => {
                self.close();
                Verdict::Deny
            }
        }
    }

    fn class_of(&self, path: &[u8]) -> PathClass {
        match self.ask(&Question::Classify(path.to_vec())) {
            Some(Ruling::Ordinary) => PathClass::Ordinary,
            Some(Ruling::Secret) => PathClass::Secret,
            _ => {
                self.close();
                PathClass::Secret
            }
        }
    }
}

impl AskedDecision {
    fn close(&self) {
        if let Ok(mut held) = self.channel.lock() {
            *held = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed;

    impl Decision for Fixed {
        fn decide(&self, caller: &Caller, path: &[u8], op: Operation) -> Verdict {
            match (caller.gid, path, op) {
                (7, b"ok", Operation::Read) => Verdict::Allow,
                (7, b"ask", _) => Verdict::Ask,
                _ => Verdict::Deny,
            }
        }

        fn class_of(&self, path: &[u8]) -> PathClass {
            if path == b"plain" {
                PathClass::Ordinary
            } else {
                PathClass::Secret
            }
        }
    }

    #[test]
    fn every_operation_has_a_code_within_the_channel_limit() {
        for (n, op) in OPS.iter().enumerate() {
            assert_eq!(op_code(*op).map(usize::from), Some(n));
        }
        assert_eq!(
            usize::from(crypthix_api::vault_channel::MAX_OP) + 1,
            OPS.len()
        );
    }

    #[test]
    fn a_question_is_decided_on_the_other_side_and_a_broken_channel_refuses_from_then_on() {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let server = std::thread::spawn(move || answer(&theirs, &Fixed));
        let asked = AskedDecision::over(ours);
        let who = |gid| Caller {
            pid: 1,
            uid: 2,
            gid,
        };
        assert_eq!(
            asked.decide(&who(7), b"ok", Operation::Read),
            Verdict::Allow
        );
        assert_eq!(
            asked.decide(&who(7), b"ok", Operation::Write),
            Verdict::Deny
        );
        assert_eq!(asked.decide(&who(8), b"ok", Operation::Read), Verdict::Deny);
        assert_eq!(asked.decide(&who(7), b"ask", Operation::List), Verdict::Ask);
        assert_eq!(asked.class_of(b"plain"), PathClass::Ordinary);
        assert_eq!(asked.class_of(b"x"), PathClass::Secret);
        drop(asked);
        assert!(server.join().expect("joins").is_ok());

        // A decider that answers out of protocol: the mount refuses, then and after.
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let liar = std::thread::spawn(move || {
            let _ = recv_frame(&theirs, MAX_QUESTION, 0).expect("a question");
            send(&theirs, &Ruling::Loaded, &[]).expect("sent");
            theirs
        });
        let asked = AskedDecision::over(ours);
        assert_eq!(asked.decide(&who(7), b"ok", Operation::Read), Verdict::Deny);
        let _theirs = liar.join().expect("joins");
        assert_eq!(asked.decide(&who(7), b"ok", Operation::Read), Verdict::Deny);
        assert_eq!(asked.class_of(b"plain"), PathClass::Secret);
    }

    #[test]
    fn a_load_on_a_mount_channel_ends_it() {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let server = std::thread::spawn(move || answer(&theirs, &Fixed));
        let body = Question::Load { owner: 1 }.encode().expect("encodes");
        send_frame(&ours, &body, &[]).expect("sent");
        assert!(server.join().expect("joins").is_err());
    }

    #[test]
    fn a_reason_is_cut_on_a_character_boundary() {
        let long = "é".repeat(MAX_REASON);
        let cut = reason(&long);
        assert!(cut.len() <= MAX_REASON && cut.chars().all(|c| c == 'é'));
        assert_eq!(reason("short"), "short");
    }
}
