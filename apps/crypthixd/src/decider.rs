//! The decider (A2, M-20, M-29, M-56, TB-13): the one process of the daemon that reads a
//! caller's identity from `/proc`, and it holds no capability.
//!
//! The front starts it with `exec` (`crypthixd decider --store-root DIR`) after the inspector
//! ([`crate::inspector`]) and before any key exists, with no capability: the front dropped the
//! two the unit grants once the inspector was started. What the identity needs of another
//! process's `/proc` entries under the ptrace check, the program file, the environment, the
//! namespaces and the input, the decider's Landlock would refuse it, so its resolvers have the
//! inspector open them and pass the descriptors (the first message of the front carries the
//! channel). The decider never sees the kernel's
//! file-system protocol, a key or a byte of a file. Its one input is its channel to the mount
//! process: for each mount the mount process sends [`Question::Load`] with one end of a socket
//! pair, the decider loads that user's policy ([`PolicyDecision::load_approved`]) and answers that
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

use crypthix_api::admin_channel::{AdminAsk, AdminReply, MAX_ADMIN};
use crypthix_api::fds::{recv_frame, send_frame};
use crypthix_api::internal::HolderReply;
use crypthix_api::request::ErrorCode;
use crypthix_api::vault_channel::{MAX_QUESTION, MAX_REASON, MAX_RULING, Question, Ruling};
use crypthix_fs::decision::{Caller, Decision, Operation, PathClass, Verdict};
use crypthix_policy::prompts::PROMPT_WAIT;

use crate::admin::{Admin, ProcApprovers};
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

/// The first message of the front to the decider, and to the key holder: it carries the end of
/// the channel for prompts and protected policy changes ([`crypthix_api::admin_channel`]).
pub const ADMIN_MARKER: &[u8] = b"a";

/// The policy of `uid`'s vault: `config/policy.toml` in the vault folder, used only if the log
/// names its hash (M-7); a file that does not match is not used and the notice says why.
fn decision_for(root: &StoreRoot, admin: &Admin, uid: u32) -> Result<Arc<PolicyDecision>, String> {
    let layout = |e| format!("the store folder is not usable: {e:?}");
    let user_dir = root.user_dir(uid).map_err(layout)?;
    let (_, vault) = root.the_vault(&user_dir).map_err(layout)?;
    let owner = rustix::process::geteuid().as_raw();
    let file = vault.join("config").join("policy.toml");
    let user = admin.user(uid);
    let decision = Arc::new(PolicyDecision::load_approved(
        &file,
        owner,
        user.approved(),
        Arc::clone(&user.prompts),
    )?);
    let notice = decision.notice();
    if !notice.is_empty() {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "crypthixd: user {uid}: {notice}");
    }
    user.register(Arc::clone(&decision), file);
    Ok(decision)
}

/// Answers the key holder's questions on `stream` until it closes.
///
/// # Errors
///
/// The channel's error, or `InvalidData` for a message that is not a question of this channel.
pub fn serve_admin(stream: &UnixStream, admin: &Admin) -> io::Result<()> {
    loop {
        let Ok((body, _)) = recv_frame(stream, MAX_ADMIN, 0) else {
            return Ok(());
        };
        let ask =
            AdminAsk::decode(&body).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let reply = admin.handle(&ask);
        // A touch of the API is told and not asked: nothing waits for an answer to it.
        if matches!(ask, AdminAsk::GuardApi { .. }) {
            continue;
        }
        let bytes = reply
            .encode()
            .or_else(|_| AdminReply::Refused("the answer was over a limit".to_owned()).encode())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        send_frame(stream, &bytes, &[])?;
    }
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
                wait,
            }) => {
                let caller = Caller { pid, uid, gid };
                let verdict = OPS.get(usize::from(op)).map_or(Verdict::Deny, |op| {
                    if wait {
                        decision.decide_waiting(&caller, &path, *op)
                    } else {
                        decision.decide(&caller, &path, *op)
                    }
                });
                match verdict {
                    Verdict::Allow => Ruling::Allow,
                    Verdict::Ask => Ruling::Ask,
                    _ => Ruling::Deny,
                }
            }
            Ok(Question::Observe {
                pid,
                uid,
                gid,
                blocks,
                high,
                format_changed,
                path,
            }) => {
                decision.observe_content(
                    &Caller { pid, uid, gid },
                    &path,
                    blocks,
                    high,
                    format_changed,
                );
                Ruling::Noted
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
pub fn run(store_root: PathBuf, require: crate::sandbox::Require) -> Result<(), String> {
    let control = UnixStream::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("no channel: {}", e.kind()))?,
    );
    // Its own namespaces, before its sandbox: Landlock refuses to open them afterwards.
    let own = crypthix_policy::identity::own_namespaces()
        .map_err(|e| format!("the caller's identity cannot be read: {e}"))?;
    // The front started it with no capability, and it drops every set again (a service manager
    // or a shell may have left an inheritable one that `pkcheck` would be given): the inspector
    // holds the two that reading a caller's `/proc` takes (R-160).
    let started = crypthix_hardening::process::harden()
        .and_then(|()| crypthix_hardening::process::drop_all_capabilities())
        .and_then(|()| crate::sandbox::settle(crate::sandbox::Role::Decider, &store_root, require));
    let ready = match &started {
        Ok(fields) => HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: fields.clone(),
        },
        Err(reason) => HolderReply::failure(ErrorCode::Startup, reason),
    };
    send_ready(&control, &ready)?;
    started?;
    // The front's first message: the inspector's channel, which every resolver below uses.
    let (marker, mut fds) = recv_frame(&control, MAX_QUESTION, 1)
        .map_err(|_| "no channel to the inspector arrived".to_owned())?;
    let (true, Some(channel)) = (marker == crate::inspector::INSPECTOR_MARKER, fds.pop()) else {
        return Err("the front's first message is not the inspector's channel".to_owned());
    };
    crate::inspector::use_inspector(channel, own)?;
    let root = Arc::new(StoreRoot::new(
        store_root,
        rustix::process::geteuid().as_raw(),
    ));
    let live = Arc::new(AtomicUsize::new(0));
    let admin = Arc::new(Admin::new(Box::new(ProcApprovers::new()?)));
    let mut admin_served = false;
    loop {
        let Ok((body, mut fds)) = recv_frame(&control, MAX_QUESTION, 1) else {
            return Ok(());
        };
        // The front's one message before the channel goes to the mount process: the key
        // holder's channel for prompts and protected changes.
        if body == ADMIN_MARKER {
            let (Some(channel), false) = (fds.pop(), admin_served) else {
                return Err("the front sent an admin channel that cannot be used".to_owned());
            };
            admin_served = true;
            let served = Arc::clone(&admin);
            std::thread::Builder::new()
                .name("admin".to_owned())
                .spawn(move || {
                    let _ = serve_admin(&UnixStream::from(channel), &served);
                })
                .map_err(|e| format!("cannot start the admin thread: {}", e.kind()))?;
            continue;
        }
        let (Ok(Question::Load { owner }), Some(channel)) = (Question::decode(&body), fds.pop())
        else {
            return Err("the mount process sent a message that is not a load".to_owned());
        };
        let ruling = load(&root, &admin, &live, owner, channel);
        send(&control, &ruling, &[]).map_err(|e| format!("channel: {}", e.kind()))?;
    }
}

/// Loads `owner`'s policy and starts answering `channel` with it.
fn load(
    root: &StoreRoot,
    admin: &Admin,
    live: &Arc<AtomicUsize>,
    owner: u32,
    channel: OwnedFd,
) -> Ruling {
    if live.fetch_add(1, Ordering::SeqCst) >= MAX_CHANNELS {
        live.fetch_sub(1, Ordering::SeqCst);
        return Ruling::Refused("the decider serves too many mounts".to_owned());
    }
    let decision = match decision_for(root, admin, owner) {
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
            let _ = answer(&UnixStream::from(channel), &*decision);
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
    wait: Duration,
    poll: Duration,
    // Opens that wait now; see `MAX_WAITING`.
    waiting: AtomicUsize,
}

/// The opens one mount lets wait for an answer at once: one fewer than the threads that read
/// its requests, so a thread is always free for the others (A3). The decider names nothing of
/// the kernel's parser, so the number is written here and `tests/process.rs` holds it to the
/// session's thread count.
pub const MAX_WAITING: usize = 3;

/// How often a held-open request asks again while its prompt is open.
const POLL: Duration = Duration::from_millis(250);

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
            wait: PROMPT_WAIT,
            poll: POLL,
            waiting: AtomicUsize::new(0),
        }
    }

    /// The same decision with another bound on the wait for an answer and another time between
    /// the asks (tests).
    #[must_use]
    pub const fn with_wait(mut self, wait: Duration, poll: Duration) -> Self {
        self.wait = wait;
        self.poll = poll;
        self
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
        self.ask_decider(caller, path, operation, false)
    }

    /// Asks again, holding no lock but this channel's for the length of one question, until the
    /// user has answered or [`PROMPT_WAIT`] is over; the last `Ask` is then a refusal for the
    /// mount (EACCES) and the prompt stays open for the user (A3).
    fn decide_waiting(&self, caller: &Caller, path: &[u8], operation: Operation) -> Verdict {
        // The place this wait takes is given back when it ends, whatever way it ends.
        struct Place<'a>(&'a AtomicUsize);
        impl Drop for Place<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let place = Place(&self.waiting);
        if self.waiting.fetch_add(1, Ordering::SeqCst) >= MAX_WAITING {
            // No thread to spare: this open is answered as a request that cannot wait, with the
            // answers that exist, and opens no prompt.
            drop(place);
            return self.ask_decider(caller, path, operation, false);
        }
        let started = std::time::Instant::now();
        loop {
            let verdict = self.ask_decider(caller, path, operation, true);
            if verdict != Verdict::Ask || started.elapsed() >= self.wait {
                return verdict;
            }
            std::thread::sleep(self.poll);
        }
    }

    /// Works out the entropy of the blocks written and whether the write replaced a known format,
    /// here where the bytes are, and tells the decider the numbers only, and only for a write
    /// that looks encrypted or changes a format: any other write costs no question (A7). A decider
    /// that answers anything but `Noted` closes the channel, as for any question.
    fn format_of(&self, head: &[u8]) -> u8 {
        crypthix_guard::entropy::format_code(head)
    }

    fn observe_write(
        &self,
        caller: &Caller,
        path: &[u8],
        offset: u64,
        data: &[u8],
        old_format: u8,
    ) {
        use crypthix_guard::entropy::{BLOCK, HEAD, magic_changed, summarise};
        let stats = summarise(data);
        let format_changed = offset == 0
            && magic_changed(
                old_format,
                &data[..data.len().min(HEAD)],
                &data[..data.len().min(BLOCK)],
            );
        if stats.high == 0 && !format_changed {
            return;
        }
        let question = Question::Observe {
            pid: caller.pid,
            uid: caller.uid,
            gid: caller.gid,
            blocks: stats.blocks,
            high: stats.high,
            format_changed,
            path: path.to_vec(),
        };
        if !matches!(self.ask(&question), Some(Ruling::Noted)) {
            self.close();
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
    fn ask_decider(
        &self,
        caller: &Caller,
        path: &[u8],
        operation: Operation,
        wait: bool,
    ) -> Verdict {
        let Some(op) = op_code(operation) else {
            return Verdict::Deny;
        };
        let question = Question::Decide {
            pid: caller.pid,
            uid: caller.uid,
            gid: caller.gid,
            op,
            path: path.to_vec(),
            wait,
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

    /// A decider that records what the mount told it about writes.
    type Told = (Vec<u8>, u32, u32, bool);

    struct Seen(Mutex<Vec<Told>>);

    impl Decision for Seen {
        fn decide(&self, _: &Caller, _: &[u8], _: Operation) -> Verdict {
            Verdict::Allow
        }

        fn observe_content(&self, _: &Caller, path: &[u8], blocks: u32, high: u32, format: bool) {
            self.0
                .lock()
                .expect("not poisoned")
                .push((path.to_vec(), blocks, high, format));
        }

        fn class_of(&self, _: &[u8]) -> PathClass {
            PathClass::Ordinary
        }
    }

    #[test]
    fn a_write_that_looks_encrypted_or_changes_the_format_is_told_as_numbers_and_the_rest_is_not() {
        use crypthix_guard::entropy::{FORMAT_TEXT, format_code};
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let seen = Arc::new(Seen(Mutex::new(Vec::new())));
        let shared = Arc::clone(&seen);
        let server = std::thread::spawn(move || answer(&theirs, &*shared));
        let asked = AskedDecision::over(ours);
        let who = Caller {
            pid: 1,
            uid: 2,
            gid: 3,
        };
        // Bytes of high entropy: every value in turn, over two blocks.
        let noise: Vec<u8> = (0..8192_u32)
            .map(|i| u8::try_from((i.wrapping_mul(2_654_435_761) >> 13) & 0xff).unwrap_or(0))
            .collect();
        let text = vec![b'a'; 8192];
        asked.observe_write(&who, b"plain.txt", 0, &text, FORMAT_TEXT);
        asked.observe_write(&who, b"plain.txt", 8192, &noise, 0);
        asked.observe_write(
            &who,
            b"doc.pdf",
            0,
            &noise,
            format_code(b"%PDF-1.7\n%abcdefg"),
        );
        asked.observe_write(&who, b"note.txt", 0, &noise, FORMAT_TEXT);
        drop(asked);
        server.join().expect("joins").expect("served");
        let got = seen.0.lock().expect("not poisoned").clone();
        assert_eq!(
            got,
            [
                (b"plain.txt".to_vec(), 2, 2, false),
                (b"doc.pdf".to_vec(), 2, 2, true),
                (b"note.txt".to_vec(), 2, 2, true),
            ],
            "plain text is not told; noise is, and a known format overwritten by noise is flagged"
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

    /// A decider that answers `Ask` to the first `asks` held-open questions and `Allow` after,
    /// and counts what it was asked.
    struct Slow {
        asks: std::sync::atomic::AtomicUsize,
        waiting: std::sync::atomic::AtomicUsize,
        plain: std::sync::atomic::AtomicUsize,
    }

    impl Decision for Slow {
        fn decide(&self, _: &Caller, _: &[u8], _: Operation) -> Verdict {
            self.plain.fetch_add(1, Ordering::SeqCst);
            Verdict::Ask
        }

        fn decide_waiting(&self, _: &Caller, _: &[u8], _: Operation) -> Verdict {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            if self.asks.load(Ordering::SeqCst) == 0 {
                Verdict::Allow
            } else {
                self.asks.fetch_sub(1, Ordering::SeqCst);
                Verdict::Ask
            }
        }

        fn class_of(&self, _: &[u8]) -> PathClass {
            PathClass::Ordinary
        }
    }

    fn slow(asks: usize) -> Arc<Slow> {
        Arc::new(Slow {
            asks: AtomicUsize::new(asks),
            waiting: AtomicUsize::new(0),
            plain: AtomicUsize::new(0),
        })
    }

    #[test]
    fn a_held_open_request_asks_again_until_the_answer_comes_and_a_plain_one_never_waits() {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let decider = slow(3);
        let shared = Arc::clone(&decider);
        let server = std::thread::spawn(move || answer(&theirs, &*shared));
        let asked =
            AskedDecision::over(ours).with_wait(Duration::from_secs(5), Duration::from_millis(1));
        let who = Caller {
            pid: 1,
            uid: 2,
            gid: 3,
        };
        assert_eq!(asked.decide(&who, b"a", Operation::Read), Verdict::Ask);
        assert_eq!(decider.waiting.load(Ordering::SeqCst), 0);
        assert_eq!(
            asked.decide_waiting(&who, b"a", Operation::Read),
            Verdict::Allow
        );
        assert_eq!(
            decider.waiting.load(Ordering::SeqCst),
            4,
            "three asks, then the answer"
        );
        drop(asked);
        server.join().expect("joins").expect("served");
    }

    #[test]
    fn the_wait_for_an_answer_is_bounded_and_ends_in_ask() {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let decider = slow(usize::MAX);
        let shared = Arc::clone(&decider);
        let server = std::thread::spawn(move || answer(&theirs, &*shared));
        let asked = AskedDecision::over(ours)
            .with_wait(Duration::from_millis(60), Duration::from_millis(5));
        let who = Caller {
            pid: 1,
            uid: 2,
            gid: 3,
        };
        let started = std::time::Instant::now();
        assert_eq!(
            asked.decide_waiting(&who, b"a", Operation::Read),
            Verdict::Ask
        );
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(60), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        drop(asked);
        server.join().expect("joins").expect("served");
    }

    /// The mount reads requests on a few threads: a waiting open holds one, so at most one fewer
    /// than the threads may wait, and the next open is refused at once, never held and never
    /// opening a prompt, so a thread is always free for the rest of the mount's requests (A3).
    #[test]
    fn at_most_one_thread_fewer_than_the_session_has_waits_and_the_next_open_is_refused_at_once() {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let decider = slow(usize::MAX / 2);
        let shared = Arc::clone(&decider);
        let server = std::thread::spawn(move || answer(&theirs, &*shared));
        let asked = Arc::new(
            AskedDecision::over(ours).with_wait(Duration::from_secs(2), Duration::from_millis(5)),
        );
        let who = Caller {
            pid: 1,
            uid: 2,
            gid: 3,
        };
        let waiters: Vec<_> = (0..MAX_WAITING)
            .map(|_| {
                let asked = Arc::clone(&asked);
                std::thread::spawn(move || asked.decide_waiting(&who, b"a", Operation::Read))
            })
            .collect();
        while asked.waiting.load(Ordering::SeqCst) < MAX_WAITING {
            std::thread::sleep(Duration::from_millis(1));
        }
        let before = std::time::Instant::now();
        assert_eq!(
            asked.decide_waiting(&who, b"a", Operation::Read),
            Verdict::Ask
        );
        assert!(before.elapsed() < Duration::from_secs(1), "refused at once");
        for waiter in waiters {
            assert_eq!(waiter.join().expect("joins"), Verdict::Ask);
        }
        assert_eq!(
            asked.waiting.load(Ordering::SeqCst),
            0,
            "every wait is counted out"
        );
        drop(asked);
        let _ = server.join();
    }

    #[test]
    fn the_admin_channel_answers_the_key_holder_and_ends_on_a_message_that_is_not_its_own() {
        struct No;
        impl crate::admin::Approvers for No {
            fn check(&self, _: u32, _: u32) -> Result<crate::admin::Approver, String> {
                Err("no".to_owned())
            }

            fn long_lived(&self, _: u32, _: u64) -> bool {
                false
            }
        }
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let server = std::thread::spawn(move || serve_admin(&theirs, &Admin::new(Box::new(No))));
        let ask = |ask: &AdminAsk| {
            send_frame(&ours, &ask.encode().expect("encodes"), &[]).expect("sent");
            let (body, _) = recv_frame(&ours, MAX_ADMIN, 0).expect("answer");
            AdminReply::decode(&body).expect("decodes")
        };
        assert_eq!(
            ask(&AdminAsk::Expect {
                uid: 1,
                policy: Some([1; 32])
            }),
            AdminReply::Done
        );
        assert_eq!(
            ask(&AdminAsk::Prepare {
                uid: 1,
                id: 1,
                answer: crypthix_api::admin_channel::Answer::Once,
                approver_pid: 5
            }),
            AdminReply::Refused("no".to_owned())
        );
        // A question of the mount channel is not a question of this one.
        let body = Question::Classify(b"a".to_vec()).encode().expect("encodes");
        send_frame(&ours, &body, &[]).expect("sent");
        assert!(server.join().expect("joins").is_err());
    }

    #[test]
    fn a_touch_of_the_api_gets_no_answer_and_the_next_question_gets_its_own() {
        struct No;
        impl crate::admin::Approvers for No {
            fn check(&self, _: u32, _: u32) -> Result<crate::admin::Approver, String> {
                Err("no".to_owned())
            }

            fn long_lived(&self, _: u32, _: u64) -> bool {
                false
            }
        }
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let server = std::thread::spawn(move || serve_admin(&theirs, &Admin::new(Box::new(No))));
        let touch = AdminAsk::GuardApi {
            uid: 1,
            pid: 2,
            start_ticks: 3,
            path: [4; 32],
            touch: crypthix_api::admin_channel::ApiTouch::Put,
        };
        send_frame(&ours, &touch.encode().expect("encodes"), &[]).expect("sent");
        let next = AdminAsk::Expect {
            uid: 1,
            policy: None,
        };
        send_frame(&ours, &next.encode().expect("encodes"), &[]).expect("sent");
        let (body, _) = recv_frame(&ours, MAX_ADMIN, 0).expect("an answer");
        assert_eq!(
            AdminReply::decode(&body).expect("decodes"),
            AdminReply::Done,
            "the first answer is the answer to the second question"
        );
        drop(ours);
        server.join().expect("joins").expect("ends cleanly");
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
