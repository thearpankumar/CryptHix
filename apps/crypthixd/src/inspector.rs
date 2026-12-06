//! The inspector (R-160): the one process of the daemon that holds `CAP_SYS_PTRACE` and
//! `CAP_DAC_READ_SEARCH`, so that the decider holds none.
//!
//! The decider reads a caller's identity from `/proc` and runs under Landlock (M-75), which
//! refuses the ptrace check from a process in a domain to any process outside it, whatever its
//! capabilities: the program file, the environment, the namespaces and the input of another
//! process cannot be opened from the decider. The front starts this process first, before it
//! drops its own capabilities, with no Landlock and an allowlist of its own
//! ([`crypthix_hardening::seccomp::inspector_program`]); the front then starts the decider and
//! hands it the inspector's only channel, so no other process reaches the inspector. For each
//! request (a process ID and one file of the closed list [`ProcFile`], never a path) it opens
//! that file read-only and sends the descriptor back; it reads nothing, writes nothing and
//! starts nothing.
//!
//! [`InspectorOpener`] is the decider's side: the [`ProcOpener`] its resolvers use, which asks
//! over the channel and closes it for good on an answer that breaks the protocol or does not
//! come in [`ASK_WAIT`].

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crypthix_api::fds::send_frame;
use crypthix_api::internal::HolderReply;
use crypthix_api::request::ErrorCode;
use crypthix_hardening::proc_inspect::{AskError, ProcFile, Request, ask, serve};
use crypthix_policy::identity::{NamespaceIds, ProcOpener, Resolver};

/// The first message of the front to the decider: it carries the inspector's channel.
pub const INSPECTOR_MARKER: &[u8] = b"i";

/// How long the decider waits for one answer of the inspector: a call that opens a file of a
/// process answers at once, so an answer that is not there is a channel that failed.
pub const ASK_WAIT: Duration = Duration::from_secs(2);

/// The inspector's main. Its channel is its standard input; it returns when that closes.
///
/// # Errors
///
/// The reason it could not start, also sent on the channel, or a message that is not a request.
pub fn run(store_root: &std::path::Path, require: crate::sandbox::Require) -> Result<(), String> {
    let control = UnixStream::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("no channel: {}", e.kind()))?,
    );
    // It keeps the two capabilities and passes none on: it starts no process, and the sets that
    // a child would be given are cleared all the same.
    let started = crypthix_hardening::process::harden()
        .and_then(|()| crypthix_hardening::process::drop_inherited_capabilities())
        .and_then(|()| {
            crate::sandbox::settle(crate::sandbox::Role::Inspector, store_root, require)
        });
    let ready = match &started {
        Ok(fields) => HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: fields.clone(),
        },
        Err(reason) => HolderReply::failure(ErrorCode::Startup, reason),
    };
    let body = ready
        .encode()
        .map_err(|_| "the start reply is over a limit".to_owned())?;
    send_frame(&control, &body, &[]).map_err(|e| format!("channel: {}", e.kind()))?;
    started?;
    serve(&control).map_err(|e| format!("the inspector's channel: {}", e.kind()))
}

/// The decider's end of the inspector's channel: a [`ProcOpener`].
pub struct InspectorOpener {
    channel: Mutex<Option<UnixStream>>,
}

impl InspectorOpener {
    /// Asks over `channel`; a question is not waited for longer than [`ASK_WAIT`].
    ///
    /// # Errors
    ///
    /// The system's error when the wait cannot be set.
    pub fn new(channel: UnixStream) -> io::Result<Self> {
        channel.set_read_timeout(Some(ASK_WAIT))?;
        Ok(Self {
            channel: Mutex::new(Some(channel)),
        })
    }
}

impl ProcOpener for InspectorOpener {
    fn open(&self, _dir: BorrowedFd<'_>, pid: u32, file: ProcFile) -> io::Result<OwnedFd> {
        let Ok(mut held) = self.channel.lock() else {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        };
        let Some(channel) = held.as_ref() else {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        };
        match ask(channel, Request { pid, file }) {
            Ok(fd) => Ok(fd),
            Err(AskError::No(error)) => Err(error),
            Err(AskError::Broken(error)) => {
                // A channel that failed once may be out of step: it is closed for good, and
                // every later question is refused, which denies the caller.
                *held = None;
                Err(error)
            }
        }
    }
}

/// The opener every resolver of this process uses, and this process's own namespaces, which it
/// read before its sandbox (a confined process cannot open them).
static OPENER: OnceLock<(Arc<InspectorOpener>, NamespaceIds)> = OnceLock::new();

/// Makes `channel` the opener every resolver of this process uses (the decider, once), with
/// `own` as its namespaces ([`own_namespaces`]).
///
/// # Errors
///
/// A text when the channel cannot be used or one is set already.
pub fn use_inspector(channel: OwnedFd, own: NamespaceIds) -> Result<(), String> {
    let opener = InspectorOpener::new(UnixStream::from(channel))
        .map_err(|e| format!("the inspector's channel: {}", e.kind()))?;
    OPENER
        .set((Arc::new(opener), own))
        .map_err(|_| "the inspector's channel is set already".to_owned())
}

/// A resolver of this process: through the inspector where [`use_inspector`] set one (the
/// decider), by itself otherwise (tests and in-process use).
///
/// # Errors
///
/// A text when this process's own namespaces cannot be read.
pub fn resolver() -> Result<Resolver, String> {
    match OPENER.get() {
        Some((opener, own)) => Ok(Resolver::with_opener(
            Arc::clone(opener) as Arc<dyn ProcOpener>,
            *own,
        )),
        None => Resolver::new().map_err(|e| format!("the caller's identity cannot be read: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn dir() -> std::fs::File {
        std::fs::File::open("/").expect("a folder")
    }

    #[test]
    fn a_refusal_of_the_kernel_is_an_error_and_the_channel_stays() {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let inspector = std::thread::spawn(move || {
            crypthix_hardening::proc_inspect::serve_with(&theirs, |request| {
                if request.file == ProcFile::Exe {
                    Err(io::Error::from_raw_os_error(13))
                } else {
                    Ok(OwnedFd::from(std::fs::File::open("/dev/null")?))
                }
            })
        });
        let opener = InspectorOpener::new(ours).expect("the channel");
        let denied = opener.open(dir().as_fd(), 7, ProcFile::Exe);
        assert_eq!(denied.expect_err("refused").raw_os_error(), Some(13));
        assert!(opener.open(dir().as_fd(), 7, ProcFile::Environ).is_ok());
        drop(opener);
        assert!(inspector.join().expect("ends").is_ok());
    }

    #[test]
    fn an_answer_that_breaks_the_protocol_closes_the_channel_for_good() {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let liar = std::thread::spawn(move || {
            let mut request = [0_u8; 5];
            let _ = rustix::io::read(&theirs, &mut request);
            // `Opened` with no descriptor; then the asker closes its end for good.
            (&theirs).write_all(&[0]).expect("sent");
            assert_eq!(rustix::io::read(&theirs, &mut request), Ok(0));
        });
        let opener = InspectorOpener::new(ours).expect("the channel");
        assert!(opener.open(dir().as_fd(), 7, ProcFile::Exe).is_err());
        // The next question is refused without being asked.
        let second = opener.open(dir().as_fd(), 7, ProcFile::Exe);
        assert_eq!(
            second.expect_err("closed").kind(),
            io::ErrorKind::BrokenPipe
        );
        drop(opener);
        liar.join().expect("ends");
    }

    #[test]
    fn an_inspector_that_does_not_answer_in_time_closes_the_channel() {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let opener = InspectorOpener::new(ours).expect("the channel");
        // Shorten the wait for the test.
        opener
            .channel
            .lock()
            .expect("lock")
            .as_ref()
            .expect("open")
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("timeout");
        assert!(opener.open(dir().as_fd(), 7, ProcFile::Exe).is_err());
        assert!(opener.channel.lock().expect("lock").is_none());
        drop(theirs);
    }
}
