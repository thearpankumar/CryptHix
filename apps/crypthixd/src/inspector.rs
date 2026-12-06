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
//! come in [`ASK_WAIT`]. A channel that failed cannot be used again: a request and its answer
//! carry no number, so a late answer would be read as the next one's, which would hand a
//! caller's file to the wrong question. So the decider ends itself (`end_decider`) and the front,
//! which watches it, stops the daemon for the unit to start anew, instead of leaving a daemon
//! that denies every caller until someone restarts it.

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
    null_stderr().map_err(|e| format!("no quiet standard error: {}", e.kind()))?;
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

/// Puts `/dev/null` in place of standard error. The front gives its children the journal's socket
/// there, and the filter lets `sendmsg` through for any descriptor, so a process that kept it could
/// write to the journal, which is a channel to a process that reads it with more rights.
fn null_stderr() -> io::Result<()> {
    let null = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
    rustix::stdio::dup2_stderr(&null)?;
    Ok(())
}

/// The decider's end of the inspector's channel: a [`ProcOpener`].
pub struct InspectorOpener {
    channel: Mutex<Option<UnixStream>>,
    on_failure: Box<dyn Fn() + Send + Sync>,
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
            on_failure: Box::new(|| {}),
        })
    }

    /// Calls `end` once the channel has failed and is closed for good.
    #[must_use]
    pub fn on_failure(mut self, end: impl Fn() + Send + Sync + 'static) -> Self {
        self.on_failure = Box::new(end);
        self
    }
}

/// What the decider does when the inspector's channel fails: it leaves, so that the front sees
/// it gone and stops the daemon. A daemon that stayed would answer every caller with a refusal
/// and say nothing.
fn end_decider() {
    std::process::exit(1);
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
                (self.on_failure)();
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
        .map_err(|e| format!("the inspector's channel: {}", e.kind()))?
        .on_failure(end_decider);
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

    /// Run in a process of its own (below), with a socket for standard error as the front gives it.
    #[test]
    fn the_inspectors_standard_error_is_not_a_socket() {
        use rustix::fs::{FileType, fstat};
        const PROBE: &str = "CRYPTHIX_INSPECTOR_STDERR_PROBE";
        let kind = || FileType::from_raw_mode(fstat(std::io::stderr()).expect("fstat").st_mode);
        if std::env::var_os(PROBE).is_some() {
            assert_eq!(kind(), FileType::Socket, "the probe is started with one");
            null_stderr().expect("replaced");
            assert_eq!(kind(), FileType::CharacterDevice);
            return;
        }
        let (_ours, theirs) = UnixStream::pair().expect("pair");
        let status = std::process::Command::new(std::env::current_exe().expect("own path"))
            .args([
                "--exact",
                "inspector::tests::the_inspectors_standard_error_is_not_a_socket",
                "--test-threads=1",
            ])
            .env(PROBE, "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::from(OwnedFd::from(theirs)))
            .status()
            .expect("starts");
        assert!(status.success(), "{status}");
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
    fn a_channel_that_failed_ends_the_decider_once_and_a_refusal_does_not() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let ended = Arc::new(AtomicUsize::new(0));
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let inspector = std::thread::spawn(move || {
            crypthix_hardening::proc_inspect::serve_with(&theirs, |_| {
                Err(io::Error::from_raw_os_error(13))
            })
        });
        let counted = Arc::clone(&ended);
        let opener = InspectorOpener::new(ours)
            .expect("the channel")
            .on_failure(move || {
                counted.fetch_add(1, Ordering::SeqCst);
            });
        assert!(opener.open(dir().as_fd(), 7, ProcFile::Exe).is_err());
        assert_eq!(ended.load(Ordering::SeqCst), 0, "a refusal is no failure");
        // The inspector's end goes away: the next question finds the channel broken.
        if let Some(channel) = opener.channel.lock().expect("lock").as_ref() {
            channel.shutdown(std::net::Shutdown::Write).expect("shut");
        }
        assert!(opener.open(dir().as_fd(), 7, ProcFile::Exe).is_err());
        assert_eq!(ended.load(Ordering::SeqCst), 1);
        assert!(opener.open(dir().as_fd(), 7, ProcFile::Exe).is_err());
        assert_eq!(
            ended.load(Ordering::SeqCst),
            1,
            "closed for good, ended once"
        );
        let _ = inspector.join();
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
