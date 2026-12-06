//! The inspector's protocol and loop: a process that holds `CAP_SYS_PTRACE` and
//! `CAP_DAC_READ_SEARCH` opens the few `/proc` files of another process that the kernel guards
//! with the ptrace check, and passes the descriptor on. The decider needs them and cannot open
//! them itself: Landlock refuses the ptrace check from a process in a domain to any process
//! outside it, whatever the process's capabilities (M-75).
//!
//! The request is fixed: five bytes, a file code and a process ID. The file is one of the closed
//! list [`ProcFile`]; no path travels. The reply is a status byte and, for [`Status::Opened`]
//! only, one descriptor. Nothing is read from the files here: the asker reads, bounded, from the
//! descriptor.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;

use rustix::fs::OFlags;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

/// The exact length of a request.
pub const REQUEST_LEN: usize = 5;

/// The `/proc/<pid>` entries the identity check opens under the ptrace check.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ProcFile {
    /// `exe`: the program file, opened for its place only (`O_PATH`): an open for reading would
    /// call the `open` of its file system, which one that a user serves can hold for as long as
    /// it likes, and the inspector answers one request at a time. The asker opens the file for
    /// reading itself through the descriptor, where a stall waits one request.
    Exe,
    /// `environ`: the environment at the start.
    Environ,
    /// `ns/mnt`.
    NsMnt,
    /// `ns/pid`.
    NsPid,
    /// `ns/user`.
    NsUser,
    /// `fd/0`, opened for its place only (`O_PATH`): the input's kind is read from the
    /// descriptor's link, never its content.
    Fd0,
}

impl ProcFile {
    /// Every file, in the order of their codes.
    pub const ALL: [ProcFile; 6] = [
        ProcFile::Exe,
        ProcFile::Environ,
        ProcFile::NsMnt,
        ProcFile::NsPid,
        ProcFile::NsUser,
        ProcFile::Fd0,
    ];

    /// The code on the wire.
    #[must_use]
    pub fn code(self) -> u8 {
        Self::ALL
            .iter()
            .position(|file| *file == self)
            .and_then(|at| u8::try_from(at).ok())
            .unwrap_or(u8::MAX)
    }

    /// The file of a code, `None` for a code that names none.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.get(usize::from(code)).copied()
    }

    /// The name below `/proc/<pid>/`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            ProcFile::Exe => "exe",
            ProcFile::Environ => "environ",
            ProcFile::NsMnt => "ns/mnt",
            ProcFile::NsPid => "ns/pid",
            ProcFile::NsUser => "ns/user",
            ProcFile::Fd0 => "fd/0",
        }
    }

    /// The only flags the file is ever opened with: read-only, or for its place alone (the program
    /// file and the input).
    #[must_use]
    pub const fn flags(self) -> OFlags {
        match self {
            ProcFile::Exe | ProcFile::Fd0 => OFlags::PATH.union(OFlags::CLOEXEC),
            _ => OFlags::RDONLY.union(OFlags::CLOEXEC),
        }
    }
}

/// What the inspector is asked: the file of one process.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Request {
    /// The process, a number from 1 to `i32::MAX`.
    pub pid: u32,
    /// The file.
    pub file: ProcFile,
}

/// A request that is not exactly one of the protocol.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadRequest;

impl Request {
    /// The wire form: the file's code and the process ID, big-endian.
    #[must_use]
    pub fn encode(self) -> [u8; REQUEST_LEN] {
        let pid = self.pid.to_be_bytes();
        [self.file.code(), pid[0], pid[1], pid[2], pid[3]]
    }

    /// Reads exactly one request: five bytes, a known file and a process ID that can be one.
    ///
    /// # Errors
    ///
    /// [`BadRequest`] for any other length, an unknown code, or a process ID of 0 or above
    /// `i32::MAX`.
    pub fn decode(bytes: &[u8]) -> Result<Self, BadRequest> {
        let &[code, a, b, c, d] = bytes else {
            return Err(BadRequest);
        };
        let file = ProcFile::from_code(code).ok_or(BadRequest)?;
        let pid = u32::from_be_bytes([a, b, c, d]);
        if pid == 0 || i32::try_from(pid).is_err() {
            return Err(BadRequest);
        }
        Ok(Self { pid, file })
    }
}

/// The reply's status byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    /// A descriptor follows.
    Opened,
    /// The process or the file is not there (any more).
    Gone,
    /// The kernel refused the open.
    Denied,
    /// The open failed for another reason.
    Failed,
    /// The request was not one of the protocol; the channel ends.
    Refused,
}

impl Status {
    const fn code(self) -> u8 {
        match self {
            Status::Opened => 0,
            Status::Gone => 1,
            Status::Denied => 2,
            Status::Failed => 3,
            Status::Refused => 4,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Status::Opened),
            1 => Some(Status::Gone),
            2 => Some(Status::Denied),
            3 => Some(Status::Failed),
            4 => Some(Status::Refused),
            _ => None,
        }
    }

    fn of(error: &io::Error) -> Self {
        match error.raw_os_error() {
            Some(libc::ENOENT | libc::ESRCH) => Status::Gone,
            Some(libc::EACCES | libc::EPERM) => Status::Denied,
            _ => Status::Failed,
        }
    }

    fn into_error(self) -> io::Error {
        match self {
            Status::Gone => io::Error::from_raw_os_error(libc::ENOENT),
            Status::Denied => io::Error::from_raw_os_error(libc::EACCES),
            Status::Failed | Status::Opened | Status::Refused => {
                io::Error::from_raw_os_error(libc::EIO)
            }
        }
    }
}

/// Opens the file of a request itself: `/proc/<pid>/<name>` with the file's own flags, nothing
/// else. The pid is digits only, so the path cannot leave the process's folder.
///
/// The open is the C library's, which passes exactly `O_RDONLY | O_CLOEXEC` (and `O_PATH` for the
/// program file's and the input's place): the inspector's filter allows no other flags, and `rustix` would add
/// `O_LARGEFILE` to them.
///
/// # Errors
///
/// The system's error.
pub fn open_proc(request: Request) -> io::Result<OwnedFd> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = format!("/proc/{}/{}", request.pid, request.file.name());
    let place = if request.file.flags().contains(OFlags::PATH) {
        libc::O_PATH
    } else {
        0
    };
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(place)
        .open(path)
        .map(OwnedFd::from)
}

fn reply(stream: &UnixStream, status: Status, fd: Option<&OwnedFd>) -> io::Result<()> {
    let bytes = [status.code()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = fd.map(|fd| [fd.as_fd()]);
    if let Some(fds) = &fds {
        control.push(SendAncillaryMessage::ScmRights(fds));
    }
    let sent = sendmsg(
        stream,
        &[IoSlice::new(&bytes)],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    if sent == bytes.len() {
        Ok(())
    } else {
        Err(io::ErrorKind::WriteZero.into())
    }
}

/// Answers the requests on `stream` until it closes, opening each file with `open`. A message
/// that is not exactly one request (another length, an unknown file, a descriptor attached)
/// gets [`Status::Refused`] and ends the channel with `InvalidData`.
///
/// # Errors
///
/// The channel's error, or `InvalidData` for a message that breaks the protocol.
pub fn serve_with(
    stream: &UnixStream,
    mut open: impl FnMut(Request) -> io::Result<OwnedFd>,
) -> io::Result<()> {
    loop {
        // One byte of room beyond the request, so that a longer message shows as longer, and
        // room for no descriptor, so that one attached shows as a truncated control message.
        let mut buffer = [0_u8; REQUEST_LEN + 1];
        let mut control = RecvAncillaryBuffer::default();
        let received = loop {
            match recvmsg(
                stream,
                &mut [IoSliceMut::new(&mut buffer)],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            ) {
                Err(rustix::io::Errno::INTR) => {}
                other => break other?,
            }
        };
        if received.bytes == 0 {
            return Ok(());
        }
        let decoded = if received.flags.contains(ReturnFlags::CTRUNC) {
            Err(BadRequest)
        } else {
            Request::decode(&buffer[..received.bytes])
        };
        let Ok(request) = decoded else {
            let _ = reply(stream, Status::Refused, None);
            return Err(io::ErrorKind::InvalidData.into());
        };
        match open(request) {
            Ok(fd) => reply(stream, Status::Opened, Some(&fd))?,
            Err(error) => reply(stream, Status::of(&error), None)?,
        }
    }
}

/// [`serve_with`] opening the real files ([`open_proc`]).
///
/// # Errors
///
/// As [`serve_with`].
pub fn serve(stream: &UnixStream) -> io::Result<()> {
    serve_with(stream, open_proc)
}

/// Why [`ask`] gave no descriptor.
#[derive(Debug)]
pub enum AskError {
    /// The inspector answered, and the answer is no: `ENOENT` when the process or file is gone,
    /// `EACCES` when the kernel refused, `EIO` for another failure. The channel is still whole.
    No(io::Error),
    /// The channel failed, or the reply is not exactly one of the protocol (a descriptor with a
    /// status that has none, none with `Opened`, more than one, an unknown status): the channel
    /// is not used again.
    Broken(io::Error),
}

/// Asks the inspector on `stream` for the file of one process.
///
/// # Errors
///
/// [`AskError`].
pub fn ask(stream: &UnixStream, request: Request) -> Result<OwnedFd, AskError> {
    let wire = request.encode();
    let sent = sendmsg(
        stream,
        &[IoSlice::new(&wire)],
        &mut SendAncillaryBuffer::default(),
        SendFlags::NOSIGNAL,
    )
    .map_err(|e| AskError::Broken(e.into()))?;
    if sent != wire.len() {
        return Err(AskError::Broken(io::ErrorKind::WriteZero.into()));
    }
    let mut byte = [0_u8; 2];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = loop {
        match recvmsg(
            stream,
            &mut [IoSliceMut::new(&mut byte)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(AskError::Broken(e.into())),
            Ok(received) => break received,
        }
    };
    // Whatever arrives is owned here and closed on a return.
    let mut fds: Vec<OwnedFd> = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(rights) = message {
            fds.extend(rights);
        }
    }
    let bad = || AskError::Broken(io::ErrorKind::InvalidData.into());
    if received.flags.contains(ReturnFlags::CTRUNC) || received.bytes != 1 || fds.len() > 1 {
        return Err(bad());
    }
    match (Status::from_code(byte[0]).ok_or_else(bad)?, fds.pop()) {
        (Status::Opened, Some(fd)) => Ok(fd),
        (Status::Opened | Status::Refused, _) | (_, Some(_)) => Err(bad()),
        (status, None) => Err(AskError::No(status.into_error())),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::fd::AsRawFd;

    use super::*;

    fn request(file: ProcFile) -> Request {
        Request { pid: 4242, file }
    }

    #[test]
    fn a_request_is_five_bytes_and_every_file_round_trips() {
        for file in ProcFile::ALL {
            let wire = request(file).encode();
            assert_eq!(wire.len(), REQUEST_LEN);
            assert_eq!(Request::decode(&wire), Ok(request(file)));
        }
        assert_eq!(request(ProcFile::Exe).encode(), [0, 0, 0, 0x10, 0x92]);
    }

    #[test]
    fn a_request_of_any_other_form_is_refused() {
        let good = request(ProcFile::Exe).encode();
        for length in [0, 1, 4, 6, 64] {
            let mut bytes = good.to_vec();
            bytes.resize(length, 0);
            assert_eq!(Request::decode(&bytes), Err(BadRequest), "{length} bytes");
        }
        let mut unknown = good;
        for code in u8::try_from(ProcFile::ALL.len()).expect("small")..=u8::MAX {
            unknown[0] = code;
            assert_eq!(Request::decode(&unknown), Err(BadRequest), "code {code}");
        }
        assert_eq!(Request::decode(&[0, 0, 0, 0, 0]), Err(BadRequest), "pid 0");
        let high = (u32::try_from(i32::MAX).expect("positive") + 1).to_be_bytes();
        assert_eq!(
            Request::decode(&[0, high[0], high[1], high[2], high[3]]),
            Err(BadRequest)
        );
        assert!(Request::decode(&[0, 0x7f, 0xff, 0xff, 0xff]).is_ok());
    }

    #[test]
    fn the_flags_are_read_only_and_a_place_only_for_the_input() {
        for file in ProcFile::ALL {
            let flags = file.flags();
            assert!(flags.contains(OFlags::CLOEXEC));
            assert!(!flags.intersects(OFlags::from_bits_retain(libc::O_ACCMODE.cast_unsigned())));
            assert!(!flags.intersects(OFlags::CREATE | OFlags::TRUNC));
            assert_eq!(
                flags.contains(OFlags::PATH),
                matches!(file, ProcFile::Exe | ProcFile::Fd0)
            );
        }
    }

    /// The program file is asked for as a place: an open for reading calls the file system's own
    /// `open`, which a FUSE or network file system that a user controls can hold for as long as
    /// it likes, and the inspector answers one request at a time.
    #[test]
    fn the_program_file_is_opened_as_a_place_and_calls_no_open_of_its_file_system() {
        let exe = open_proc(Request {
            pid: std::process::id(),
            file: ProcFile::Exe,
        })
        .expect("opens");
        assert!(
            rustix::fs::fcntl_getfl(&exe)
                .expect("flags")
                .contains(OFlags::PATH)
        );
        let mut byte = [0_u8; 1];
        assert_eq!(
            rustix::io::read(&exe, &mut byte),
            Err(rustix::io::Errno::BADF),
            "a place cannot be read"
        );
    }

    /// An inspector thread that opens `/dev/null` for any request, and the asker's end.
    fn served() -> (UnixStream, std::thread::JoinHandle<io::Result<()>>) {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let thread = std::thread::spawn(move || {
            serve_with(&theirs, |_| {
                Ok(OwnedFd::from(std::fs::File::open("/dev/null")?))
            })
        });
        (ours, thread)
    }

    #[test]
    fn the_reply_carries_one_descriptor_and_a_failure_none() {
        let (stream, thread) = served();
        let fd = ask(&stream, request(ProcFile::Environ)).expect("opened");
        assert!(fd.as_raw_fd() >= 0);
        drop(stream);
        assert!(thread.join().expect("ends").is_ok());
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let thread = std::thread::spawn(move || {
            serve_with(&theirs, |request| {
                Err(io::Error::from_raw_os_error(match request.file {
                    ProcFile::Exe => libc::ENOENT,
                    ProcFile::Environ => libc::EACCES,
                    _ => libc::EMFILE,
                }))
            })
        });
        let errno = |file| match ask(&ours, request(file)).expect_err("fails") {
            AskError::No(error) => error.raw_os_error(),
            AskError::Broken(error) => panic!("the channel broke: {error}"),
        };
        assert_eq!(errno(ProcFile::Exe), Some(libc::ENOENT));
        assert_eq!(errno(ProcFile::Environ), Some(libc::EACCES));
        assert_eq!(errno(ProcFile::NsMnt), Some(libc::EIO));
        drop(ours);
        assert!(thread.join().expect("ends").is_ok());
    }

    #[test]
    fn a_file_kind_it_does_not_know_is_refused_and_ends_the_channel() {
        let (stream, thread) = served();
        (&stream).write_all(&[200, 0, 0, 0, 7]).expect("sent");
        let mut byte = [0_u8; 1];
        assert_eq!(rustix::io::read(&stream, &mut byte), Ok(1));
        assert_eq!(byte[0], Status::Refused.code());
        let ended = thread.join().expect("ends").expect_err("a breach");
        assert_eq!(ended.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_frame_over_the_request_is_refused_and_ends_the_channel() {
        for length in [REQUEST_LEN + 1, 4096] {
            let (stream, thread) = served();
            let mut bytes = request(ProcFile::Exe).encode().to_vec();
            bytes.resize(length, 0);
            (&stream).write_all(&bytes).expect("sent");
            let mut byte = [0_u8; 1];
            assert_eq!(rustix::io::read(&stream, &mut byte), Ok(1));
            assert_eq!(byte[0], Status::Refused.code(), "{length} bytes");
            assert!(thread.join().expect("ends").is_err());
        }
    }

    #[test]
    fn a_request_that_brings_a_descriptor_is_refused_and_the_descriptor_closed() {
        let (stream, thread) = served();
        let (read_end, write_end) = UnixStream::pair().expect("pair");
        let wire = request(ProcFile::Exe).encode();
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let fds = [write_end.as_fd()];
        control.push(SendAncillaryMessage::ScmRights(&fds));
        sendmsg(
            &stream,
            &[IoSlice::new(&wire)],
            &mut control,
            SendFlags::NOSIGNAL,
        )
        .expect("sent");
        drop(write_end);
        assert!(thread.join().expect("ends").is_err());
        // The write end held by the sender is closed and the inspector kept none: end-of-file.
        let mut byte = [0_u8; 1];
        assert_eq!(rustix::io::read(&read_end, &mut byte), Ok(0));
    }

    #[test]
    fn a_reply_that_breaks_the_protocol_is_refused_by_the_asker() {
        // `Opened` with no descriptor.
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let fake = std::thread::spawn(move || {
            let mut request = [0_u8; REQUEST_LEN];
            let _ = rustix::io::read(&theirs, &mut request);
            (&theirs).write_all(&[Status::Opened.code()]).expect("sent");
        });
        assert!(matches!(
            ask(&ours, request(ProcFile::Exe)),
            Err(AskError::Broken(_))
        ));
        fake.join().expect("ends");
        // A status that does not exist.
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let fake = std::thread::spawn(move || {
            let mut request = [0_u8; REQUEST_LEN];
            let _ = rustix::io::read(&theirs, &mut request);
            (&theirs).write_all(&[99]).expect("sent");
        });
        assert!(matches!(
            ask(&ours, request(ProcFile::Exe)),
            Err(AskError::Broken(_))
        ));
        fake.join().expect("ends");
    }

    /// The filter and the loop together: under the inspector's filter the real open still gets
    /// every file of the list, a write open is refused by the kernel, and nothing else the
    /// loop needs is missing (a call the filter lacks would show here, not in a virtual machine).
    #[test]
    fn under_its_own_filter_the_inspector_opens_every_file_and_refuses_a_write() {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let thread = std::thread::spawn(move || {
            crate::sandbox::apply_inspector().expect("the filter");
            // A write open and a creation are refused by the filter, before any file is touched.
            for flags in [libc::O_WRONLY, libc::O_RDWR, libc::O_CREAT | libc::O_WRONLY] {
                let refused = std::fs::OpenOptions::new()
                    .write(flags & libc::O_WRONLY != 0 || flags & libc::O_RDWR != 0)
                    .read(flags & libc::O_RDWR != 0)
                    .create(flags & libc::O_CREAT != 0)
                    .open("/proc/self/environ-never-written");
                assert_eq!(
                    refused.expect_err("refused").raw_os_error(),
                    Some(libc::EPERM)
                );
            }
            serve(&theirs)
        });
        // The files asked for are another process's: a test of this binary makes the binary
        // itself not dumpable, and then its own `/proc` files belong to root. A child is
        // dumpable again once its exec is done.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("sleep");
        let pid = child.id();
        let started = std::time::Instant::now();
        while std::fs::read_link(format!("/proc/{pid}/exe")).map_or(true, |exe| {
            exe.file_name() != Some(std::ffi::OsStr::new("sleep"))
        }) {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(60),
                "exec"
            );
            std::thread::yield_now();
        }
        for file in ProcFile::ALL {
            let fd = ask(&ours, Request { pid, file });
            assert!(fd.is_ok(), "{file:?}: {fd:?}");
        }
        drop(ours);
        let _ = child.kill();
        let _ = child.wait();
        assert!(thread.join().expect("ends").is_ok());
    }

    #[test]
    fn the_real_open_reads_a_file_of_a_process_and_refuses_a_missing_one() {
        let own = Request {
            pid: std::process::id(),
            file: ProcFile::Exe,
        };
        assert!(open_proc(own).is_ok());
        let place = Request {
            pid: std::process::id(),
            file: ProcFile::Fd0,
        };
        // Standard input may be closed under a test runner; when it is open the place opens.
        if std::fs::metadata("/proc/self/fd/0").is_ok() {
            assert!(open_proc(place).is_ok());
        }
        let missing = Request {
            pid: u32::try_from(i32::MAX).expect("positive"),
            file: ProcFile::Exe,
        };
        assert_eq!(
            open_proc(missing).expect_err("gone").raw_os_error(),
            Some(libc::ENOENT)
        );
    }
}
