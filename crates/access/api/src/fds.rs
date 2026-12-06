//! A frame that carries descriptors (`SCM_RIGHTS`), received with bounds (M-29).
//!
//! The descriptors ride with the frame's 4-byte length. The receiver gives room for at most
//! `max_fds`, marks them close-on-exec, treats a truncated control message as a refusal and
//! closes every descriptor it received when it refuses, so a caller cannot make the daemon hold
//! descriptors it did not accept.

use std::io::{self, IoSlice, IoSliceMut, Read};
use std::mem::MaybeUninit;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

use crate::frame::{self, FrameError};

/// The most descriptors one frame may carry.
pub const MAX_FDS: usize = 8;

/// The most descriptors one request of a caller may carry: a presence pipe and one more (a TPM
/// request's secrets, the pipe a destination's key is written to). The front and the key holder
/// both take at most this many, and a request of [`crate::request::Request::descriptors`] more
/// than this could never arrive.
pub const MAX_REQUEST_FDS: usize = 2;

/// Sends one frame with `fds` attached.
///
/// # Errors
///
/// The system's error.
pub fn send_frame(stream: &UnixStream, body: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    if fds.len() > MAX_FDS {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let wire = frame::wire(body)?;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let rights = SendAncillaryMessage::ScmRights(fds);
    if !fds.is_empty() && !control.push(rights) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // The descriptors go with the first bytes; the rest of a large frame follows as plain data.
    let mut sent = sendmsg(
        stream,
        &[IoSlice::new(&wire)],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    let mut writer = stream;
    while sent < wire.len() {
        let n = io::Write::write(&mut writer, &wire[sent..])?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        sent += n;
    }
    Ok(())
}

/// Receives one frame of at most `max` bytes with at most `max_fds` descriptors.
///
/// # Errors
///
/// [`FrameError`]; `TooLong` also for more descriptors than `max_fds` or a truncated control
/// message. Every descriptor received is closed on an error.
pub fn recv_frame(
    stream: &UnixStream,
    max: usize,
    max_fds: usize,
) -> Result<(Vec<u8>, Vec<OwnedFd>), FrameError> {
    let mut head = [0_u8; 4];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = loop {
        match recvmsg(
            stream,
            &mut [IoSliceMut::new(&mut head)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(FrameError::Io(e.into())),
            Ok(r) => break r,
        }
    };
    // Whatever happens next, the descriptors received are owned here and closed on a return.
    let mut fds: Vec<OwnedFd> = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(rights) = message {
            fds.extend(rights);
        }
    }
    if received.flags.contains(ReturnFlags::CTRUNC) || fds.len() > max_fds {
        return Err(FrameError::TooLong);
    }
    if received.bytes == 0 {
        return Err(FrameError::Closed);
    }
    let mut reader = stream;
    reader
        .read_exact(&mut head[received.bytes..])
        .map_err(FrameError::Io)?;
    let len = frame::body_length(head, max)?;
    let mut body = vec![0_u8; len];
    reader.read_exact(&mut body).map_err(FrameError::Io)?;
    Ok((body, fds))
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::fd::AsFd;

    use super::*;

    fn open_null() -> std::fs::File {
        std::fs::File::open("/dev/null").expect("open")
    }

    /// A pipe whose write end is sent; once every holder of the write end has closed it the
    /// read end reads end-of-file, so a descriptor kept past a refusal shows as a blocked read.
    fn pipe() -> (OwnedFd, OwnedFd) {
        let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::NONBLOCK).expect("pipe");
        (r, w)
    }

    fn at_end_of_file(read_end: &OwnedFd) -> bool {
        let mut byte = [0_u8; 1];
        matches!(rustix::io::read(read_end, &mut byte), Ok(0))
    }

    #[test]
    fn a_frame_and_its_descriptors_arrive() {
        let (a, b) = UnixStream::pair().expect("pair");
        let (f1, f2) = (open_null(), open_null());
        send_frame(&a, b"hello", &[f1.as_fd(), f2.as_fd()]).expect("sends");
        let (body, fds) = recv_frame(&b, 64, 2).expect("receives");
        assert_eq!(body, b"hello");
        assert_eq!(fds.len(), 2);
        for fd in &fds {
            let flags = rustix::io::fcntl_getfd(fd).expect("flags");
            assert!(
                flags.contains(rustix::io::FdFlags::CLOEXEC),
                "close on exec"
            );
        }
    }

    #[test]
    fn a_frame_without_descriptors_has_none() {
        let (a, b) = UnixStream::pair().expect("pair");
        send_frame(&a, b"x", &[]).expect("sends");
        let (body, fds) = recv_frame(&b, 64, 2).expect("receives");
        assert_eq!((body.as_slice(), fds.len()), (b"x".as_slice(), 0));
    }

    #[test]
    fn more_descriptors_than_allowed_are_refused_and_none_is_kept() {
        let (a, b) = UnixStream::pair().expect("pair");
        let (r, w) = pipe();
        let extra: Vec<_> = (0..3).map(|_| open_null()).collect();
        let mut borrowed = vec![w.as_fd()];
        borrowed.extend(extra.iter().map(AsFd::as_fd));
        send_frame(&a, b"x", &borrowed).expect("sends");
        drop(w);
        assert!(matches!(recv_frame(&b, 64, 1), Err(FrameError::TooLong)));
        assert!(at_end_of_file(&r), "a descriptor was kept past a refusal");
    }

    #[test]
    fn a_frame_over_the_limit_is_refused_and_its_descriptors_closed() {
        let (a, b) = UnixStream::pair().expect("pair");
        let (r, w) = pipe();
        send_frame(&a, &[1; 9], &[w.as_fd()]).expect("sends");
        drop(w);
        assert!(matches!(recv_frame(&b, 8, 1), Err(FrameError::TooLong)));
        assert!(at_end_of_file(&r), "a descriptor was kept past a refusal");
    }

    #[test]
    fn a_control_message_that_does_not_fit_is_refused_and_closed() {
        // Nine descriptors, sent by hand: they do not fit the receiver's room for eight, so the
        // kernel truncates the control message and closes the excess.
        let (a, b) = UnixStream::pair().expect("pair");
        let (r, w) = pipe();
        let files: Vec<_> = (0..8).map(|_| open_null()).collect();
        let mut raw = vec![w.as_fd()];
        raw.extend(files.iter().map(AsFd::as_fd));
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(9))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&raw)));
        let wire = [0, 0, 0, 1, b'x'];
        sendmsg(&a, &[IoSlice::new(&wire)], &mut control, SendFlags::empty()).expect("sends");
        drop(w);
        assert!(matches!(recv_frame(&b, 64, 8), Err(FrameError::TooLong)));
        assert!(at_end_of_file(&r), "the first descriptor was kept");
    }

    #[test]
    fn a_truncated_control_message_is_refused_whatever_the_caller_allows() {
        // Forty descriptors do not fit the receiver's room; a caller that allows 100 still gets a
        // refusal, since the truncation itself is the refusal.
        let (a, b) = UnixStream::pair().expect("pair");
        let files: Vec<_> = (0..40).map(|_| open_null()).collect();
        let raw: Vec<_> = files.iter().map(AsFd::as_fd).collect();
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(40))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&raw)));
        let wire = [0, 0, 0, 1, b'x'];
        sendmsg(&a, &[IoSlice::new(&wire)], &mut control, SendFlags::empty()).expect("sends");
        assert!(matches!(recv_frame(&b, 64, 100), Err(FrameError::TooLong)));
    }

    #[test]
    fn a_frame_of_exactly_the_limit_arrives_and_one_byte_more_does_not() {
        for (len, ok) in [(8, true), (9, false)] {
            let (a, b) = UnixStream::pair().expect("pair");
            send_frame(&a, &vec![7; len], &[]).expect("sends");
            let got = recv_frame(&b, 8, 1);
            assert_eq!(got.is_ok(), ok, "a body of {len} bytes with the limit 8");
            if let Ok((body, _)) = got {
                assert_eq!(body.len(), 8);
            }
        }
        // Zero bytes is a frame too (the limit is on the high side only).
        let (a, b) = UnixStream::pair().expect("pair");
        send_frame(&a, b"", &[]).expect("sends");
        assert_eq!(recv_frame(&b, 8, 1).expect("empty").0.len(), 0);
    }

    #[test]
    fn exactly_the_allowed_descriptors_arrive_and_one_more_does_not() {
        for (count, ok) in [(2, true), (3, false)] {
            let (a, b) = UnixStream::pair().expect("pair");
            let files: Vec<_> = (0..count).map(|_| open_null()).collect();
            let borrowed: Vec<_> = files.iter().map(AsFd::as_fd).collect();
            send_frame(&a, b"x", &borrowed).expect("sends");
            let got = recv_frame(&b, 8, 2);
            assert_eq!(got.is_ok(), ok, "{count} descriptors with the limit 2");
            if let Ok((_, fds)) = got {
                assert_eq!(fds.len(), 2);
            }
        }
    }

    #[test]
    fn a_closed_stream_is_closed() {
        let (a, b) = UnixStream::pair().expect("pair");
        drop(a);
        assert!(matches!(recv_frame(&b, 8, 1), Err(FrameError::Closed)));
    }

    #[test]
    fn a_frame_that_ends_early_is_an_error() {
        let (mut a, b) = UnixStream::pair().expect("pair");
        a.write_all(&[0, 0, 0, 9, 1, 2]).expect("writes");
        drop(a);
        assert!(matches!(recv_frame(&b, 64, 1), Err(FrameError::Io(_))));
    }
}
