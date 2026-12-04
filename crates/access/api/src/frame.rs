//! Framing: a 4-byte big-endian length, then that many bytes (M-29).
//!
//! The length is checked against the limit before the buffer is allocated, so a caller cannot
//! make the reader allocate more than the limit by claiming a length.

use std::io::{self, Read, Write};

/// Why a frame could not be read.
#[derive(Debug)]
pub enum FrameError {
    /// The peer closed the stream between frames.
    Closed,
    /// The claimed length is above the limit.
    TooLong,
    /// The stream ended inside a frame or failed.
    Io(io::Error),
}

/// Reads one frame of at most `max` bytes.
///
/// # Errors
///
/// [`FrameError`].
pub fn read_frame(reader: &mut impl Read, max: usize) -> Result<Vec<u8>, FrameError> {
    let mut head = [0_u8; 4];
    let mut got = 0;
    while got < head.len() {
        match reader.read(&mut head[got..]) {
            Ok(0) if got == 0 => return Err(FrameError::Closed),
            Ok(0) => return Err(FrameError::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    let len = body_length(head, max)?;
    let mut body = vec![0_u8; len];
    reader.read_exact(&mut body).map_err(FrameError::Io)?;
    Ok(body)
}

/// The length a frame's 4-byte head claims, checked against `max` before anything is allocated.
pub(crate) fn body_length(head: [u8; 4], max: usize) -> Result<usize, FrameError> {
    let len = usize::try_from(u32::from_be_bytes(head)).map_err(|_| FrameError::TooLong)?;
    if len > max {
        return Err(FrameError::TooLong);
    }
    Ok(len)
}

/// The bytes of a frame: the 4-byte length, then the body, in one buffer.
pub(crate) fn wire(body: &[u8]) -> io::Result<Vec<u8>> {
    let len = u32::try_from(body.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut wire = Vec::with_capacity(body.len() + 4);
    wire.extend_from_slice(&len.to_be_bytes());
    wire.extend_from_slice(body);
    Ok(wire)
}

/// Writes one frame.
///
/// # Errors
///
/// The write's error, or `InvalidInput` for a body that does not fit the length.
pub fn write_frame(writer: &mut impl Write, body: &[u8]) -> io::Result<()> {
    // One write, so a frame is never split by another writer of the same stream.
    writer.write_all(&wire(body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_round_trips() {
        let mut wire = Vec::new();
        write_frame(&mut wire, b"hello").expect("writes");
        assert_eq!(wire, [0, 0, 0, 5, b'h', b'e', b'l', b'l', b'o']);
        assert_eq!(
            read_frame(&mut wire.as_slice(), 16).expect("reads"),
            b"hello"
        );
    }

    #[test]
    fn the_limit_is_exact() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &[7; 8]).expect("writes");
        assert!(read_frame(&mut wire.as_slice(), 8).is_ok());
        assert!(matches!(
            read_frame(&mut wire.as_slice(), 7),
            Err(FrameError::TooLong)
        ));
    }

    #[test]
    fn a_huge_claimed_length_is_refused_before_any_read_or_allocation() {
        let mut wire: &[u8] = &[0xff, 0xff, 0xff, 0xff];
        assert!(matches!(
            read_frame(&mut wire, 65536),
            Err(FrameError::TooLong)
        ));
    }

    #[test]
    fn an_end_between_frames_is_closed_and_inside_one_is_an_error() {
        assert!(matches!(
            read_frame(&mut [].as_slice(), 8),
            Err(FrameError::Closed)
        ));
        assert!(matches!(
            read_frame(&mut [0, 0].as_slice(), 8),
            Err(FrameError::Io(_))
        ));
        assert!(matches!(
            read_frame(&mut [0, 0, 0, 4, 1].as_slice(), 8),
            Err(FrameError::Io(_))
        ));
    }

    #[test]
    fn an_empty_frame_is_allowed() {
        assert_eq!(
            read_frame(&mut [0, 0, 0, 0].as_slice(), 8).expect("reads"),
            b""
        );
    }
}
