//! The link between the key holder and the notifier (M4, M-164): the framing that the process
//! with the network reads from the process with the keys, and the other way. Both ends read a
//! stream of length-prefixed messages; the stream is hostile in the property that it may be cut,
//! stuttering or claim any length.

use std::io::{self, Read};

use crypthix_bus::webhooks::wire::{
    MAX_MESSAGE, decode_from_notifier, decode_to_notifier, encode_from_notifier,
    encode_to_notifier, read_frame, write_frame,
};

/// A reader that gives one byte at a time, as a socket may.
struct Stutter<'a>(&'a [u8]);

impl Read for Stutter<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let Some((first, rest)) = self.0.split_first() else {
            return Ok(0);
        };
        let Some(slot) = out.first_mut() else {
            return Ok(0);
        };
        *slot = *first;
        self.0 = rest;
        Ok(1)
    }
}

/// Reads `data` as a stream of frames.
///
/// # Panics
///
/// If a frame over [`MAX_MESSAGE`] is taken or is refused with another error than `InvalidData`,
/// if a stuttering reader reads another frame than a whole one, if a frame does not write back
/// to the bytes it was read from, or if a body that is read as a message does not read the same
/// way twice or does not write back to the bytes it was read from.
pub fn notifier_link(data: &[u8]) {
    let mut whole = data;
    let mut stutter = Stutter(data);
    loop {
        let start = whole;
        let a = read_frame(&mut whole);
        let b = read_frame(&mut stutter);
        assert_eq!(
            a.as_ref().map(|body| body.as_slice().to_vec()).ok(),
            b.as_ref().map(|body| body.as_slice().to_vec()).ok(),
            "a stream read in pieces gave another frame"
        );
        let body = match a {
            Ok(body) => body,
            Err(error) => {
                let claimed = start
                    .first_chunk::<4>()
                    .map(|head| u32::from_be_bytes(*head));
                if claimed
                    .is_some_and(|length| usize::try_from(length).is_ok_and(|n| n > MAX_MESSAGE))
                {
                    assert_eq!(
                        error.kind(),
                        io::ErrorKind::InvalidData,
                        "a length over the limit was refused as something else"
                    );
                }
                return;
            }
        };
        let bytes = body.as_slice();
        assert!(
            bytes.len() <= MAX_MESSAGE,
            "a frame over the limit was taken"
        );
        let mut written = Vec::new();
        write_frame(&mut written, bytes).expect("a frame that was read is written");
        let used = start.len() - whole.len();
        assert_eq!(
            Some(written.as_slice()),
            start.get(..used),
            "a frame writes back to other bytes"
        );
        // A parser takes only what the writer writes: a body that reads writes back to itself,
        // and reads the same way each time.
        if let Ok(message) = decode_to_notifier(bytes) {
            let again = decode_to_notifier(bytes).expect("a body that read, reads again");
            let first = encode_to_notifier(&message).expect("a message that was read is written");
            let second = encode_to_notifier(&again).expect("and so is the second reading");
            assert_eq!(
                first.as_slice(),
                bytes,
                "a message writes back to other bytes"
            );
            assert_eq!(
                second.as_slice(),
                bytes,
                "the second reading wrote other bytes"
            );
        }
        if let Ok(message) = decode_from_notifier(bytes) {
            assert_eq!(
                decode_from_notifier(bytes),
                Ok(message.clone()),
                "an answer read twice gave two answers"
            );
            let written =
                encode_from_notifier(&message).expect("an answer that was read is written");
            assert_eq!(
                written.as_slice(),
                bytes,
                "an answer writes back to other bytes"
            );
        }
    }
}

/// Whether the first frame of `data` is read, for the replay test that checks the accepting
/// path runs.
#[must_use]
pub fn notifier_link_accepts(data: &[u8]) -> bool {
    let mut input = data;
    read_frame(&mut input).is_ok()
}
