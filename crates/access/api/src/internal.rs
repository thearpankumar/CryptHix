//! The messages between the daemon's front process and its key holder (M-29).
//!
//! The front parses what callers send and passes on only what it understood, in this fixed
//! binary form; the key holder never sees a caller's bytes. Both directions are bounded and
//! exact: a length that does not match, an unknown operation or flag, or more than the limits
//! is refused.

use crate::request::{Decision, ErrorCode, Field, MAX_PATH, Request};

/// The most fields of one reply.
pub const MAX_FIELDS: usize = 32;
/// The longest text in a reply.
pub const MAX_TEXT: usize = 4096;
/// The longest failure message the key holder sends; longer ones are cut.
pub const MAX_MESSAGE: usize = 1024;
/// The most bytes of one internal frame. A reply that would be longer is not sent
/// ([`HolderReply::encode`] refuses it), so no legal reply is over what the receiver reads.
pub const MAX_FRAME: usize = 16 * 1024;
/// The longest name of a field of a reply.
pub const MAX_KEY: usize = 64;

const VERSION: u8 = 1;

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], InternalError> {
        if self.0.len() < n {
            return Err(InternalError);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, InternalError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, InternalError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| InternalError)?,
        ))
    }

    // The length is read and checked against the limit before the text is taken or copied.
    fn text(&mut self) -> Result<String, InternalError> {
        let len = usize::from(self.u16()?);
        if len > MAX_TEXT {
            return Err(InternalError);
        }
        std::str::from_utf8(self.take(len)?)
            .map(str::to_owned)
            .map_err(|_| InternalError)
    }
}

/// A request with the caller's user, as the front vouches for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderRequest {
    /// The caller's user: the front admitted the caller as this vault's owner.
    pub uid: u32,
    /// The caller's group, as the kernel recorded it at connect: a mount lets in only
    /// processes of this user and group.
    pub gid: u32,
    /// The caller's process, from the kernel's record at connect (`SO_PEERCRED`, checked
    /// against the pidfd on every request): the one way a protected action learns what asked,
    /// never a field of the request (M-26). Zero where no process stands behind a request.
    pub pid: u32,
    /// What the caller asked.
    pub request: Request,
}

/// Why an internal message was refused, or could not be written within its limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InternalError;

impl std::fmt::Display for InternalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an internal message that is not exactly what the protocol allows")
    }
}

impl std::error::Error for InternalError {}

impl HolderRequest {
    /// The bytes.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for a path over [`MAX_PATH`]: nothing is written with a length that
    /// does not match its body.
    pub fn encode(&self) -> Result<Vec<u8>, InternalError> {
        let approve_text;
        let (op, flag, path) = match &self.request {
            Request::Status => (1_u8, false, ""),
            Request::Unlock { recovery } => (2, *recovery, ""),
            Request::Lock => (3, false, ""),
            Request::Put { path, secret } => (4, *secret, path.as_str()),
            Request::Get { path } => (5, false, path.as_str()),
            Request::Verify => (6, false, ""),
            Request::Rotate => (7, false, ""),
            Request::Mount { path } => (8, false, path.as_str()),
            Request::Unmount { path } => (9, false, path.as_str()),
            Request::MountStatus => (10, false, ""),
            Request::Log => (11, false, ""),
            Request::Prompts => (12, false, ""),
            Request::Approve {
                id,
                decision,
                polkit,
            } => {
                approve_text = format!("{}:{id}", decision.as_str());
                (13, *polkit, approve_text.as_str())
            }
        };
        if path.len() > MAX_PATH {
            return Err(InternalError);
        }
        let length = u16::try_from(path.len()).map_err(|_| InternalError)?;
        let mut out = vec![VERSION];
        out.extend_from_slice(&self.uid.to_be_bytes());
        out.extend_from_slice(&self.gid.to_be_bytes());
        out.extend_from_slice(&self.pid.to_be_bytes());
        out.push(op);
        out.push(u8::from(flag));
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(path.as_bytes());
        Ok(out)
    }

    /// Reads the bytes back.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for anything that is not exactly what [`encode`](Self::encode) writes.
    pub fn decode(bytes: &[u8]) -> Result<Self, InternalError> {
        let mut cursor = Cursor(bytes);
        if cursor.u8()? != VERSION {
            return Err(InternalError);
        }
        let uid = u32::from_be_bytes(cursor.take(4)?.try_into().map_err(|_| InternalError)?);
        let gid = u32::from_be_bytes(cursor.take(4)?.try_into().map_err(|_| InternalError)?);
        let pid = u32::from_be_bytes(cursor.take(4)?.try_into().map_err(|_| InternalError)?);
        let op = cursor.u8()?;
        let flag = match cursor.u8()? {
            0 => false,
            1 => true,
            _ => return Err(InternalError),
        };
        let len = usize::from(cursor.u16()?);
        if len > MAX_PATH {
            return Err(InternalError);
        }
        let path = std::str::from_utf8(cursor.take(len)?)
            .map_err(|_| InternalError)?
            .to_owned();
        if !cursor.0.is_empty() {
            return Err(InternalError);
        }
        let request = match (op, flag, path.is_empty()) {
            (1, false, true) => Request::Status,
            (2, recovery, true) => Request::Unlock { recovery },
            (3, false, true) => Request::Lock,
            (4, secret, _) => Request::Put { path, secret },
            (5, false, _) => Request::Get { path },
            (6, false, true) => Request::Verify,
            (7, false, true) => Request::Rotate,
            (8, false, _) => Request::Mount { path },
            (9, false, _) => Request::Unmount { path },
            (10, false, true) => Request::MountStatus,
            (11, false, true) => Request::Log,
            (12, false, true) => Request::Prompts,
            (13, polkit, false) => {
                let (word, number) = path.split_once(':').ok_or(InternalError)?;
                let decision = Decision::parse(word).ok_or(InternalError)?;
                let id: u64 = number.parse().map_err(|_| InternalError)?;
                // One reading only: no sign, no leading zero, nothing past the id's range.
                if id > crate::request::MAX_ID || id.to_string() != number {
                    return Err(InternalError);
                }
                Request::Approve {
                    id,
                    decision,
                    polkit,
                }
            }
            _ => return Err(InternalError),
        };
        Ok(Self {
            uid,
            gid,
            pid,
            request,
        })
    }
}

/// What the key holder answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderReply {
    /// Whether the request succeeded.
    pub ok: bool,
    /// The code of a failure (none on success).
    pub code: Option<ErrorCode>,
    /// A text of a failure without secrets (empty on success).
    pub message: String,
    /// The fields of a success.
    pub fields: Vec<(String, Field)>,
}

impl HolderReply {
    /// A failure. The message is cut to [`MAX_MESSAGE`] bytes (at a character boundary), so a
    /// failure always fits a frame whatever text the failed work produced.
    #[must_use]
    pub fn failure(code: ErrorCode, message: &str) -> Self {
        let mut end = message.len().min(MAX_MESSAGE);
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            ok: false,
            code: Some(code),
            message: message[..end].to_owned(),
            fields: Vec::new(),
        }
    }

    /// The bytes.
    ///
    /// # Errors
    ///
    /// [`InternalError`] when the reply is over a limit (a text over [`MAX_TEXT`], a field name
    /// over [`MAX_KEY`], more than [`MAX_FIELDS`] fields, or more than [`MAX_FRAME`] bytes):
    /// nothing is written with a length that does not match its body, and the sender learns
    /// that the reply cannot be sent.
    pub fn encode(&self) -> Result<Vec<u8>, InternalError> {
        fn text(out: &mut Vec<u8>, text: &str) -> Result<(), InternalError> {
            if text.len() > MAX_TEXT {
                return Err(InternalError);
            }
            let length = u16::try_from(text.len()).map_err(|_| InternalError)?;
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        if self.fields.len() > MAX_FIELDS {
            return Err(InternalError);
        }
        let mut out = vec![u8::from(self.ok)];
        text(&mut out, self.code.map_or("", ErrorCode::as_str))?;
        text(&mut out, &self.message)?;
        out.push(u8::try_from(self.fields.len()).map_err(|_| InternalError)?);
        for (key, field) in &self.fields {
            if key.len() > MAX_KEY {
                return Err(InternalError);
            }
            out.push(u8::try_from(key.len()).map_err(|_| InternalError)?);
            out.extend_from_slice(key.as_bytes());
            match field {
                Field::Str(s) => {
                    out.push(0);
                    text(&mut out, s)?;
                }
                Field::Int(i) => {
                    out.push(1);
                    out.extend_from_slice(&i.to_be_bytes());
                }
                Field::Bool(b) => {
                    out.push(2);
                    out.push(u8::from(*b));
                }
            }
        }
        if out.len() > MAX_FRAME {
            return Err(InternalError);
        }
        Ok(out)
    }

    /// Reads the bytes back.
    ///
    /// # Errors
    ///
    /// [`InternalError`].
    pub fn decode(bytes: &[u8]) -> Result<Self, InternalError> {
        let mut cursor = Cursor(bytes);
        let ok = match cursor.u8()? {
            0 => false,
            1 => true,
            _ => return Err(InternalError),
        };
        let code_text = cursor.text()?;
        let message = cursor.text()?;
        let count = usize::from(cursor.u8()?);
        let code = if ok {
            if !code_text.is_empty() || !message.is_empty() {
                return Err(InternalError);
            }
            None
        } else {
            Some(code_text.parse::<ErrorCode>().map_err(|_| InternalError)?)
        };
        if count > MAX_FIELDS || (!ok && count > 0) {
            return Err(InternalError);
        }
        let mut fields = Vec::with_capacity(count);
        for _ in 0..count {
            let key_len = usize::from(cursor.u8()?);
            if key_len > MAX_KEY {
                return Err(InternalError);
            }
            let key = std::str::from_utf8(cursor.take(key_len)?)
                .map_err(|_| InternalError)?
                .to_owned();
            let field = match cursor.u8()? {
                0 => Field::Str(cursor.text()?),
                1 => Field::Int(u64::from_be_bytes(
                    cursor.take(8)?.try_into().map_err(|_| InternalError)?,
                )),
                2 => match cursor.u8()? {
                    0 => Field::Bool(false),
                    1 => Field::Bool(true),
                    _ => return Err(InternalError),
                },
                _ => return Err(InternalError),
            };
            fields.push((key, field));
        }
        if !cursor.0.is_empty() {
            return Err(InternalError);
        }
        Ok(Self {
            ok,
            code,
            message,
            fields,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requests() -> Vec<Request> {
        vec![
            Request::Prompts,
            Request::Approve {
                id: 42,
                decision: Decision::Always,
                polkit: true,
            },
            Request::Approve {
                id: 0,
                decision: Decision::Once,
                polkit: false,
            },
            Request::Status,
            Request::Lock,
            Request::Verify,
            Request::Log,
            Request::Rotate,
            Request::Mount {
                path: "/home/u/vault".into(),
            },
            Request::Unmount {
                path: "/home/u/vault".into(),
            },
            Request::MountStatus,
            Request::Unlock { recovery: true },
            Request::Unlock { recovery: false },
            Request::Put {
                path: "a/b".into(),
                secret: true,
            },
            Request::Put {
                path: String::new(),
                secret: false,
            },
            Request::Get {
                path: "é".repeat(MAX_PATH / 2),
            },
        ]
    }

    #[test]
    fn every_request_round_trips() {
        for request in requests() {
            let message = HolderRequest {
                uid: 1234,
                gid: 77,
                pid: 4242,
                request,
            };
            assert_eq!(
                HolderRequest::decode(&message.encode().expect("within the limits")),
                Ok(message)
            );
        }
    }

    #[test]
    fn a_request_of_any_other_shape_is_refused() {
        let good = HolderRequest {
            uid: 1,
            gid: 2,
            pid: 0,
            request: Request::Put {
                path: "ab".into(),
                secret: true,
            },
        }
        .encode()
        .expect("within the limits");
        assert!(good.len() > 3, "a message has a body");
        for n in 0..good.len() {
            assert!(HolderRequest::decode(&good[..n]).is_err(), "prefix {n}");
        }
        let mut long = good.clone();
        long.push(0);
        assert!(HolderRequest::decode(&long).is_err(), "trailing byte");
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] = 0xff;
            if let Ok(decoded) = HolderRequest::decode(&bad) {
                assert_ne!(bad, good);
                assert_eq!(
                    decoded.encode().expect("within the limits"),
                    bad,
                    "a message that decodes re-encodes to itself"
                );
            }
        }
        // A path longer than the limit.
        let mut huge = good;
        let at = huge.len() - 2;
        huge[at - 1] = 0xff;
        huge[at] = 0xff;
        assert!(HolderRequest::decode(&huge).is_err());
    }

    #[test]
    fn a_path_at_the_limit_is_taken_and_one_above_cannot_be_written() {
        let at = |n: usize| {
            HolderRequest {
                uid: 1,
                gid: 2,
                pid: 0,
                request: Request::Get {
                    path: "a".repeat(n),
                },
            }
            .encode()
        };
        assert!(HolderRequest::decode(&at(MAX_PATH).expect("at the limit")).is_ok());
        assert_eq!(at(MAX_PATH + 1), Err(InternalError));
    }

    fn reply() -> HolderReply {
        HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: vec![
                ("a".into(), Field::Str("x".into())),
                ("b".into(), Field::Int(u64::MAX)),
                ("c".into(), Field::Bool(true)),
            ],
        }
    }

    #[test]
    fn a_reply_round_trips() {
        let failure = HolderReply {
            ok: false,
            code: Some(ErrorCode::Failed),
            message: "why".into(),
            fields: Vec::new(),
        };
        for r in [reply(), failure] {
            assert_eq!(
                HolderReply::decode(&r.encode().expect("within the limits")),
                Ok(r)
            );
        }
    }

    #[test]
    fn a_reply_of_any_other_shape_is_refused() {
        let good = reply().encode().expect("within the limits");
        assert!(good.len() > 3, "a message has a body");
        for n in 0..good.len() {
            assert!(HolderReply::decode(&good[..n]).is_err(), "prefix {n}");
        }
        let mut long = good;
        long.push(1);
        assert!(HolderReply::decode(&long).is_err());
    }

    #[test]
    fn the_reply_limits_are_exact() {
        let with = |n: usize| HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: (0..n).map(|i| (format!("k{i}"), Field::Int(1))).collect(),
        };
        assert!(HolderReply::decode(&with(MAX_FIELDS).encode().expect("fits")).is_ok());
        assert_eq!(with(MAX_FIELDS + 1).encode(), Err(InternalError));
        let text = |n: usize| HolderReply {
            ok: false,
            code: Some(ErrorCode::Failed),
            message: "m".repeat(n),
            fields: Vec::new(),
        };
        assert!(HolderReply::decode(&text(MAX_TEXT).encode().expect("fits")).is_ok());
        assert_eq!(text(MAX_TEXT + 1).encode(), Err(InternalError));
        let key = |n: usize| HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: vec![("k".repeat(n), Field::Int(1))],
        };
        assert!(HolderReply::decode(&key(MAX_KEY).encode().expect("fits")).is_ok());
        assert_eq!(key(MAX_KEY + 1).encode(), Err(InternalError));
    }

    #[test]
    fn a_reply_is_written_up_to_the_frame_limit_and_not_a_byte_over() {
        // Header: ok, empty code (2), empty message (2), field count = 6 bytes. A text field
        // takes key length, key, kind and text length (5 bytes with a one-byte key) and its text.
        let reply = |last: usize| HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: vec![
                ("a".into(), Field::Str("x".repeat(MAX_TEXT))),
                ("b".into(), Field::Str("x".repeat(MAX_TEXT))),
                ("c".into(), Field::Str("x".repeat(MAX_TEXT))),
                ("z".into(), Field::Str("y".repeat(last))),
            ],
        };
        let last = MAX_FRAME - 6 - 3 * (5 + MAX_TEXT) - 5;
        let exact = reply(last).encode().expect("exactly the limit");
        assert_eq!(exact.len(), MAX_FRAME);
        assert_eq!(HolderReply::decode(&exact), Ok(reply(last)));
        assert_eq!(reply(last + 1).encode(), Err(InternalError));
    }

    #[test]
    fn a_failure_text_is_cut_at_a_character_boundary_and_always_fits() {
        let long = "é".repeat(MAX_MESSAGE);
        let failure = HolderReply::failure(ErrorCode::Failed, &long);
        assert!(failure.message.len() <= MAX_MESSAGE);
        assert!(failure.message.chars().all(|c| c == 'é'));
        assert!(HolderReply::decode(&failure.encode().expect("fits")).is_ok());
        let exact = "m".repeat(MAX_MESSAGE);
        assert_eq!(HolderReply::failure(ErrorCode::Busy, &exact).message, exact);
    }

    #[test]
    fn an_unknown_code_or_a_code_on_a_success_is_refused() {
        let mut failure = HolderReply::failure(ErrorCode::Locked, "x")
            .encode()
            .expect("fits");
        // The code text starts after the ok byte and its 2-byte length: "locked" -> "lockeD".
        failure[3 + 5] = b'D';
        assert!(HolderReply::decode(&failure).is_err());
        let mut success = reply().encode().expect("fits");
        success[2] = 1; // a code of one byte on a success
        assert!(HolderReply::decode(&success).is_err());
    }

    #[test]
    fn an_approve_with_a_second_reading_of_its_id_is_refused() {
        let base = HolderRequest {
            uid: 1,
            gid: 1,
            pid: 0,
            request: Request::Approve {
                id: 7,
                decision: Decision::Once,
                polkit: false,
            },
        };
        let good = base.encode().expect("encodes");
        assert_eq!(HolderRequest::decode(&good), Ok(base));
        for text in [
            "once:07",
            "once:+7",
            "once:",
            "maybe:7",
            "once7",
            "once:9223372036854775808",
        ] {
            let mut bytes = good[..good.len() - "once:7".len() - 2].to_vec();
            bytes.extend_from_slice(&u16::try_from(text.len()).expect("short").to_be_bytes());
            bytes.extend_from_slice(text.as_bytes());
            assert!(HolderRequest::decode(&bytes).is_err(), "{text}");
        }
    }
}
