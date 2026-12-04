//! The messages between the daemon's front process and its key holder (M-29).
//!
//! The front parses what callers send and passes on only what it understood, in this fixed
//! binary form; the key holder never sees a caller's bytes. Both directions are bounded and
//! exact: a length that does not match, an unknown operation or flag, or more than the limits
//! is refused.

use crate::request::{Field, MAX_PATH, Request};

/// The most fields of one reply.
pub const MAX_FIELDS: usize = 32;
/// The longest text in a reply.
pub const MAX_TEXT: usize = 4096;
/// The most bytes of one internal frame.
pub const MAX_FRAME: usize = 16 * 1024;

const VERSION: u8 = 1;
const MAX_KEY: usize = 64;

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
    /// What the caller asked.
    pub request: Request,
}

/// Why an internal message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InternalError;

impl HolderRequest {
    /// The bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (op, flag, path) = match &self.request {
            Request::Status => (1_u8, false, ""),
            Request::Unlock { recovery } => (2, *recovery, ""),
            Request::Lock => (3, false, ""),
            Request::Put { path, secret } => (4, *secret, path.as_str()),
            Request::Get { path } => (5, false, path.as_str()),
            Request::Verify => (6, false, ""),
            Request::Rotate => (7, false, ""),
        };
        let mut out = vec![VERSION];
        out.extend_from_slice(&self.uid.to_be_bytes());
        out.push(op);
        out.push(u8::from(flag));
        out.extend_from_slice(&u16::try_from(path.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(path.as_bytes());
        out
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
            _ => return Err(InternalError),
        };
        Ok(Self { uid, request })
    }
}

/// What the key holder answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderReply {
    /// Whether the request succeeded.
    pub ok: bool,
    /// A short code of a failure (empty on success).
    pub code: String,
    /// A text of a failure without secrets (empty on success).
    pub message: String,
    /// The fields of a success.
    pub fields: Vec<(String, Field)>,
}

impl HolderReply {
    /// The bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        fn text(out: &mut Vec<u8>, text: &str) {
            out.extend_from_slice(&u16::try_from(text.len()).unwrap_or(u16::MAX).to_be_bytes());
            out.extend_from_slice(text.as_bytes());
        }
        let mut out = vec![u8::from(self.ok)];
        text(&mut out, &self.code);
        text(&mut out, &self.message);
        out.push(u8::try_from(self.fields.len()).unwrap_or(u8::MAX));
        for (key, field) in &self.fields {
            out.push(u8::try_from(key.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(key.as_bytes());
            match field {
                Field::Str(s) => {
                    out.push(0);
                    text(&mut out, s);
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
        out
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
        let code = cursor.text()?;
        let message = cursor.text()?;
        let count = usize::from(cursor.u8()?);
        if count > MAX_FIELDS
            || (ok && (!code.is_empty() || !message.is_empty()))
            || (!ok && count > 0)
        {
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
            Request::Status,
            Request::Lock,
            Request::Verify,
            Request::Rotate,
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
            let message = HolderRequest { uid: 1234, request };
            assert_eq!(HolderRequest::decode(&message.encode()), Ok(message));
        }
    }

    #[test]
    fn a_request_of_any_other_shape_is_refused() {
        let good = HolderRequest {
            uid: 1,
            request: Request::Put {
                path: "ab".into(),
                secret: true,
            },
        }
        .encode();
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
                    decoded.encode(),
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
    fn a_path_at_the_limit_is_taken_and_one_above_is_not() {
        let at = |n: usize| {
            HolderRequest {
                uid: 1,
                request: Request::Get {
                    path: "a".repeat(n),
                },
            }
            .encode()
        };
        assert!(HolderRequest::decode(&at(MAX_PATH)).is_ok());
        assert!(HolderRequest::decode(&at(MAX_PATH + 1)).is_err());
    }

    fn reply() -> HolderReply {
        HolderReply {
            ok: true,
            code: String::new(),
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
            code: "failed".into(),
            message: "why".into(),
            fields: Vec::new(),
        };
        for r in [reply(), failure] {
            assert_eq!(HolderReply::decode(&r.encode()), Ok(r));
        }
    }

    #[test]
    fn a_reply_of_any_other_shape_is_refused() {
        let good = reply().encode();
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
            code: String::new(),
            message: String::new(),
            fields: (0..n).map(|i| (format!("k{i}"), Field::Int(1))).collect(),
        };
        assert!(HolderReply::decode(&with(MAX_FIELDS).encode()).is_ok());
        assert!(HolderReply::decode(&with(MAX_FIELDS + 1).encode()).is_err());
        let text = |n: usize| HolderReply {
            ok: false,
            code: "c".into(),
            message: "m".repeat(n),
            fields: Vec::new(),
        };
        assert!(HolderReply::decode(&text(MAX_TEXT).encode()).is_ok());
        assert!(HolderReply::decode(&text(MAX_TEXT + 1).encode()).is_err());
    }
}
