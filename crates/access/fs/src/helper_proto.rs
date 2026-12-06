//! The helper's wire protocol: the one thing it is asked, in the fewest bytes (M-21, M-29).
//!
//! A request is `version, operation, user, group, path length, path`: mount the vault of `user` at
//! `path`, or take down the mount the helper made for `user` at `path`. Nothing else can be
//! said: no mount option, no file system type, no source. The reply is one status byte, and a
//! successful mount carries the `/dev/fuse` descriptor.

use std::fmt;

/// The most bytes of a path.
pub const MAX_PATH: usize = 4096;
/// The most bytes of a request.
pub const MAX_REQUEST: usize = 1 + 1 + 4 + 4 + 2 + MAX_PATH;
/// The most bytes of a reply.
pub const MAX_REPLY: usize = 1;

const VERSION: u8 = 1;

/// What is asked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Operation {
    /// Mount the vault of the user at the path and hand over the descriptor.
    Mount,
    /// Unmount what the helper mounted for the user at the path.
    Unmount,
}

/// A request.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Request {
    /// What is asked.
    pub operation: Operation,
    /// The human whose vault it is.
    pub user: u32,
    /// The group the human's processes run with: the mount lets in only a process whose user
    /// and group are these.
    pub group: u32,
    /// The mount point: absolute, with no empty, `.` or `..` component and no NUL.
    pub path: Vec<u8>,
}

/// Why a request is not one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadRequest;

impl fmt::Display for BadRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a request the helper takes")
    }
}

impl std::error::Error for BadRequest {}

/// The answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    /// Done; a mount carries the descriptor.
    Ok,
    /// The bytes were not a request.
    BadRequest,
    /// The caller is not the daemon.
    NotAllowed,
    /// The user has no vault folder the daemon owns.
    NoVault,
    /// The mount point is not one the user may mount on.
    BadMountpoint,
    /// The system refused the mount.
    MountFailed,
    /// No such mount of the helper's for that user and path.
    NotMounted,
    /// The helper has no BPF guard to answer a question about, or could not read it.
    NoGuard,
}

impl Status {
    /// The byte.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::BadRequest => 1,
            Self::NotAllowed => 2,
            Self::NoVault => 3,
            Self::BadMountpoint => 4,
            Self::MountFailed => 5,
            Self::NotMounted => 6,
            Self::NoGuard => 7,
        }
    }

    /// The status of a byte.
    ///
    /// # Errors
    ///
    /// [`BadRequest`] for a byte that is none.
    pub const fn from_code(code: u8) -> Result<Self, BadRequest> {
        Ok(match code {
            0 => Self::Ok,
            1 => Self::BadRequest,
            2 => Self::NotAllowed,
            3 => Self::NoVault,
            4 => Self::BadMountpoint,
            5 => Self::MountFailed,
            6 => Self::NotMounted,
            7 => Self::NoGuard,
            _ => return Err(BadRequest),
        })
    }
}

/// Whether `path` can name a mount point: absolute, at most [`MAX_PATH`] bytes, no NUL, and no
/// empty, `.` or `..` component (so no trailing slash, and not the root).
#[must_use]
pub fn valid_path(path: &[u8]) -> bool {
    let Some(rest) = path.strip_prefix(b"/") else {
        return false;
    };
    path.len() <= MAX_PATH
        && !path.contains(&0)
        && rest
            .split(|byte| *byte == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b"..")
}

impl Request {
    /// The bytes.
    ///
    /// # Errors
    ///
    /// [`BadRequest`] for what [`decode`](Self::decode) would refuse: a request is never
    /// written that the helper would not read.
    pub fn encode(&self) -> Result<Vec<u8>, BadRequest> {
        if self.user == 0 || self.group == 0 || !valid_path(&self.path) {
            return Err(BadRequest);
        }
        let length = u16::try_from(self.path.len()).map_err(|_| BadRequest)?;
        let mut out = vec![
            VERSION,
            match self.operation {
                Operation::Mount => 1,
                Operation::Unmount => 2,
            },
        ];
        out.extend_from_slice(&self.user.to_be_bytes());
        out.extend_from_slice(&self.group.to_be_bytes());
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&self.path);
        Ok(out)
    }

    /// Reads the bytes: exactly what [`encode`](Self::encode) writes. The length is checked
    /// before the path is taken.
    ///
    /// # Errors
    ///
    /// [`BadRequest`] for a wrong version, operation or length, a user of 0, a path that is
    /// not absolute or has an empty, `.` or `..` component or a NUL, and bytes after the path.
    pub fn decode(bytes: &[u8]) -> Result<Self, BadRequest> {
        let [
            version,
            operation,
            u0,
            u1,
            u2,
            u3,
            g0,
            g1,
            g2,
            g3,
            l0,
            l1,
            path @ ..,
        ] = bytes
        else {
            return Err(BadRequest);
        };
        let operation = match (*version, *operation) {
            (VERSION, 1) => Operation::Mount,
            (VERSION, 2) => Operation::Unmount,
            _ => return Err(BadRequest),
        };
        let user = u32::from_be_bytes([*u0, *u1, *u2, *u3]);
        let group = u32::from_be_bytes([*g0, *g1, *g2, *g3]);
        let length = usize::from(u16::from_be_bytes([*l0, *l1]));
        // The length comes before the path is looked at, and must be exactly what follows.
        if user == 0 || group == 0 || length > MAX_PATH || path.len() != length || !valid_path(path)
        {
            return Err(BadRequest);
        }
        Ok(Self {
            operation,
            user,
            group,
            path: path.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(path: &[u8]) -> Request {
        Request {
            operation: Operation::Mount,
            user: 1000,
            group: 100,
            path: path.to_vec(),
        }
    }

    #[test]
    fn a_request_round_trips_with_the_bytes_of_the_table() {
        let bytes = request(b"/home/u/vault").encode().expect("encodes");
        assert_eq!(&bytes[..12], [1, 1, 0, 0, 3, 0xe8, 0, 0, 0, 100, 0, 13]);
        assert_eq!(&bytes[12..], b"/home/u/vault");
        assert_eq!(Request::decode(&bytes), Ok(request(b"/home/u/vault")));
        let unmount = Request {
            operation: Operation::Unmount,
            ..request(b"/m")
        };
        let bytes = unmount.encode().expect("encodes");
        assert_eq!(bytes[1], 2);
        assert_eq!(Request::decode(&bytes), Ok(unmount));
    }

    #[test]
    fn what_the_helper_does_not_read_is_never_written() {
        for path in [
            &b""[..],
            b"relative",
            b"/a//b",
            b"/a/./b",
            b"/a/..",
            b"/../a",
            b"/a/",
            b"/a\0b",
            b"/",
        ] {
            assert_eq!(request(path).encode(), Err(BadRequest), "{path:?}");
        }
        let mut zero = request(b"/a");
        zero.user = 0;
        assert_eq!(zero.encode(), Err(BadRequest));
        let mut zero = request(b"/a");
        zero.group = 0;
        assert_eq!(zero.encode(), Err(BadRequest));
        let longest = [b"/".to_vec(), vec![b'a'; MAX_PATH - 1]].concat();
        assert_eq!(request(&longest).encode().map(|b| b.len()), Ok(MAX_REQUEST));
        let one_more = [b"/".to_vec(), vec![b'a'; MAX_PATH]].concat();
        assert_eq!(request(&one_more).encode(), Err(BadRequest));
    }

    #[test]
    fn every_byte_of_a_request_is_checked_on_decode() {
        let good = request(b"/home/u/vault").encode().expect("encodes");
        let mut bad = good.clone();
        bad[0] = 2;
        assert_eq!(Request::decode(&bad), Err(BadRequest), "version");
        let mut bad = good.clone();
        bad[1] = 3;
        assert_eq!(Request::decode(&bad), Err(BadRequest), "operation");
        let mut bad = good.clone();
        bad[1] = 0;
        assert_eq!(Request::decode(&bad), Err(BadRequest));
        let mut bad = good.clone();
        bad[2..6].copy_from_slice(&[0, 0, 0, 0]);
        assert_eq!(Request::decode(&bad), Err(BadRequest), "user 0");
        let mut bad = good.clone();
        bad[6..10].copy_from_slice(&[0, 0, 0, 0]);
        assert_eq!(Request::decode(&bad), Err(BadRequest), "group 0");
        // The length field against the bytes: short, long, and trailing bytes.
        let mut bad = good.clone();
        bad[11] = 14;
        assert_eq!(Request::decode(&bad), Err(BadRequest));
        let mut bad = good.clone();
        bad[11] = 12;
        assert_eq!(Request::decode(&bad), Err(BadRequest));
        let mut bad = good.clone();
        bad.push(b'x');
        assert_eq!(Request::decode(&bad), Err(BadRequest));
        assert_eq!(Request::decode(&good[..11]), Err(BadRequest));
        assert_eq!(Request::decode(&[]), Err(BadRequest));
        // A length over the limit is refused before the path is looked at.
        let mut huge = vec![1, 1, 0, 0, 3, 0xe8, 0, 0, 0, 100, 0x10, 0x01];
        huge.extend(vec![b'a'; 4097]);
        assert_eq!(Request::decode(&huge), Err(BadRequest));
        // Paths that break the rules.
        for path in [
            &b"relative"[..],
            b"/a//b",
            b"/a/./b",
            b"/a/..",
            b"/a/",
            b"/a\0b",
        ] {
            let mut bytes = vec![1, 1, 0, 0, 3, 0xe8, 0, 0, 0, 100];
            bytes.extend_from_slice(&u16::try_from(path.len()).unwrap().to_be_bytes());
            bytes.extend_from_slice(path);
            assert_eq!(Request::decode(&bytes), Err(BadRequest), "{path:?}");
        }
    }

    #[test]
    fn statuses_round_trip_and_unknown_bytes_are_refused() {
        for status in [
            Status::Ok,
            Status::BadRequest,
            Status::NotAllowed,
            Status::NoVault,
            Status::BadMountpoint,
            Status::MountFailed,
            Status::NotMounted,
            Status::NoGuard,
        ] {
            assert_eq!(Status::from_code(status.code()), Ok(status));
        }
        assert_eq!(Status::from_code(8), Err(BadRequest));
        assert_eq!(Status::from_code(255), Err(BadRequest));
    }
}
