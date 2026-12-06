//! The daemon's side of the helper's protocol: one request, one answer.

use std::error::Error;
use std::fmt;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crypthix_api::fds;

use crate::guard_proto::Query;
use crate::helper_proto::{MAX_REPLY, Operation, Request, Status};

/// How long the helper may take to answer.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// Why a request failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum ClientError {
    /// The socket.
    Io(io::Error),
    /// The helper refused, with its reason.
    Refused(Status),
    /// The helper answered with something that is not an answer.
    Garbled,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "the helper's socket failed: {error}"),
            Self::Refused(status) => write!(f, "the helper refused: {status:?}"),
            Self::Garbled => f.write_str("the helper's answer was not an answer"),
        }
    }
}

impl Error for ClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Refused(_) | Self::Garbled => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Asks the helper at `socket` to mount the vault of `user` at `path`; returns the `/dev/fuse`
/// descriptor that serves the mount.
///
/// # Errors
///
/// [`ClientError`].
pub fn request_mount(
    socket: &Path,
    user: u32,
    group: u32,
    path: &[u8],
) -> Result<OwnedFd, ClientError> {
    let request = Request {
        operation: Operation::Mount,
        user,
        group,
        path: path.to_vec(),
    };
    match call(socket, &request)? {
        (Status::Ok, Some(device)) => Ok(device),
        (Status::Ok, None) => Err(ClientError::Garbled),
        (status, _) => Err(ClientError::Refused(status)),
    }
}

fn call(socket: &Path, request: &Request) -> Result<(Status, Option<OwnedFd>), ClientError> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    ask(&stream, request)
}

/// Asks the helper to take down the mount of `user` at `path`.
///
/// # Errors
///
/// [`ClientError`].
pub fn request_unmount(
    socket: &Path,
    user: u32,
    group: u32,
    path: &[u8],
) -> Result<(), ClientError> {
    let request = Request {
        operation: Operation::Unmount,
        user,
        group,
        path: path.to_vec(),
    };
    match call(socket, &request)? {
        (Status::Ok, None) => Ok(()),
        (Status::Ok, Some(_)) => Err(ClientError::Garbled),
        (status, _) => Err(ClientError::Refused(status)),
    }
}

/// Registers the calling process as the key holder, the one process the helper takes mounts from.
///
/// # Errors
///
/// [`ClientError`]: the helper cannot be reached, or another key holder is alive.
pub fn register_holder(socket: &Path) -> Result<(), ClientError> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    fds::send_frame(&stream, &Query::RegisterHolder.encode(), &[])?;
    match read_answer(&stream)? {
        (Status::Ok, None) => Ok(()),
        (Status::Ok, Some(_)) => Err(ClientError::Garbled),
        (status, _) => Err(ClientError::Refused(status)),
    }
}

/// Reads the helper's answer on `stream`.
///
/// # Errors
///
/// [`ClientError`]: a reply that is not exactly one status byte, or a descriptor that comes
/// with anything but a successful mount.
pub fn read_answer(stream: &UnixStream) -> Result<(Status, Option<OwnedFd>), ClientError> {
    let (body, mut descriptors) =
        fds::recv_frame(stream, MAX_REPLY, 1).map_err(|_| ClientError::Garbled)?;
    let [code] = body.as_slice() else {
        return Err(ClientError::Garbled);
    };
    let status = Status::from_code(*code).map_err(|_| ClientError::Garbled)?;
    // A descriptor comes with a successful mount and with nothing else; one too many ends here
    // (every descriptor received is closed when it is dropped).
    if descriptors.len() > 1 || (status != Status::Ok && !descriptors.is_empty()) {
        return Err(ClientError::Garbled);
    }
    Ok((status, descriptors.pop()))
}

/// The answer to a request on an open stream.
///
/// # Errors
///
/// [`ClientError`].
pub fn ask(
    stream: &UnixStream,
    request: &Request,
) -> Result<(Status, Option<OwnedFd>), ClientError> {
    let body = request.encode().map_err(|_| ClientError::Garbled)?;
    fds::send_frame(stream, &body, &[])?;
    read_answer(stream)
}
