//! The daemon's side of the helper's questions about its BPF guard (see [`crate::guard_proto`]): one
//! question, one answer, on a socket the helper checks the peer of before it reads a byte.
//! The daemon never calls `bpf()`: what the guard shows reaches it only through here.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crypthix_api::fds;
use crypthix_hardening::bpf::exec_check::ExecRecords;
use crypthix_hardening::bpf::layout::ExecRecord;
use crypthix_hardening::bpf::telemetry::Snapshot;

use crate::guard_proto::{MAX_QUERY_REPLY, Query, decode_record, decode_status};
use crate::helper_client::{ClientError, TIMEOUT};
use crate::helper_proto::Status;

/// Sends `query` and returns the payload of an answer of status `Ok`.
fn ask(socket: &Path, query: &Query) -> Result<Vec<u8>, ClientError> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    fds::send_frame(&stream, &query.encode(), &[])?;
    let (body, descriptors) =
        fds::recv_frame(&stream, MAX_QUERY_REPLY, 0).map_err(|_| ClientError::Garbled)?;
    let Some((code, payload)) = body.split_first() else {
        return Err(ClientError::Garbled);
    };
    if !descriptors.is_empty() {
        return Err(ClientError::Garbled);
    }
    match Status::from_code(*code).map_err(|_| ClientError::Garbled)? {
        Status::Ok => Ok(payload.to_vec()),
        status => Err(ClientError::Refused(status)),
    }
}

/// Whether the helper vouches for its guard, and if not, why.
///
/// # Errors
///
/// [`ClientError`] when the helper cannot be reached or does not answer: a daemon that cannot
/// ask has no guard to show.
pub fn guard_status(socket: &Path) -> Result<(bool, String), ClientError> {
    decode_status(&ask(socket, &Query::GuardStatus)?).map_err(|_| ClientError::Garbled)
}

/// The exec-time record of the process `tgid` that started at `start_ticks`.
///
/// # Errors
///
/// [`ClientError`].
pub fn exec_record(
    socket: &Path,
    tgid: u32,
    start_ticks: u64,
) -> Result<Option<ExecRecord>, ClientError> {
    let payload = ask(socket, &Query::ExecRecord { tgid, start_ticks })?;
    decode_record(&payload).map_err(|_| ClientError::Garbled)
}

/// What the telemetry saw since the last question.
///
/// # Errors
///
/// [`ClientError`].
pub fn telemetry(socket: &Path) -> Result<Snapshot, ClientError> {
    Snapshot::from_bytes(&ask(socket, &Query::Telemetry)?).map_err(|_| ClientError::Garbled)
}

/// The helper as a source of exec-time records for the resolver.
#[derive(Clone, Debug)]
pub struct HelperRecords {
    socket: PathBuf,
}

impl HelperRecords {
    /// Records from the helper listening at `socket`.
    #[must_use]
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

impl ExecRecords for HelperRecords {
    fn record(&self, tgid: u32, start_ticks: u64) -> Result<Option<ExecRecord>, String> {
        exec_record(&self.socket, tgid, start_ticks).map_err(|e| e.to_string())
    }
}
