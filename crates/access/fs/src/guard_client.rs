//! The daemon's side of the helper's questions about its BPF guard (see [`crate::guard_proto`]): one
//! question, one answer, on a socket the helper checks the peer of before it reads a byte.
//! The daemon never calls `bpf()`: what the guard shows reaches it only through here.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crypthix_api::fds;
use crypthix_hardening::bpf::exec_check::ExecRecords;
use crypthix_hardening::bpf::layout::ExecRecord;
use crypthix_hardening::bpf::telemetry::Snapshot;

use crate::guard_proto::{MAX_QUERY_REPLY, Query, decode_record, decode_status};
use crate::helper_client::ClientError;
use crate::helper_proto::Status;

/// How long the daemon waits for the helper to read a question or answer it. Short on purpose:
/// the heartbeat runs on the key holder's owner thread and the resolver's questions hold its
/// lock, and a helper that serves one connection at a time and is busy or wedged must cost a
/// second, not the ten of a mount's wait (M-28).
pub const GUARD_TIMEOUT: Duration = Duration::from_secs(1);

/// How long a source of records leaves the helper alone after it failed to answer.
pub const DOWN_FOR: Duration = Duration::from_secs(5);

/// Sends `query` and returns the payload of an answer of status `Ok`.
fn ask(socket: &Path, query: &Query) -> Result<Vec<u8>, ClientError> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(GUARD_TIMEOUT))?;
    stream.set_write_timeout(Some(GUARD_TIMEOUT))?;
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

/// Registers the calling process as the key holder, the one the helper takes mounts from.
///
/// # Errors
///
/// [`ClientError`]: the helper cannot be reached, or another key holder is alive.
pub fn register_holder(socket: &Path) -> Result<(), ClientError> {
    ask(socket, &Query::RegisterHolder).map(|_| ())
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
#[derive(Debug)]
pub struct HelperRecords {
    socket: PathBuf,
    // When the helper failed to answer, and so is not asked again before [`DOWN_FOR`] is over.
    down_since: Mutex<Option<Instant>>,
}

impl HelperRecords {
    /// Records from the helper listening at `socket`.
    #[must_use]
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            down_since: Mutex::new(None),
        }
    }
}

impl ExecRecords for HelperRecords {
    fn record(&self, tgid: u32, start_ticks: u64) -> Result<Option<ExecRecord>, String> {
        let mut down = self.down_since.lock().map_err(|_| "poisoned".to_owned())?;
        if down.is_some_and(|since| since.elapsed() < DOWN_FOR) {
            return Err("the helper did not answer a moment ago".to_owned());
        }
        let answer = exec_record(&self.socket, tgid, start_ticks);
        // A refusal is an answer; only a helper that cannot be reached or does not answer is down.
        *down = match &answer {
            Err(ClientError::Refused(_)) | Ok(_) => None,
            Err(_) => Some(Instant::now()),
        };
        answer.map_err(|e| e.to_string())
    }
}
