//! The inspector's input (M-75, R-160): the five-byte request the decider sends to the process
//! that opens a caller's guarded `/proc` files. No input panics; a request that reads re-encodes
//! to exactly its bytes, names a file of the closed list and a process ID of 1 to `i32::MAX`; and
//! the loop that serves the channel opens a file exactly when the one read is such a request:
//! another length, an unknown file, a process ID out of range, or a descriptor attached is
//! refused with the status byte for it and opens nothing.

use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use crypthix_hardening::proc_inspect::{ProcFile, REQUEST_LEN, Request, serve_with};

/// Runs the input.
///
/// # Panics
///
/// When a property fails: that is the finding.
pub fn inspector_request(data: &[u8]) {
    let decoded = Request::decode(data);
    if let Ok(request) = decoded {
        assert_eq!(data.len(), REQUEST_LEN);
        assert_eq!(request.encode().as_slice(), data);
        assert!(request.pid >= 1 && i32::try_from(request.pid).is_ok());
        assert!(ProcFile::ALL.contains(&request.file));
        assert_eq!(ProcFile::from_code(request.file.code()), Some(request.file));
        assert!(
            !request.file.name().contains("..") && !request.file.name().starts_with('/'),
            "a name that leaves the process's folder"
        );
    }
    // The channel: the input as one message, then the end of the stream.
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    if ours.set_nonblocking(true).is_err() || (&ours).write_all(data).is_err() {
        // A message past the socket's buffer is not one the loop reads in one piece.
        return;
    }
    ours.shutdown(std::net::Shutdown::Write).expect("shutdown");
    let mut opened = Vec::new();
    let result = serve_with(&theirs, |request| {
        opened.push(request);
        Ok(OwnedFd::from(
            std::fs::File::open("/dev/null").expect("/dev/null"),
        ))
    });
    match (decoded, data.is_empty()) {
        (Ok(request), _) => {
            assert!(result.is_ok(), "{result:?}");
            assert_eq!(opened, [request]);
        }
        (Err(_), true) => assert!(result.is_ok() && opened.is_empty()),
        (Err(_), false) => {
            assert!(result.is_err(), "a message that is no request was served");
            assert!(opened.is_empty(), "a file was opened for it");
        }
    }
}
