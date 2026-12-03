//! Standard output with no buffer of ours.
//!
//! `std::io::stdout()` keeps what it is given in a line buffer on the heap, which is neither
//! wiped nor locked and keeps the bytes of the last lines until the process ends. The recovery
//! share and the generated passphrase pass through the output, so the program writes straight
//! to a duplicate of descriptor 1: the bytes go from the caller's buffer to the kernel and leave
//! no copy of ours behind. (The pipe or terminal the reader holds is outside this program, R-32.)

use std::io::{self, Write};
use std::os::fd::OwnedFd;

/// Writes to a duplicate of standard output, one `write` call for each `write`.
#[derive(Debug)]
pub struct RawStdout {
    fd: OwnedFd,
}

impl RawStdout {
    /// Duplicates descriptor 1.
    ///
    /// # Errors
    ///
    /// The system's error.
    pub fn new() -> io::Result<Self> {
        let fd = rustix::io::dup(rustix::stdio::stdout()).map_err(io::Error::from)?;
        Ok(Self { fd })
    }
}

impl Write for RawStdout {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        rustix::io::write(&self.fd, bytes).map_err(io::Error::from)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
