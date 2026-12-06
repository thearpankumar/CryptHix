//! One signed POST over TLS to one destination. Nothing else: the sender reads a status line and
//! throws the rest of the reply away, so there is no parser of a server's answer beyond that line.
//!
//! The certificate is checked against the host of the URL on every connection, no redirect is
//! followed, and the address dialled is the one that passed [`addr_allowed`]
//! (`super::target::addr_allowed`), so a name that resolves to the cloud metadata address is
//! refused whatever the URL said (T-59, M4).

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crypthix_crypto::tls::TlsError;
pub use crypthix_crypto::tls::{BadRoot, TlsTrust};

use super::sign::SignedHeaders;
use super::target::{AddrPolicy, Target, addr_allowed};

/// The longest status line and header line read from a reply.
pub const MAX_REPLY_LINE: usize = 8 * 1024;

/// Time limits of one send. Every wait has a limit of seconds (R-151): the three below are
/// per step, and `total` is for the whole send, so a server that answers one byte at a time,
/// a name with many dead addresses or a handshake that drips cannot hold the sender longer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Timeouts {
    /// To resolve the name and to connect to one address.
    pub connect: Duration,
    /// Each read or write.
    pub io: Duration,
    /// The whole send, from the name lookup to the end of the status line.
    pub total: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            io: Duration::from_secs(15),
            total: Duration::from_secs(60),
        }
    }
}

/// What a send may do: which addresses it may dial and how long it may take.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    /// Which addresses may be dialled.
    pub policy: AddrPolicy,
    /// The time limits.
    pub timeouts: Timeouts,
}

/// Why a send failed. Nothing here carries what the server said.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SendError {
    /// The name did not resolve.
    Resolve,
    /// Every address the name gave is one the sender never dials.
    Address,
    /// No connection was made.
    Connect,
    /// The handshake failed: untrusted or mismatched certificate, or not TLS at all.
    Tls,
    /// A read or write failed or timed out.
    Io,
    /// The reply is not an HTTP status line within [`MAX_REPLY_LINE`] bytes.
    Reply,
    /// The server answered with a status that is not 2xx (a redirect is not followed).
    Status(u16),
}

/// A signed notice to post.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Where.
    pub target: &'a Target,
    /// The three headers of [`sign`](super::sign::sign).
    pub headers: &'a SignedHeaders,
    /// The body, as signed.
    pub body: &'a [u8],
}

/// A socket that stops at the sender's deadline: before every read and write it sets the
/// socket's timeout to what is left of the whole send, so no wait outlives the deadline.
struct Deadlined {
    socket: TcpStream,
    deadline: Instant,
    io: Duration,
}

impl Deadlined {
    fn arm(&self) -> io::Result<()> {
        let left = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        let limit = left.min(self.io);
        self.socket.set_read_timeout(Some(limit))?;
        self.socket.set_write_timeout(Some(limit))
    }
}

impl Read for Deadlined {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.arm()?;
        self.socket.read(buffer)
    }
}

impl Write for Deadlined {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.arm()?;
        self.socket.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

/// The addresses of `host`, looked up on a thread of its own so that a resolver that does not
/// answer cannot hold the sender past `within`.
// shortcut: a lookup that never returns leaves its thread behind until the resolver gives up;
// move to a resolver with its own timeout if a daemon ever sees that.
fn resolve(host: &str, port: u16, within: Duration) -> Result<Vec<SocketAddr>, SendError> {
    let (tx, rx) = mpsc::channel();
    let host = host.to_owned();
    thread::Builder::new()
        .name("crypthix-resolve".to_owned())
        .spawn(move || {
            let found = (host.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect::<Vec<_>>);
            let _ = tx.send(found);
        })
        .map_err(|_| SendError::Resolve)?;
    match rx.recv_timeout(within) {
        Ok(Ok(found)) if !found.is_empty() => Ok(found),
        _ => Err(SendError::Resolve),
    }
}

/// Posts `request` and returns the 2xx status.
///
/// # Errors
///
/// A [`SendError`].
pub fn send(trust: &TlsTrust, request: &Request<'_>, limits: Limits) -> Result<u16, SendError> {
    let Limits { policy, timeouts } = limits;
    let started = Instant::now();
    let deadline = started + timeouts.total;
    let left = |at: Instant| deadline.saturating_duration_since(at);
    let target = request.target;
    let resolved = resolve(
        &target.host,
        target.port,
        left(started).min(timeouts.connect),
    )?;
    // The address checked is the address dialled, so a name cannot change under the check.
    let allowed: Vec<_> = resolved
        .into_iter()
        .filter(|addr| addr_allowed(addr.ip(), policy))
        .collect();
    if allowed.is_empty() {
        return Err(SendError::Address);
    }
    let socket = allowed
        .iter()
        .find_map(|addr| {
            let remaining = left(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            TcpStream::connect_timeout(addr, remaining.min(timeouts.connect)).ok()
        })
        .ok_or(SendError::Connect)?;
    let stream = Deadlined {
        socket,
        deadline,
        io: timeouts.io,
    };
    let mut tls = trust
        .connect(&target.host, stream)
        .map_err(|error| match error {
            TlsError::Io => SendError::Io,
            _ => SendError::Tls,
        })?;
    tls.write_all(&request_bytes(request))
        .and_then(|()| tls.flush())
        .map_err(|_| SendError::Io)?;
    let status = read_status(&mut tls)?;
    tls.close();
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(SendError::Status(status))
    }
}

fn request_bytes(request: &Request<'_>) -> Vec<u8> {
    let target = request.target;
    let host = if target.host.contains(':') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    let authority = if target.port == 443 {
        host
    } else {
        format!("{host}:{}", target.port)
    };
    let headers = request.headers;
    let mut bytes = format!(
        "POST {} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: crypthix\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\
         X-CryptHix-Id: {}\r\nX-CryptHix-Timestamp: {}\r\nX-CryptHix-Signature: {}\r\n\
         Connection: close\r\n\r\n",
        target.path,
        request.body.len(),
        headers.id,
        headers.timestamp,
        headers.signature,
    )
    .into_bytes();
    bytes.extend_from_slice(request.body);
    bytes
}

/// Reads the status line, at most [`MAX_REPLY_LINE`] bytes of it, and nothing after it. Public
/// for the fuzz target: it is the one reader of a server's bytes.
///
/// # Errors
///
/// [`SendError::Reply`] for anything but `HTTP/1.0 ` or `HTTP/1.1 `, three digits of 100 to 599
/// and a space or the end of the line; [`SendError::Io`] for a read that timed out.
pub fn read_status(stream: &mut impl Read) -> Result<u16, SendError> {
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(1) => {
                if byte[0] == b'\n' {
                    break;
                }
                line.push(byte[0]);
                if line.len() > MAX_REPLY_LINE {
                    return Err(SendError::Reply);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(SendError::Io);
            }
            Ok(_) | Err(_) => return Err(SendError::Reply),
        }
    }
    parse_status_line(&line).ok_or(SendError::Reply)
}

fn parse_status_line(line: &[u8]) -> Option<u16> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
    let digits = rest.get(..3)?;
    if !digits.iter().all(u8::is_ascii_digit) || rest.get(3).is_some_and(|byte| *byte != b' ') {
        return None;
    }
    let status = u16::from(digits[0] - b'0') * 100
        + u16::from(digits[1] - b'0') * 10
        + u16::from(digits[2] - b'0');
    (100..600).contains(&status).then_some(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_lines_are_read_strictly() {
        assert_eq!(parse_status_line(b"HTTP/1.1 204 No Content\r"), Some(204));
        assert_eq!(parse_status_line(b"HTTP/1.0 200"), Some(200));
        for bad in [
            &b"HTTP/2 200 OK"[..],
            b"HTTP/1.1 20 OK",
            b"HTTP/1.1 2000 OK",
            b"HTTP/1.1 abc OK",
            b"HTTP/1.1 099 x",
            b"HTTP/1.1 600 x",
            b"http/1.1 200 OK",
            b"",
            b"\xff\xfe",
        ] {
            assert_eq!(parse_status_line(bad), None, "{bad:?}");
        }
    }
}
