//! One signed POST over TLS to one destination. Nothing else: the sender reads a status line and
//! throws the rest of the reply away, so there is no parser of a server's answer beyond that line.
//!
//! The certificate is checked against the host of the URL on every connection, no redirect is
//! followed, and the address dialled is the one that passed [`addr_allowed`]
//! (`super::target::addr_allowed`), so a name that resolves to the cloud metadata address is
//! refused whatever the URL said (T-59, M4).

use std::sync::Arc;
use std::time::Duration;

use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use super::sign::SignedHeaders;
use super::target::{AddrPolicy, Target, addr_allowed};

/// The longest status line and header line read from a reply.
pub const MAX_REPLY_LINE: usize = 8 * 1024;

/// Whom the sender trusts to vouch for a destination's certificate.
#[derive(Clone)]
pub struct TlsTrust(Arc<ClientConfig>);

/// A root certificate that did not load.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadRoot;

impl TlsTrust {
    #[expect(
        deprecated,
        reason = "the ring provider has no post-quantum groups; the notices are redacted and signed, and R-148 records it"
    )]
    fn from_store(roots: RootCertStore) -> Self {
        // The ring provider supports rustls's default protocol versions (TLS 1.2 and 1.3), and
        // with no client certificate there is nothing else to fail.
        let builder =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("the ring provider supports the default versions");
        Self(Arc::new(
            builder.with_root_certificates(roots).with_no_client_auth(),
        ))
    }

    /// The web PKI roots compiled into the build.
    #[must_use]
    pub fn web_pki() -> Self {
        Self::from_store(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
    }

    /// Only these roots: a private CA of a SIEM, or the one of a test.
    ///
    /// # Errors
    ///
    /// [`BadRoot`] if no root is given or one does not load, so a typo never leaves a store that
    /// trusts less than the owner meant, or nothing.
    pub fn with_roots(roots: Vec<CertificateDer<'static>>) -> Result<Self, BadRoot> {
        if roots.is_empty() {
            return Err(BadRoot);
        }
        let mut store = RootCertStore::empty();
        for root in roots {
            store.add(root).map_err(|_| BadRoot)?;
        }
        Ok(Self::from_store(store))
    }
}

/// Time limits of one send.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Timeouts {
    /// To connect to one address.
    pub connect: Duration,
    /// Each read or write.
    pub io: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            io: Duration::from_secs(15),
        }
    }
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

/// Posts `request` and returns the 2xx status.
///
/// # Errors
///
/// A [`SendError`].
pub fn send(
    trust: &TlsTrust,
    request: &Request<'_>,
    (policy, timeouts): (AddrPolicy, Timeouts),
) -> Result<u16, SendError> {
    let target = request.target;
    let resolved: Vec<_> = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|_| SendError::Resolve)?
        .collect();
    if resolved.is_empty() {
        return Err(SendError::Resolve);
    }
    // The address checked is the address dialled, so a name cannot change under the check.
    let allowed: Vec<_> = resolved
        .into_iter()
        .filter(|addr| addr_allowed(addr.ip(), policy))
        .collect();
    if allowed.is_empty() {
        return Err(SendError::Address);
    }
    let mut socket = allowed
        .iter()
        .find_map(|addr| TcpStream::connect_timeout(addr, timeouts.connect).ok())
        .ok_or(SendError::Connect)?;
    socket
        .set_read_timeout(Some(timeouts.io))
        .and_then(|()| socket.set_write_timeout(Some(timeouts.io)))
        .map_err(|_| SendError::Io)?;
    let name = match target.host.parse::<IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => ServerName::try_from(target.host.clone()).map_err(|_| SendError::Tls)?,
    };
    let mut connection =
        ClientConnection::new(trust.0.clone(), name).map_err(|_| SendError::Tls)?;
    while connection.is_handshaking() {
        connection
            .complete_io(&mut socket)
            .map_err(|error| match error.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => SendError::Io,
                _ => SendError::Tls,
            })?;
    }
    let mut tls = StreamOwned::new(connection, socket);
    tls.write_all(&request_bytes(request))
        .and_then(|()| tls.flush())
        .map_err(|_| SendError::Io)?;
    let status = read_status(&mut tls)?;
    // Best effort: the connection is closed after the reply either way.
    tls.conn.send_close_notify();
    let _ = tls.flush();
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

/// Reads the status line, at most [`MAX_REPLY_LINE`] bytes of it, and nothing after it.
fn read_status(stream: &mut impl Read) -> Result<u16, SendError> {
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
