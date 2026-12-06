//! The TLS client of the webhook sender (M4): one checked connection over a stream the caller
//! already made.
//!
//! The certificate is checked against the host name on every connection, with the web PKI roots
//! compiled into the build or with the roots the owner gave for a private CA. TLS 1.2 and 1.3
//! only, no client certificate. The provider is `ring`, which has no post-quantum key exchange;
//! the notices are redacted and signed (threat model R-148).
//!
//! The stream is the caller's, so the caller's own socket timeouts and deadline apply to every
//! read and write of the handshake too.

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Whom a connection trusts to vouch for a certificate.
#[derive(Clone)]
pub struct TlsTrust(Arc<ClientConfig>);

/// A root certificate that did not load.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadRoot;

/// Why a connection was not made.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TlsError {
    /// The host is not a name or an address a certificate can be checked against.
    Name,
    /// The handshake failed: an untrusted or mismatched certificate, or not TLS at all.
    Handshake,
    /// A read or write of the handshake timed out or failed.
    Io,
}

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

    /// Only these roots, each a DER certificate: a private CA of a SIEM, or the one of a test.
    ///
    /// # Errors
    ///
    /// [`BadRoot`] if no root is given or one does not load, so a typo never leaves a store that
    /// trusts less than the owner meant, or nothing.
    pub fn with_roots(roots: &[Vec<u8>]) -> Result<Self, BadRoot> {
        if roots.is_empty() {
            return Err(BadRoot);
        }
        let mut store = RootCertStore::empty();
        for root in roots {
            store
                .add(CertificateDer::from(root.clone()))
                .map_err(|_| BadRoot)?;
        }
        Ok(Self::from_store(store))
    }

    /// Runs the handshake with `host` over `stream` and returns the encrypted stream.
    ///
    /// # Errors
    ///
    /// A [`TlsError`]; a timeout of the stream is [`TlsError::Io`].
    pub fn connect<S: Read + Write>(
        &self,
        host: &str,
        mut stream: S,
    ) -> Result<TlsStream<S>, TlsError> {
        let name = match host.parse::<IpAddr>() {
            Ok(ip) => ServerName::IpAddress(ip.into()),
            Err(_) => ServerName::try_from(host.to_owned()).map_err(|_| TlsError::Name)?,
        };
        let mut connection =
            ClientConnection::new(self.0.clone(), name).map_err(|_| TlsError::Handshake)?;
        while connection.is_handshaking() {
            connection
                .complete_io(&mut stream)
                .map_err(|error| match error.kind() {
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => TlsError::Io,
                    _ => TlsError::Handshake,
                })?;
        }
        Ok(TlsStream(StreamOwned::new(connection, stream)))
    }
}

/// An encrypted stream whose peer's certificate was checked.
pub struct TlsStream<S: Read + Write>(StreamOwned<ClientConnection, S>);

impl<S: Read + Write> TlsStream<S> {
    /// Sends the close notice, best effort: the caller closes the connection either way.
    pub fn close(&mut self) {
        self.0.conn.send_close_notify();
        let _ = self.0.flush();
    }
}

impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl<S: Read + Write> Write for TlsStream<S> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
