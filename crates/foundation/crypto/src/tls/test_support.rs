//! A TLS server on a stream the test accepted, with certificates made for the test, so the
//! sender's tests need no TLS crate of their own. Never part of a release build.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

/// A test CA and a leaf certificate it signed.
#[derive(Clone)]
pub struct TestPki {
    ca: Vec<u8>,
    config: Arc<ServerConfig>,
}

impl TestPki {
    /// A CA and a leaf for `names`, and for `127.0.0.1` when `with_loopback` is set.
    ///
    /// # Panics
    ///
    /// If the certificates cannot be made.
    #[must_use]
    #[expect(deprecated, reason = "the ring provider, as the client uses")]
    pub fn new(names: &[&str], with_loopback: bool) -> Self {
        let ca_key = KeyPair::generate().expect("key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "test ca");
        let ca = ca_params.self_signed(&ca_key).expect("ca");
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate().expect("key");
        let mut params = CertificateParams::new(
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
        .expect("params");
        if with_loopback {
            params
                .subject_alt_names
                .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        }
        let leaf = params.signed_by(&leaf_key, &issuer).expect("leaf");
        let config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(leaf.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
                )
                .expect("cert");
        Self {
            ca: ca.der().to_vec(),
            config: Arc::new(config),
        }
    }

    /// The CA's certificate in DER, for [`TlsTrust::with_roots`](crate::tls::TlsTrust::with_roots).
    #[must_use]
    pub fn ca(&self) -> Vec<u8> {
        self.ca.clone()
    }

    /// The server side of a TLS connection over `stream`; the handshake runs on the first read.
    ///
    /// # Errors
    ///
    /// [`io::Error`] if the connection cannot be set up.
    pub fn accept<S: Read + Write>(&self, stream: S) -> io::Result<ServerStream<S>> {
        let connection = ServerConnection::new(self.config.clone())
            .map_err(|error| io::Error::other(error.to_string()))?;
        Ok(ServerStream(StreamOwned::new(connection, stream)))
    }
}

/// The server's end of a connection.
pub struct ServerStream<S: Read + Write>(StreamOwned<ServerConnection, S>);

impl<S: Read + Write> Read for ServerStream<S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl<S: Read + Write> Write for ServerStream<S> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
