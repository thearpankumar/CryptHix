use crypthix_types::id::DeviceId;

use super::VerifyingKey;

/// A public key that a verified certificate holds for one device with a capability: what a
/// reader checks a signature against, and the device an entry that it signs must name.
#[derive(Clone, Copy, Debug)]
pub struct CertifiedSigner {
    /// The certificate's `sig_pk`.
    pub key: VerifyingKey,
    /// The certificate's `device_id`.
    pub device_id: DeviceId,
}
