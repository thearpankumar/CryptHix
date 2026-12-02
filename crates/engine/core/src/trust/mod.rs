//! The files that tie a vault to its master key (format spec 13): the signed config, the device
//! certificates with their proof of possession and the device set.
//!
//! Each is read by one function that checks everything a reader owes it and returns the
//! verified type that [`root`](crate::root) and the manifest reader take as input:
//! [`ConfigFile::open`] gives a [`VerifiedConfig`](crate::root::VerifiedConfig),
//! [`VerifiedCertificate::open`](crate::root::VerifiedCertificate::open) a certificate and
//! [`VerifiedDeviceSet::open`](crate::root::VerifiedDeviceSet::open) a device set. Outside this
//! crate's tests and the test-only `vectors` feature nothing else makes those types, so a type
//! in a function's signature says its file was checked. The matching writers ([`seal_config`],
//! [`seal_certificate`], [`seal_device_set`]) read their file back through the same checks, so
//! they write only what a reader accepts.
//!
//! The files live here and not in `crypthix-keys` because the layer rules let an engine crate
//! depend on no other, and the root they feed is checked here. `crypthix-keys` supplies the
//! keys: the master signing key (FS-36), `K_cfg` from the root key and the device key (FS-37).

mod certificate;
mod config;
mod device_set;
mod envelope;
mod select;

pub use certificate::{CertificateParams, seal_certificate};
pub use config::{ConfigFile, ConfigParams, seal_config};
pub use device_set::{DeviceSetParams, seal_device_set};
pub use select::select_certificates;

#[cfg(test)]
mod tests;
