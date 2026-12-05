//! The signed vault root (format spec 14).
//!
//! A root file is read in three steps that the types enforce. [`ParsedRoot::parse`] reads the
//! preamble, the file type, the config's feature bits and the envelope (FS-79 step 1) and
//! trusts nothing. [`ParsedRoot::verify`] runs steps 2 to 5: the signer's certificate and the
//! signature over the raw body, the decode and the binding to the certificate, the config, the
//! device set, the signer's place in it and the active epoch, and monotonicity against a
//! [`LastAccepted`]. Only then is there a [`VerifiedRoot`], whose clear fields can be used.
//! [`VerifiedRoot::open`] opens the sealed part (step 6) into an [`OpenedRoot`], which holds
//! the typed roots of the four trees. [`seal_root`] writes one and reads it back through the same
//! checks. The config, certificate, device set and active epoch are inputs from the key
//! hierarchy (E6); see [`VerifiedConfig`], [`VerifiedCertificate`], [`VerifiedDeviceSet`] and
//! [`ActiveEpoch`].

mod epoch_policy;
pub(crate) mod fields;
mod inputs;
mod last_accepted;
mod opened_root;
mod parsed_root;
mod root_content;
mod seal_root;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
mod verified_root;

pub use epoch_policy::{
    RotationPolicy, advance_set, live_epochs, oldest_live_epoch, retired_epochs, rotated_set,
    rotation_due,
};
pub use inputs::{
    ActiveEpoch, CAPABILITY_ADMIN, CAPABILITY_SIGN_LOG, CAPABILITY_SIGN_MANIFEST,
    CAPABILITY_SIGN_ROOT, ConfigFacts, DeviceSetEntry, DeviceSetFacts, DeviceStatus, RootInputs,
    VerifiedCertificate, VerifiedConfig, VerifiedDeviceSet,
};
pub use last_accepted::{AcceptedRoot, Chain, LastAccepted};
pub use opened_root::OpenedRoot;
pub use parsed_root::ParsedRoot;
pub use root_content::{
    DeviceName, EpochEntry, EpochState, MAX_DEVICE_NAMES, MAX_EPOCHS, MAX_SNAPSHOTS,
    MAX_SUPERSEDED_SHARE_SETS, RootContent, SnapshotSet, SupersededShareSet,
};
pub use seal_root::{Predecessor, RootDraft, SealedRoot, seal_root};
pub use verified_root::VerifiedRoot;
