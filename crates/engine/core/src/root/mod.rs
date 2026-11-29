//! The signed vault root (format spec 14).

mod fields;
mod inputs;
mod last_accepted;
mod opened_root;
mod parsed_root;
mod seal_root;
mod sealed;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
mod verified_root;

pub use inputs::{
    ActiveEpoch, CAPABILITY_SIGN_ROOT, ConfigFacts, DeviceSetEntry, DeviceSetFacts, DeviceStatus,
    RootInputs, VerifiedCertificate, VerifiedConfig, VerifiedDeviceSet,
};
pub use last_accepted::{AcceptedRoot, Chain, LastAccepted};
pub use opened_root::OpenedRoot;
pub use parsed_root::ParsedRoot;
pub use seal_root::{RootDraft, SealedRoot, seal_root};
pub use sealed::{DeviceName, EpochEntry, EpochState, RootContent, SupersededShareSet};
pub use verified_root::VerifiedRoot;
