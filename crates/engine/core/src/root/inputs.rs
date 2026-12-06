//! What a root is checked against: the config, the certificate, the device set and the active
//! epoch. The first three are made by the `open` functions of [`trust`](crate::trust), which
//! check their files; the active epoch's key file is opened by the key hierarchy, which this
//! crate cannot call, so [`ActiveEpoch::from_verified`] says what its caller owes.

use std::fmt;

use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::sign::{CertifiedSigner, VerifyingKey};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{CertSeq, DeviceId, DeviceSetSeq, Epoch, RootSeq, VaultId};

use crate::manifest::ManifestSigner;
use crypthix_types::registry::{Features, FormatVersion, SuiteId};

/// Bit 0 of a certificate's `capabilities`: the device may sign roots (13.2).
pub const CAPABILITY_SIGN_ROOT: u64 = 1 << 0;
/// Bit 1 of a certificate's `capabilities`: the device may sign manifests (13.2).
pub const CAPABILITY_SIGN_MANIFEST: u64 = 1 << 1;
/// Bit 2 of a certificate's `capabilities`: the device may sign genome log entries (13.2, 15).
pub const CAPABILITY_SIGN_LOG: u64 = 1 << 2;
/// Bit 3 of a certificate's `capabilities`: the device may enrol and revoke devices (13.2).
pub const CAPABILITY_ADMIN: u64 = 1 << 3;

/// The facts of a vault config that a root is checked against (13.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ConfigFacts {
    /// The config's `vault_id`.
    pub vault_id: VaultId,
    /// `H(hash/file, config file)`, which every root names.
    pub config_hash: Hash32,
    /// The config's `format_version`.
    pub format_version: FormatVersion,
    /// The config's `min_format_version`.
    pub min_format_version: u16,
    /// The config's `suite_id`.
    pub suite_id: SuiteId,
    /// The config's `features`.
    pub features: Features,
    /// `min_device_set.seq`.
    pub min_device_set_seq: DeviceSetSeq,
    /// `min_device_set.hash`.
    pub min_device_set_hash: Hash32,
}

/// A vault config whose signature, `vault_id` (FS-02) and sequence (FS-74) the key hierarchy
/// checked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VerifiedConfig(ConfigFacts);

impl VerifiedConfig {
    /// The config that `facts` describe.
    ///
    /// For the tests of this crate and the test-vector runners and fuzz targets (the `vectors`
    /// feature), which build inputs without files. Outside them the one way to a
    /// `VerifiedConfig` is [`ConfigFile::open`](crate::trust::ConfigFile::open), which checks
    /// the file.
    #[cfg(any(test, feature = "vectors"))]
    #[must_use]
    pub const fn from_verified(facts: ConfigFacts) -> Self {
        Self(facts)
    }

    /// The config of a file [`ConfigFile::open`](crate::trust::ConfigFile::open) checked.
    pub(crate) const fn new(facts: ConfigFacts) -> Self {
        Self(facts)
    }

    /// What the config says that a root is checked against.
    #[must_use]
    pub const fn facts(&self) -> &ConfigFacts {
        &self.0
    }
}

/// Whether a device may sign, in a device set (13.3).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DeviceStatus {
    /// Status 1.
    Active,
    /// Status 2.
    Revoked,
}

/// One entry of a device set: `{device_id, cert_hash, status, revoked_at_root_seq}`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DeviceSetEntry {
    /// The device.
    pub device_id: DeviceId,
    /// `H(hash/file, certificate file)`.
    pub cert_hash: Hash32,
    /// Its status.
    pub status: DeviceStatus,
    /// The root that revoked it (`revoked_at_root_seq`), if the set says: the entries it signed
    /// for earlier roots stay part of the history. A set read from a file fills it; a writer
    /// gives the sequence beside the entry, as the tuple of `DeviceSetParams`.
    pub revoked_at: Option<RootSeq>,
}

/// The facts of a device set that a root is checked against (13.3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceSetFacts {
    /// The set's `vault_id`.
    pub vault_id: VaultId,
    /// The set's `device_set_seq`.
    pub seq: DeviceSetSeq,
    /// `H(hash/file, device set file)`, which every root names.
    pub hash: Hash32,
    /// The entries.
    pub devices: Vec<DeviceSetEntry>,
}

/// A device set whose master-key signature the key hierarchy checked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedDeviceSet(DeviceSetFacts);

impl VerifiedDeviceSet {
    /// The device set that `facts` describe.
    ///
    /// For tests, vector runners and fuzz targets, as [`VerifiedConfig::from_verified`]; the
    /// checked way is [`VerifiedDeviceSet::open`].
    #[cfg(any(test, feature = "vectors"))]
    #[must_use]
    pub const fn from_verified(facts: DeviceSetFacts) -> Self {
        Self(facts)
    }

    pub(crate) const fn new(facts: DeviceSetFacts) -> Self {
        Self(facts)
    }

    /// What the device set says that a root is checked against.
    #[must_use]
    pub const fn facts(&self) -> &DeviceSetFacts {
        &self.0
    }

    /// Checks that the set was read from the name it has: `devices/set-<n>.chx` holds the set
    /// of that sequence (FS-92). A backend that serves set 3 under the name of set 5 would
    /// otherwise show a device a set it never asked for.
    ///
    /// # Errors
    ///
    /// `NameMismatch` if the set's sequence is not `name`.
    pub fn check_name(&self, name: DeviceSetSeq) -> Result<(), FormatError> {
        if self.0.seq == name {
            Ok(())
        } else {
            Err(FormatError::NameMismatch)
        }
    }
}

/// A device certificate that passed FS-75: both signatures, a `sig_pk` that is not weak.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VerifiedCertificate {
    key: VerifyingKey,
    vault_id: VaultId,
    device_id: DeviceId,
    cert_hash: Hash32,
    capabilities: u64,
    cert_seq: CertSeq,
}

impl VerifiedCertificate {
    /// The certificate with these contents, for tests, vector runners and fuzz targets: its
    /// `cert_seq` is 1. `key` is its `sig_pk`, so it is not weak by its type. The checked way is
    /// [`VerifiedCertificate::open`].
    #[cfg(any(test, feature = "vectors"))]
    #[must_use]
    pub const fn from_verified(
        key: VerifyingKey,
        vault_id: VaultId,
        device_id: DeviceId,
        cert_hash: Hash32,
        capabilities: u64,
    ) -> Self {
        Self::new(
            key,
            vault_id,
            device_id,
            cert_hash,
            capabilities,
            CertSeq::FIRST,
        )
    }

    pub(crate) const fn new(
        key: VerifyingKey,
        vault_id: VaultId,
        device_id: DeviceId,
        cert_hash: Hash32,
        capabilities: u64,
        cert_seq: CertSeq,
    ) -> Self {
        Self {
            key,
            vault_id,
            device_id,
            cert_hash,
            capabilities,
            cert_seq,
        }
    }

    /// Checks that the certificate was read from the name it has: `devices/<device_id>.chx`
    /// holds the certificate of that device (FS-92).
    ///
    /// # Errors
    ///
    /// `NameMismatch` if the certificate's device is not `name`.
    pub fn check_name(&self, name: &DeviceId) -> Result<(), FormatError> {
        if self.device_id == *name {
            Ok(())
        } else {
            Err(FormatError::NameMismatch)
        }
    }

    /// The certificate's `cert_seq`: of two certificates for one device the higher is the
    /// current one (FS-76), which the caller picks before building the inputs of a root check.
    #[must_use]
    pub const fn cert_seq(&self) -> CertSeq {
        self.cert_seq
    }

    /// The signer of manifests that this certificate stands for: its `sig_pk` and `device_id`,
    /// if it is of `vault_id` and holds `sign-manifest` (FS-76).
    ///
    /// # Errors
    ///
    /// `CertChain` for another vault's certificate or one without the capability.
    pub fn manifest_signer(&self, vault_id: &VaultId) -> Result<ManifestSigner<'_>, FormatError> {
        if self.vault_id != *vault_id || self.capabilities & CAPABILITY_SIGN_MANIFEST == 0 {
            return Err(FormatError::CertChain);
        }
        Ok(ManifestSigner::new(&self.key, self.device_id))
    }

    /// The signer of genome log entries that this certificate stands for: its `sig_pk` and
    /// `device_id`, if it is of `vault_id` and holds `sign-log` (FS-76).
    ///
    /// # Errors
    ///
    /// `CertChain` for another vault's certificate or one without the capability.
    pub fn log_signer(&self, vault_id: &VaultId) -> Result<CertifiedSigner, FormatError> {
        if self.vault_id != *vault_id || self.capabilities & CAPABILITY_SIGN_LOG == 0 {
            return Err(FormatError::CertChain);
        }
        Ok(CertifiedSigner {
            key: self.key,
            device_id: self.device_id,
        })
    }

    /// The signer of snapshot records that this certificate stands for: its `sig_pk` and
    /// `device_id`, if it is of `vault_id` and holds `sign-root`, the capability of the device
    /// that commits roots, since a record names a root and the root's snapshot set lists it
    /// (FS-76, v0.53).
    ///
    /// # Errors
    ///
    /// `CertChain` for another vault's certificate or one without the capability.
    pub fn snapshot_signer(&self, vault_id: &VaultId) -> Result<CertifiedSigner, FormatError> {
        if self.vault_id != *vault_id || self.capabilities & CAPABILITY_SIGN_ROOT == 0 {
            return Err(FormatError::CertChain);
        }
        Ok(CertifiedSigner {
            key: self.key,
            device_id: self.device_id,
        })
    }

    /// The certificate's `sig_pk`.
    #[must_use]
    pub const fn key(&self) -> &VerifyingKey {
        &self.key
    }

    /// The vault the certificate is of.
    #[must_use]
    pub const fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }

    /// The device the certificate is of.
    #[must_use]
    pub const fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    /// `H(hash/file, certificate file)`, which the device set names.
    #[must_use]
    pub const fn cert_hash(&self) -> &Hash32 {
        &self.cert_hash
    }

    /// The capability bits (13.2).
    #[must_use]
    pub const fn capabilities(&self) -> u64 {
        self.capabilities
    }
}

/// The active epoch: its number, the hash of its key file and its KEK, from which the root's
/// seal key comes (`K_root_s`, FS-38).
pub struct ActiveEpoch<'kek> {
    epoch: Epoch,
    file_hash: Hash32,
    kek: &'kek KdfKey,
}

impl<'kek> ActiveEpoch<'kek> {
    /// The active epoch.
    ///
    /// The caller MUST have verified the epoch key file (its wrap opened under the keyring key
    /// and its fields matched the AAD) and `kek` is the KEK it holds; `file_hash` is the hash
    /// of the file's bytes.
    #[must_use]
    pub const fn from_verified(epoch: Epoch, file_hash: Hash32, kek: &'kek KdfKey) -> Self {
        Self {
            epoch,
            file_hash,
            kek,
        }
    }

    /// The epoch number.
    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub(crate) const fn file_hash(&self) -> &Hash32 {
        &self.file_hash
    }

    pub(crate) const fn kek(&self) -> &KdfKey {
        self.kek
    }
}

/// Prints no key.
impl fmt::Debug for ActiveEpoch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveEpoch")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Everything a root is checked against.
#[derive(Clone, Copy, Debug)]
pub struct RootInputs<'inputs> {
    /// The config the root names.
    pub config: &'inputs VerifiedConfig,
    /// The device set the root names.
    pub device_set: &'inputs VerifiedDeviceSet,
    /// The certificates the signer is looked up in, by the key ID of their `sig_pk`: at most one
    /// per key (the newest `cert_seq`, FS-76); two for the signer's key are `CertChain`.
    pub certificates: &'inputs [VerifiedCertificate],
    /// The active epoch.
    pub active_epoch: &'inputs ActiveEpoch<'inputs>,
}

impl<'inputs> RootInputs<'inputs> {
    /// The one certificate for which `matches` holds. None is `CertChain`, and so are two: the
    /// inputs name one certificate per key (FS-76 asks for the newest `cert_seq`, which the key
    /// hierarchy picks), and a second one that fits could be a stale one that the first
    /// shadows, so no choice is made between them.
    pub(crate) fn certificate(
        &self,
        matches: impl Fn(&VerifiedCertificate) -> bool,
    ) -> Result<&'inputs VerifiedCertificate, FormatError> {
        let mut found = self
            .certificates
            .iter()
            .filter(|certificate| matches(certificate));
        match (found.next(), found.next()) {
            (Some(certificate), None) => Ok(certificate),
            _ => Err(FormatError::CertChain),
        }
    }
}
