//! The vault config `store/configs/<config_seq>.chx` (section 13.1, FS-02, FS-74).

use crypthix_crypto::config_seal;
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::{KdfKey, KeyError, SealKey};
use crypthix_crypto::label::{HashLabel, SigLabel};
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_types::cbor::{Decoder, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{ConfigSeq, DeviceSetSeq, VaultId};
use crypthix_types::registry::{Features, FileType, FormatVersion, SuiteId};

use crate::error::{ReadError, WriteError};
use crate::root::fields::{read_features, write_features};
use crate::root::{ConfigFacts, VerifiedConfig};
use crate::trust::envelope::{self, Envelope};

/// What a new config is made of.
#[derive(Clone, Debug)]
pub struct ConfigParams {
    /// `vault_nonce`, drawn at `init`.
    pub vault_nonce: [u8; 16],
    /// `root_commit` (FS-43).
    pub root_commit: Hash32,
    /// `config_seq`: 1 for the first config.
    pub config_seq: ConfigSeq,
    /// `pack_size_classes`: 1 to 7 values in 18 to 24, strictly increasing.
    pub pack_size_classes: Vec<u8>,
    /// `created_at`, Unix seconds.
    pub created_at: u64,
    /// `min_device_set`: the oldest device set a root may name.
    pub min_device_set: (DeviceSetSeq, Hash32),
    /// `features`.
    pub features: Features,
}

/// A config file that passed FS-02, FS-74 and its signature: what the vault is pinned to.
#[derive(Clone, Debug)]
pub struct ConfigFile {
    verified: VerifiedConfig,
    master_pk: VerifyingKey,
    vault_nonce: [u8; 16],
    root_commit: Hash32,
    config_seq: ConfigSeq,
    pack_size_classes: Vec<u8>,
    created_at: u64,
    sealed: Vec<u8>,
}

fn size_classes(item: Decoder<'_>) -> Result<Vec<u8>, FormatError> {
    let mut classes = Vec::new();
    for class in item.array()? {
        let class = u8::try_from(class?.uint()?).map_err(|_| FormatError::Schema)?;
        if !(18..=24).contains(&class) || classes.last().is_some_and(|last| *last >= class) {
            return Err(FormatError::Schema);
        }
        classes.push(class);
        if classes.len() > 7 {
            return Err(FormatError::Schema);
        }
    }
    if classes.is_empty() {
        return Err(FormatError::Schema);
    }
    Ok(classes)
}

fn u16_of(item: Decoder<'_>) -> Result<u16, FormatError> {
    u16::try_from(item.uint()?).map_err(|_| FormatError::Schema)
}

impl ConfigFile {
    /// Reads and checks a config.
    ///
    /// A new machine has only the `vault_id` the user holds, so the master key comes from the
    /// config itself and is pinned by that ID: the checks run in this order, the first failure
    /// deciding. The preamble (FS-07), the envelope and the body's CBOR; then `vault_id` against
    /// the one given (`VaultId`) and against `master_pk` and `vault_nonce` (FS-02, `VaultId`,
    /// T-37); then the signature of that key over the raw body (`Signature`, `CertChain` for a
    /// signer that is not that key); only then the other fields, trusted now. `last_config_seq`
    /// is the highest the device state holds: a lower `config_seq` is `Rollback` (FS-74).
    ///
    /// # Errors
    ///
    /// The errors of the preamble and CBOR; `Schema` for a missing, mistyped or out-of-range
    /// field; `ZeroValue`; `UnknownCritical`; `WeakKey` for a `master_pk` that is not a good key
    /// (FS-14); `VaultId`; `CertChain`; `Signature`; `UnsupportedFormat`, `UnsupportedSuite`,
    /// `Downgrade` (a minimum format above the format) and `Feature` for the format, suite and
    /// feature bits (FS-16, FS-18, FS-21); `Rollback`; [`ReadError::Memory`] if no buffer for
    /// the signature input is free.
    pub fn open(
        file: &[u8],
        vault_id: &VaultId,
        last_config_seq: Option<ConfigSeq>,
    ) -> Result<Self, ReadError> {
        let (_, document) = envelope::open_file(file, FileType::VaultConfig)?;
        let envelope = Envelope::read(document.root())?;
        let body = crypthix_types::cbor::Document::parse(envelope.body, &Limits::FORMAT_0)?;
        let mut map = body.root().map()?;
        let claimed = VaultId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let vault_nonce: [u8; 16] = map.required(-2)?.bytes_exact()?;
        let master_pk = VerifyingKey::from_bytes(&map.required(-3)?.bytes_exact()?)?;
        if vault_nonce == [0; 16] {
            return Err(FormatError::ZeroValue.into());
        }
        if claimed != *vault_id || master_pk.vault_id(&vault_nonce)? != claimed {
            return Err(FormatError::VaultId.into());
        }
        let ctx = crypthix_types::preamble::Preamble::new(FileType::VaultConfig, 0)?.context();
        envelope.verify(&master_pk, SigLabel::Config, &ctx)?;
        let format_version = FormatVersion::try_from_code(u16_of(map.required(-4)?)?)?;
        let min_format_version = u16_of(map.required(-5)?)?;
        let suite_id = SuiteId::try_from_code(u16_of(map.required(-6)?)?)?;
        let features = read_features(map.required(-7)?)?;
        let root_commit = Hash32::try_from_bytes(map.required(-8)?.bytes_exact()?)?;
        let config_seq = ConfigSeq::try_new(map.required(-9)?.uint()?)?;
        let pack_size_classes = size_classes(map.required(-10)?)?;
        let created_at = map.required(-11)?.uint()?;
        let sealed = map.required(-12)?.bytes()?.to_vec();
        let mut pinned = map.required(-13)?.map()?;
        let min_seq = DeviceSetSeq::try_new(pinned.required(-1)?.uint()?)?;
        let min_hash = Hash32::try_from_bytes(pinned.required(-2)?.bytes_exact()?)?;
        pinned.finish()?;
        // Key 1 (`erasure_default`, Phase 4) and other unknown non-critical keys are ignored.
        map.finish()?;
        if min_format_version > format_version.code() {
            return Err(FormatError::Downgrade.into());
        }
        features.check_read(Features::EMPTY)?;
        if last_config_seq.is_some_and(|last| config_seq < last) {
            return Err(FormatError::Rollback.into());
        }
        let facts = ConfigFacts {
            vault_id: claimed,
            config_hash: hash::hash(HashLabel::File, file),
            format_version,
            min_format_version,
            suite_id,
            features,
            min_device_set_seq: min_seq,
            min_device_set_hash: min_hash,
        };
        Ok(Self {
            verified: VerifiedConfig::new(facts),
            master_pk,
            vault_nonce,
            root_commit,
            config_seq,
            pack_size_classes,
            created_at,
            sealed,
        })
    }

    /// The config as the inputs of a root check.
    #[must_use]
    pub const fn verified(&self) -> &VerifiedConfig {
        &self.verified
    }

    /// The vault's master public key, which signs the device set and the certificates.
    #[must_use]
    pub const fn master_pk(&self) -> &VerifyingKey {
        &self.master_pk
    }

    /// `vault_nonce`.
    #[must_use]
    pub const fn vault_nonce(&self) -> &[u8; 16] {
        &self.vault_nonce
    }

    /// `root_commit`: what a recovered root secret must give (FS-43).
    #[must_use]
    pub const fn root_commit(&self) -> &Hash32 {
        &self.root_commit
    }

    /// Checks that the config was read from the name it has: `configs/<n>.chx` holds the config
    /// of that sequence (FS-92).
    ///
    /// # Errors
    ///
    /// `NameMismatch` if the config's sequence is not `name`.
    pub fn check_name(&self, name: ConfigSeq) -> Result<(), FormatError> {
        if self.config_seq == name {
            Ok(())
        } else {
            Err(FormatError::NameMismatch)
        }
    }

    /// `config_seq`, for the device state.
    #[must_use]
    pub const fn config_seq(&self) -> ConfigSeq {
        self.config_seq
    }

    /// `pack_size_classes`, strictly increasing values in 18 to 24.
    #[must_use]
    pub fn pack_size_classes(&self) -> &[u8] {
        &self.pack_size_classes
    }

    /// `created_at`, Unix seconds.
    #[must_use]
    pub const fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Opens the sealed part under `k_cfg` and returns `chunker_seed` as a key, for
    /// [`GearTable::derive`](crate::chunk::GearTable::derive).
    ///
    /// # Errors
    ///
    /// The errors of [`config_seal::open_chunker_seed`]: `Decrypt` for another `K_cfg`, vault or
    /// sequence or a changed byte, and the plaintext's own errors.
    pub fn chunker_seed(&self, k_cfg: &SealKey) -> Result<KdfKey, KeyError> {
        config_seal::open_chunker_seed(
            k_cfg,
            &self.verified.facts().vault_id,
            self.config_seq,
            &self.sealed,
        )
    }
}

/// Writes a config signed by `master`, with `chunker_seed` sealed under `k_cfg`, and reads it
/// back through [`ConfigFile::open`] (a writer writes only what a reader accepts). The
/// `vault_id` is made from `master`'s public key and `params.vault_nonce` (FS-02).
///
/// # Errors
///
/// [`WriteError::Format`] with `Schema` for size classes a reader refuses, `ZeroValue` for a zero
/// nonce, and whatever [`ConfigFile::open`] says of the result; memory and randomness errors.
pub fn seal_config(
    master: &SigningKey,
    k_cfg: &SealKey,
    chunker_seed: &KdfKey,
    params: &ConfigParams,
) -> Result<Vec<u8>, WriteError> {
    let master_pk = master.verifying_key();
    let vault_id = master_pk.vault_id(&params.vault_nonce)?;
    let sealed =
        config_seal::seal_config_secrets(k_cfg, &vault_id, params.config_seq, chunker_seed)
            .map_err(|error| match error {
                config_seal::ConfigSealError::Memory(memory) => WriteError::Memory(memory),
                config_seal::ConfigSealError::Seal(seal) => WriteError::Seal(seal),
                _ => WriteError::Format(FormatError::Schema),
            })?;
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(vault_id.as_bytes());
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.bytes(&params.vault_nonce);
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.bytes(master_pk.as_bytes());
            Ok(())
        })?;
        map.entry(-4, |e| {
            e.uint(u64::from(FormatVersion::V0.code()));
            Ok(())
        })?;
        map.entry(-5, |e| {
            e.uint(u64::from(FormatVersion::V0.code()));
            Ok(())
        })?;
        map.entry(-6, |e| {
            e.uint(u64::from(SuiteId::SUITE_0001.code()));
            Ok(())
        })?;
        map.entry(-7, |e| write_features(e, params.features))?;
        map.entry(-8, |e| {
            e.bytes(params.root_commit.as_bytes());
            Ok(())
        })?;
        map.entry(-9, |e| {
            e.uint(params.config_seq.get());
            Ok(())
        })?;
        map.entry(-10, |e| {
            e.array(|a| {
                for class in &params.pack_size_classes {
                    a.uint(u64::from(*class));
                }
                Ok(())
            })
        })?;
        map.entry(-11, |e| {
            e.uint(params.created_at);
            Ok(())
        })?;
        map.entry(-12, |e| {
            e.bytes(&sealed);
            Ok(())
        })?;
        map.entry(-13, |e| {
            e.map(|set| {
                set.entry(-1, |e| {
                    e.uint(params.min_device_set.0.get());
                    Ok(())
                })?;
                set.entry(-2, |e| {
                    e.bytes(params.min_device_set.1.as_bytes());
                    Ok(())
                })
            })
        })
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    let file = envelope::file(FileType::VaultConfig, master, SigLabel::Config, &body)?;
    ConfigFile::open(&file, &vault_id, None)?;
    Ok(file)
}
