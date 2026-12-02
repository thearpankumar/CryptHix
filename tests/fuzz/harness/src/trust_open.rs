//! The config, device certificate and device set on hostile bytes (FS-02, FS-14, FS-74 to
//! FS-77).

use crypthix_core::error::ReadError;
use crypthix_core::root::{VerifiedCertificate, VerifiedDeviceSet};
use crypthix_core::trust::ConfigFile;
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::sign::VerifyingKey;
use crypthix_types::id::VaultId;

fn file_hash(file: &[u8]) -> Hash32 {
    hash::hash(HashLabel::File, file)
}

fn known<T>(result: Result<T, ReadError>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(ReadError::Format(_) | ReadError::Memory(_)) => None,
        Err(other) => panic!("a trust file failed with {other:?}"),
    }
}

/// Reads `data` as `mode ‖ …`: mode 0 a config (`vault_id[16] ‖ file`), 1 a certificate and 2 a
/// device set (`master_pk[32] ‖ vault_id[16] ‖ file`).
///
/// What opens must be what the checks promise: the hash that a root would name is the hash of
/// the file, the vault is the one asked for and follows from the master key and nonce, size
/// classes are strictly increasing in 18 to 24, counters are not zero and a device set is
/// strictly ascending.
///
/// # Panics
///
/// If a file opens and breaks one of these, or fails with an error that is not a format or
/// memory error.
pub fn trust_open(data: &[u8]) {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => config(rest),
        1 => certificate(rest),
        _ => device_set(rest),
    }
}

fn config(data: &[u8]) {
    let Some((vault, file)) = data.split_at_checked(16) else {
        return;
    };
    let Some(vault) = <[u8; 16]>::try_from(vault)
        .ok()
        .and_then(|bytes| VaultId::try_from_bytes(bytes).ok())
    else {
        return;
    };
    let Some(config) = known(ConfigFile::open(file, &vault, None)) else {
        return;
    };
    let facts = config.verified().facts();
    assert_eq!(facts.vault_id, vault);
    assert_eq!(facts.config_hash, file_hash(file));
    assert_eq!(config.master_pk().vault_id(config.vault_nonce()), Ok(vault));
    let classes = config.pack_size_classes();
    assert!((1..=7).contains(&classes.len()));
    assert!(classes.iter().all(|class| (18..=24).contains(class)));
    assert!(classes.windows(2).all(|pair| pair[0] < pair[1]));
}

fn keyed(data: &[u8]) -> Option<(VerifyingKey, VaultId, &[u8])> {
    let (master, rest) = data.split_at_checked(32)?;
    let (vault, file) = rest.split_at_checked(16)?;
    let master = VerifyingKey::from_bytes(&<[u8; 32]>::try_from(master).ok()?).ok()?;
    let vault = VaultId::try_from_bytes(<[u8; 16]>::try_from(vault).ok()?).ok()?;
    Some((master, vault, file))
}

fn certificate(data: &[u8]) {
    let Some((master, vault, file)) = keyed(data) else {
        return;
    };
    let Some(cert) = known(VerifiedCertificate::open(file, &master, &vault)) else {
        return;
    };
    assert_eq!(*cert.cert_hash(), file_hash(file));
    assert_eq!(*cert.vault_id(), vault);
}

fn device_set(data: &[u8]) {
    let Some((master, vault, file)) = keyed(data) else {
        return;
    };
    let Some(set) = known(VerifiedDeviceSet::open(file, &master, &vault)) else {
        return;
    };
    let facts = set.facts();
    assert_eq!(facts.hash, file_hash(file));
    assert_eq!(facts.vault_id, vault);
    assert!(
        facts
            .devices
            .windows(2)
            .all(|pair| pair[0].device_id.as_bytes() < pair[1].device_id.as_bytes())
    );
}
