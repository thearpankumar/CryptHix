//! The genome log segment on hostile bytes (format spec 15, FS-84, M-62): every entry's
//! signature is checked on the raw body before the body is read, the sealed body only opens under
//! the log key, the count of entries and the length of an entry are bounded before anything is
//! allocated for them, and no changed bit of a segment that opens opens to the same entries.

use crypthix_crypto::key::SealKey;
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_log::{CertifiedSigner, Entry, LogKeys, SignerLookup, open_segment};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, KeyId, VaultId};

/// The key, vault, signer seed and device of TV-19.
const LOG_KEY: [u8; 32] = [0x19; 32];
const VAULT: [u8; 16] = [0x99; 16];
const SIGNER_SEED: [u8; 32] = [0x91; 32];
const DEVICE: [u8; 16] = [0x44; 16];

/// Knows the one device of TV-19.
struct OneDevice {
    key: VerifyingKey,
}

impl SignerLookup for OneDevice {
    fn signer(&self, signer: &KeyId) -> Result<CertifiedSigner, FormatError> {
        if *signer != self.key.key_id() {
            return Err(FormatError::CertChain);
        }
        Ok(CertifiedSigner {
            key: self.key,
            device_id: DeviceId::try_from_bytes(DEVICE).expect("a non-zero device"),
        })
    }
}

fn read(data: &[u8]) -> Option<Vec<Entry>> {
    let key = SealKey::from_bytes(LOG_KEY).expect("a non-zero key");
    let keys = LogKeys {
        vault_id: VaultId::try_from_bytes(VAULT).expect("a non-zero vault"),
        key: &key,
    };
    let lookup = OneDevice {
        key: SigningKey::from_seed(&SIGNER_SEED)
            .expect("a seed")
            .verifying_key(),
    };
    open_segment(&keys, &lookup, data).ok()
}

/// `data` is a segment file.
///
/// # Panics
///
/// If a segment that opens has no entry, has sequence numbers that are not one after the other,
/// or opens to the same entries after one changed bit.
pub fn log_segment(data: &[u8]) {
    let Some(entries) = read(data) else {
        return;
    };
    assert!(!entries.is_empty(), "a segment with no entry opened");
    for pair in entries.windows(2) {
        assert_eq!(
            pair[0].seq.get() + 1,
            pair[1].seq.get(),
            "a segment whose sequence numbers skip opened"
        );
        assert_eq!(
            pair[1].prev_hash,
            Some(pair[0].hash),
            "a segment whose entries do not chain opened"
        );
    }
    // Every bit of an entry is authenticated by its signature or its seal, and the preamble by
    // its fixed fields: one changed bit never opens to the same entries.
    let middle = data.len() / 2;
    for at in [0, 12, 20, middle, data.len() - 1] {
        let mut flipped = data.to_vec();
        if let Some(byte) = flipped.get_mut(at) {
            *byte ^= 1;
        }
        assert_ne!(
            read(&flipped).as_ref(),
            Some(&entries),
            "a changed bit opened to the same entries"
        );
    }
}

/// Whether the input opens as a segment, for the replay test that checks the accepting path runs.
#[must_use]
pub fn log_segment_accepts(data: &[u8]) -> bool {
    read(data).is_some()
}
