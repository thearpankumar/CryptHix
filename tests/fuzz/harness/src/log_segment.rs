//! The genome log segment on hostile bytes (format spec 15, FS-84, M-62): every entry's
//! signature is checked on the raw body before the body is read, the sealed body only opens under
//! the log key, the count of entries and the length of an entry are bounded before anything is
//! allocated for them, and no changed bit of a segment that opens opens to the same entries.
//!
//! The input is `mode ‖ data`. With mode 0, `data` is a whole segment file. With mode 1 it is the
//! signed body of entry 1, which the target signs as the device of TV-19 and wraps in a segment,
//! so the decode of the body and every check after the signature run. With mode 2 it is the
//! plaintext of the sealed body, which the target seals under the log key for an entry 1 whose
//! other fields are right and signs, so the sealed body's fields, the details and the count of
//! bytes used are reached too.

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, NonceKind};
use crypthix_crypto::key::SealKey;
use crypthix_crypto::label::{AadLabel, SigLabel};
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_log::{CertifiedSigner, Entry, LogKeys, SignerLookup, open_segment};
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, KeyId, VaultId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::{FileType, NestedType};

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

fn signer() -> SigningKey {
    SigningKey::from_seed(&SIGNER_SEED).expect("a seed")
}

/// The segment of one entry whose signed body is `body`, signed as the device of TV-19.
fn segment_of_body(body: &[u8]) -> Option<Vec<u8>> {
    let device = signer();
    let context = Preamble::synthetic_context(NestedType::LogEntry);
    let signature = device.sign(SigLabel::LogEntry, &context, body).ok()?;
    let mut encoder = Encoder::new();
    encoder
        .array(|e| {
            e.bytes(body);
            e.bytes(device.verifying_key().key_id().as_bytes());
            e.bytes(signature.as_bytes());
            Ok(())
        })
        .ok()?;
    let envelope = encoder.finish(&Limits::FORMAT_0).ok()?;
    let items = [&[0x81][..], &envelope].concat();
    let len = u32::try_from(items.len()).ok()?;
    let head = Preamble::new(FileType::LogSegment, len).ok()?.to_bytes();
    Some([head.as_slice(), &items].concat())
}

/// The signed body of entry 1 of TV-19 with `plaintext` sealed as its sealed body.
fn body_with_sealed(plaintext: &[u8]) -> Option<Vec<u8>> {
    let key = SealKey::from_bytes(LOG_KEY).ok()?;
    let aad = Aad::new(AadLabel::LogDetails).field(&VAULT).u64be(1);
    let sealed = cx_aead::seal(&key, &aad, plaintext, NonceKind::Hedged).ok()?;
    let mut encoder = Encoder::new();
    encoder
        .map(|map| {
            map.entry(-1, |e| {
                e.uint(1);
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.null();
                Ok(())
            })?;
            map.entry(-3, |e| {
                e.bytes(&VAULT);
                Ok(())
            })?;
            map.entry(-4, |e| {
                e.bytes(&DEVICE);
                Ok(())
            })?;
            map.entry(-5, |e| {
                e.uint(1);
                Ok(())
            })?;
            map.entry(-6, |e| {
                e.uint(1);
                Ok(())
            })?;
            map.entry(-7, |e| {
                e.bytes(&sealed);
                Ok(())
            })
        })
        .ok()?;
    encoder.finish(&Limits::FORMAT_0).ok()
}

/// The segment file the input stands for.
fn file_of(data: &[u8]) -> Option<Vec<u8>> {
    let (&mode, rest) = data.split_first()?;
    match mode % 3 {
        0 => Some(rest.to_vec()),
        1 => segment_of_body(rest),
        _ => segment_of_body(&body_with_sealed(rest)?),
    }
}

/// `data` is `mode ‖ data` as the module documentation says.
///
/// # Panics
///
/// If a segment that opens has no entry, has sequence numbers that are not one after the other,
/// or opens to the same entries after one changed bit.
pub fn log_segment(data: &[u8]) {
    let Some(data) = file_of(data) else {
        return;
    };
    let data = data.as_slice();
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
    file_of(data).is_some_and(|file| read(&file).is_some())
}
