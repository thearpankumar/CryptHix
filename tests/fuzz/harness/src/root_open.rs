//! Reading a signed vault root on hostile input (FS-77 to FS-80).
//!
//! The input is `mode ‖ last ‖ data`. `last` picks what the device remembers (nothing, or one
//! of three accepted roots). With mode 0, `data` is a whole root file; with mode 1 it is the
//! body of the envelope, which the target signs as the vault's device and wraps in a preamble,
//! so the decode and every check after the signature run; with mode 2 it is the plaintext of
//! the sealed part, which the target seals under the right key for a root whose clear fields
//! are right, so the padding, the schema and the epoch checks run. Whatever the mode, a file is
//! read in the order of FS-79, a failure is a format error, and a root that is accepted agrees
//! with a second reading of its bytes and with the last accepted root.

use crypthix_core::error::ReadError;
use crypthix_core::root::{
    AcceptedRoot, ActiveEpoch, CAPABILITY_SIGN_ROOT, Chain, ConfigFacts, DeviceSetEntry,
    DeviceSetFacts, DeviceStatus, LastAccepted, ParsedRoot, RootContent, RootInputs,
    VerifiedCertificate, VerifiedConfig, VerifiedDeviceSet,
};
use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, NonceKind};
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::label::{AadLabel, HashLabel, SealKeyLabel, SigLabel};
use crypthix_crypto::sign::SigningKey;
use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::id::{DeviceId, DeviceSetSeq, Epoch, RootSeq, VaultId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::{Features, FileType, FormatVersion, SuiteId};

fn hash_of(n: u8) -> Hash32 {
    Hash32::try_from_bytes([n; 32]).expect("non-zero")
}

fn vault() -> VaultId {
    VaultId::try_from_bytes([1; 16]).expect("non-zero ID")
}

fn device() -> DeviceId {
    DeviceId::try_from_bytes([8; 16]).expect("non-zero ID")
}

/// Decodes `data` as described in the module documentation.
///
/// # Panics
///
/// If a failure is not a format error, or an accepted root disagrees with a second reading of
/// its bytes or with the last accepted root.
pub fn root_open(data: &[u8]) {
    run(data);
}

/// Whether the root that `data` is made into opens. The replay test uses this to see that the
/// inputs it builds reach the accepting path.
///
/// # Panics
///
/// As [`root_open`].
#[must_use]
pub fn root_open_accepts(data: &[u8]) -> bool {
    run(data)
}

/// What the device remembers: 0 nothing; 1 root 1 (hash `[0x21; 32]`); 2 root 5 (`[0x25; 32]`);
/// 3 root 2 (`[0x22; 32]`), each with device set 6 and no minimum above 0.
fn last_accepted(pick: u8) -> LastAccepted {
    let state = |seq: u64, hash: u8| {
        LastAccepted::Root(AcceptedRoot::from_state(
            RootSeq::try_new(seq).expect("non-zero"),
            hash_of(hash),
            0,
            DeviceSetSeq::try_new(6).expect("non-zero"),
            Features::EMPTY,
        ))
    };
    match pick % 4 {
        0 => LastAccepted::Nothing,
        1 => state(1, 0x21),
        2 => state(5, 0x25),
        _ => state(2, 0x22),
    }
}

fn signer() -> SigningKey {
    SigningKey::from_seed(&[8; 32]).expect("seed")
}

fn kek() -> KdfKey {
    KdfKey::from_bytes([5; 32]).expect("non-zero key")
}

fn epoch() -> Epoch {
    Epoch::try_new(2).expect("non-zero")
}

/// The clear body of a root 1 whose fields are all right, with `sealed`.
fn genuine_body(sealed: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder
        .map(|map| {
            let bytes = |map: &mut crypthix_types::cbor::MapWriter, key: i32, value: &[u8]| {
                map.entry(key, |e| {
                    e.bytes(value);
                    Ok(())
                })
            };
            bytes(map, -1, &[1; 16])?;
            map.entry(-2, |e| {
                e.uint(1);
                Ok(())
            })?;
            map.entry(-3, |e| {
                e.null();
                Ok(())
            })?;
            for (key, value) in [(-4, 0), (-5, 0), (-6, 1)] {
                map.entry(key, |e| {
                    e.uint(value);
                    Ok(())
                })?;
            }
            map.entry(-7, |e| {
                e.map(|m| {
                    for key in [-1, -2, -3] {
                        m.entry(key, |e| {
                            e.uint(0);
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
            })?;
            let pair = |map: &mut crypthix_types::cbor::MapWriter,
                        key: i32,
                        first: &dyn Fn(&mut Encoder),
                        second: &[u8]| {
                map.entry(key, |e| {
                    e.array(|e| {
                        first(e);
                        e.bytes(second);
                        Ok(())
                    })
                })
            };
            pair(map, -8, &|e| e.uint(2), &[12; 32])?;
            bytes(map, -9, &[5; 32])?;
            pair(map, -10, &|e| e.uint(6), &[7; 32])?;
            pair(map, -11, &|e| e.bytes(&[8; 16]), &[9; 32])?;
            map.entry(-12, |e| {
                e.uint(1_700_000_000);
                Ok(())
            })?;
            bytes(map, -13, sealed)
        })
        .expect("a map");
    encoder.finish(&Limits::FORMAT_0).expect("one item")
}

/// The file of `body`, signed as the vault's device.
fn file_of(body: &[u8]) -> Vec<u8> {
    let device = signer();
    let context = Preamble::new(FileType::VaultRoot, 0)
        .expect("within cap")
        .context();
    let signature = device.sign(SigLabel::Root, &context, body).expect("signs");
    let mut encoder = Encoder::new();
    encoder
        .array(|e| {
            e.bytes(body);
            e.bytes(device.verifying_key().key_id().as_bytes());
            e.bytes(signature.as_bytes());
            Ok(())
        })
        .expect("an envelope");
    let envelope = encoder.finish(&Limits::FORMAT_0).expect("one item");
    let mut head = Preamble::new(FileType::VaultRoot, 0)
        .expect("within cap")
        .to_bytes();
    // A body over the cap is kept as it is, so the cap is the reader's to check.
    let len = u32::try_from(envelope.len()).unwrap_or(u32::MAX);
    head[16..20].copy_from_slice(&len.to_be_bytes());
    [head.as_slice(), &envelope].concat()
}

/// `plaintext` sealed as the sealed part of root 1.
fn seal_part(plaintext: &[u8]) -> Vec<u8> {
    let vault = vault();
    let context = KdfContext::new().field(vault.as_bytes()).u64be(1);
    let key: SealKey = kdf::kdf(&kek(), None, SealKeyLabel::RootSeal, &context).expect("derives");
    let aad = Aad::new(AadLabel::RootSeal)
        .field(vault.as_bytes())
        .u64be(1);
    cx_aead::seal(&key, &aad, plaintext, NonceKind::Hedged).expect("seals")
}

fn run(data: &[u8]) -> bool {
    let Some((&mode, rest)) = data.split_first() else {
        return false;
    };
    let Some((&pick, rest)) = rest.split_first() else {
        return false;
    };
    let file = match mode % 3 {
        0 => rest.to_vec(),
        1 => file_of(rest),
        _ => {
            if let Ok(content) = RootContent::from_padded_plaintext(rest, Features::EMPTY) {
                // Whatever reads writes, and what is written reads back as the same content.
                let again = content
                    .to_padded_plaintext(Features::EMPTY)
                    .expect("a content that was read writes");
                assert_eq!(
                    RootContent::from_padded_plaintext(&again, Features::EMPTY),
                    Ok(content)
                );
            }
            file_of(&genuine_body(&seal_part(rest)))
        }
    };
    read(&file, &last_accepted(pick))
}

fn read(file: &[u8], last: &LastAccepted) -> bool {
    let key = signer().verifying_key();
    let config = VerifiedConfig::from_verified(ConfigFacts {
        vault_id: vault(),
        config_hash: hash_of(5),
        format_version: FormatVersion::V0,
        min_format_version: 0,
        suite_id: SuiteId::SUITE_0001,
        features: Features::EMPTY,
        min_device_set_seq: DeviceSetSeq::try_new(1).expect("non-zero"),
        min_device_set_hash: hash_of(0x31),
    });
    let set = VerifiedDeviceSet::from_verified(DeviceSetFacts {
        vault_id: vault(),
        seq: DeviceSetSeq::try_new(6).expect("non-zero"),
        hash: hash_of(7),
        devices: vec![DeviceSetEntry {
            device_id: device(),
            cert_hash: hash_of(9),
            status: DeviceStatus::Active,
            revoked_at: None,
        }],
    });
    let certificates = [VerifiedCertificate::from_verified(
        key,
        vault(),
        device(),
        hash_of(9),
        CAPABILITY_SIGN_ROOT,
    )];
    let kek = kek();
    let active = ActiveEpoch::from_verified(epoch(), hash_of(12), &kek);
    let inputs = RootInputs {
        config: &config,
        device_set: &set,
        certificates: &certificates,
        active_epoch: &active,
    };
    let Ok(parsed) = ParsedRoot::parse(file, &config) else {
        return false;
    };
    let verified = match parsed.verify(&inputs, last) {
        Ok(verified) => verified,
        Err(ReadError::Format(_)) => return false,
        Err(other) => panic!("a root gave {other:?}, which is not a format error"),
    };
    agrees_with_its_bytes(file, &verified);
    agrees_with_the_last_root(last, &verified);
    match verified.clone().open(&active) {
        Ok(opened) => {
            assert_eq!(opened.root_seq(), verified.root_seq(), "sequence");
            assert_eq!(opened.root_hash(), verified.root_hash(), "hash");
            let accepted = opened.accepted();
            assert_eq!(accepted.root_seq(), verified.root_seq());
            assert_eq!(accepted.root_hash(), verified.root_hash());
            let active_entries = opened
                .epochs()
                .iter()
                .filter(|entry| entry.state == crypthix_core::root::EpochState::Active)
                .count();
            assert_eq!(active_entries, 1, "exactly one active epoch");
            assert!(
                opened
                    .epochs()
                    .iter()
                    .any(|entry| entry.epoch == epoch() && entry.file_hash == hash_of(12)),
                "the active epoch is listed with its file hash"
            );
            assert!(
                opened
                    .epochs()
                    .windows(2)
                    .all(|pair| pair[0].epoch < pair[1].epoch),
                "epochs increase"
            );
            true
        }
        Err(ReadError::Format(_)) => false,
        Err(other) => panic!("a root gave {other:?}, which is not a format error"),
    }
}

/// A second reading of a verified root over the bytes: the chain hash is the hash of the whole
/// file and the sequence and issue time are the body's.
fn agrees_with_its_bytes(file: &[u8], verified: &crypthix_core::root::VerifiedRoot) {
    assert_eq!(
        *verified.root_hash(),
        hash::hash(HashLabel::RootChain, file),
        "root hash"
    );
    let body = &file[Preamble::LEN..];
    let envelope = Document::parse(body, &Limits::FORMAT_0).expect("a verified envelope parses");
    let inner = envelope
        .root()
        .array()
        .expect("array")
        .next()
        .expect("body")
        .expect("item")
        .bytes()
        .expect("bytes");
    let document = Document::parse(inner, &Limits::FORMAT_0).expect("a verified body parses");
    let mut map = document.root().map().expect("a map");
    assert_eq!(
        map.required(-2).expect("seq").uint(),
        Ok(verified.root_seq().get())
    );
    assert_eq!(
        map.required(-12).expect("issued_at").uint(),
        Ok(verified.issued_at())
    );
    assert_eq!(
        map.required(-1).expect("vault").bytes(),
        Ok(verified.vault_id().as_bytes().as_slice())
    );
}

/// The chain of FS-80 from a second reading of the sequence numbers.
fn agrees_with_the_last_root(last: &LastAccepted, verified: &crypthix_core::root::VerifiedRoot) {
    let seq = verified.root_seq().get();
    if let LastAccepted::Root(accepted) = last {
        let before = accepted.root_seq().get();
        assert!(seq >= before, "a root below the last accepted was verified");
        let expected = if seq == before {
            Chain::Same
        } else if seq == before + 1 {
            Chain::Direct
        } else {
            Chain::Gap {
                skipped: seq - before - 1,
            }
        };
        assert_eq!(verified.chain(), expected, "chain");
        assert_eq!(
            accepted.check_successor(verified).is_ok(),
            expected == Chain::Direct,
            "may follow"
        );
        if expected == Chain::Direct {
            assert_eq!(verified.prev_root_hash(), Some(accepted.root_hash()));
        }
    } else {
        let expected = if seq == 1 {
            Chain::Start
        } else {
            Chain::Unanchored
        };
        assert_eq!(verified.chain(), expected, "chain without state");
    }
}
