//! One entry: its fields, its signature and its sealed body (format spec 15, FS-13, FS-84).

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, NonceKind, OpenError, SealError};
use crypthix_crypto::hash;
use crypthix_crypto::key::SealKey;
use crypthix_crypto::label::{AadLabel, HashLabel, SigLabel};
use crypthix_crypto::sign::{CertifiedSigner, Signature, SigningKey, VerifyError};
use crypthix_types::cbor::{Decoder, Document, Encoder, Limits, RawItem};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, KeyId, LogEntryId, LogSeq, RootSeq, VaultId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::NestedType;

use crate::error::Cause;
use crate::kind::class_of;
use crate::used::Used;

/// The longest details of one entry, in bytes of CBOR.
pub const MAX_DETAILS_LEN: usize = 4096;

/// The longest entry (its signed envelope), in bytes. The sealed body is at most 4,096 bytes of
/// details, 24 of fields and 72 of seal; the rest is the clear fields and the signature.
pub const MAX_ENTRY_LEN: usize = 8192;

/// The log key and the vault it belongs to.
pub struct LogKeys<'a> {
    /// The vault, in every AAD.
    pub vault_id: VaultId,
    /// `K_log`, the random key that seals the bodies (FS-27).
    pub key: &'a SealKey,
}

/// A device that may sign entries (capability `sign-log`).
pub struct EntrySigner<'a> {
    /// The device's signing key.
    pub key: &'a SigningKey,
    /// The device ID the entry names as its signer.
    pub device_id: DeviceId,
}

/// Finds the key that may sign an entry: the answer of the access layer, from the certificates it
/// verified (FS-76: the vault, the capability `sign-log`, the newest `cert_seq`, an active
/// device).
pub trait SignerLookup: Sync {
    /// The key whose ID is `signer`, and the device its certificate names.
    ///
    /// # Errors
    ///
    /// `CertChain` for a key no valid certificate holds with `sign-log` or that is stale.
    fn signer(&self, signer: &KeyId) -> Result<CertifiedSigner, FormatError>;

    /// The first root a revoked device may no longer sign entries for: an entry of that device
    /// whose `root_seq` is at or above it is `Revoked`, and the entries it signed for earlier
    /// roots stay part of the history (a revocation does not poison what was true before it).
    /// `None` for a device that is active. The default says every device is active.
    fn revoked_at(&self, device: &DeviceId) -> Option<RootSeq> {
        let _ = device;
        None
    }
}

/// What a caller asks to be logged.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Draft {
    /// The kind (format spec 15).
    pub kind: u64,
    /// Deterministic CBOR of the details, at most [`MAX_DETAILS_LEN`] bytes.
    pub details: Vec<u8>,
}

/// An entry that passed every check.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Entry {
    /// Its sequence number.
    pub seq: LogSeq,
    /// `H(hash/log-chain, previous entry)`, none at 1.
    pub prev_hash: Option<LogEntryId>,
    /// Its own hash.
    pub hash: LogEntryId,
    /// The device that signed it.
    pub device_id: DeviceId,
    /// Unix seconds, from the signer's clock.
    pub time: u64,
    /// The root the entry belongs to.
    pub root_seq: RootSeq,
    /// The kind.
    pub kind: u64,
    /// The details, deterministic CBOR.
    pub details: Vec<u8>,
    /// The bytes of entries before this one, by class.
    pub used_before: Used,
    /// The length of the entry's envelope.
    pub len: u64,
}

/// The link of an entry to the log before it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Link {
    pub(crate) seq: LogSeq,
    pub(crate) prev_hash: Option<LogEntryId>,
    pub(crate) time: u64,
    pub(crate) root_seq: RootSeq,
    pub(crate) used_before: Used,
}

/// The clear fields of an entry, as raw numbers so that a test can break each rule.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fields {
    pub(crate) seq: u64,
    pub(crate) prev: Option<[u8; 32]>,
    pub(crate) vault: [u8; 16],
    pub(crate) device: [u8; 16],
    pub(crate) time: u64,
    pub(crate) root_seq: u64,
}

/// The longest sealed body: the details, a few bytes of fields and the 72 of the seal.
const MAX_SEALED_LEN: usize = MAX_DETAILS_LEN + 160;

fn context() -> [u8; 16] {
    Preamble::synthetic_context(NestedType::LogEntry)
}

fn check_details(details: &[u8]) -> Result<(), FormatError> {
    if details.len() > MAX_DETAILS_LEN {
        return Err(FormatError::Limit);
    }
    Document::parse(details, &Limits::FORMAT_0).map(|_| ())
}

fn body_aad(vault_id: &VaultId, seq: u64) -> Aad {
    Aad::new(AadLabel::LogDetails)
        .field(vault_id.as_bytes())
        .u64be(seq)
}

/// The sealed body: `Seal(K_log, aad/log-details ‖ fmt ‖ suite ‖ vault_id ‖ u64be(seq),
/// {-1 kind, -2 details, -3 [ordinary, protected]})`.
pub(crate) fn seal_body(
    keys: &LogKeys<'_>,
    seq: u64,
    draft: &Draft,
    used_before: Used,
) -> Result<Vec<u8>, Cause> {
    check_details(&draft.details)?;
    let details = Document::parse(&draft.details, &Limits::FORMAT_0)?;
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(draft.kind);
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.raw(details.root().raw());
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.array(|e| {
                e.uint(used_before.ordinary);
                e.uint(used_before.protected);
                Ok(())
            })
        })
    })?;
    let plain = encoder.finish(&Limits::FORMAT_0)?;
    let aad = body_aad(&keys.vault_id, seq);
    cx_aead::seal(keys.key, &aad, &plain, NonceKind::Hedged).map_err(|error| match error {
        SealError::Random => Cause::Resource("randomness"),
        _ => Cause::Format(FormatError::Limit),
    })
}

/// The signed envelope `[body, signer, sig]` of the clear `fields` and a sealed body.
pub(crate) fn assemble(
    signer: &SigningKey,
    fields: &Fields,
    sealed: &[u8],
) -> Result<Vec<u8>, Cause> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(fields.seq);
            Ok(())
        })?;
        map.entry(-2, |e| {
            match &fields.prev {
                Some(hash) => e.bytes(hash),
                None => e.null(),
            }
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.bytes(&fields.vault);
            Ok(())
        })?;
        map.entry(-4, |e| {
            e.bytes(&fields.device);
            Ok(())
        })?;
        map.entry(-5, |e| {
            e.uint(fields.time);
            Ok(())
        })?;
        map.entry(-6, |e| {
            e.uint(fields.root_seq);
            Ok(())
        })?;
        map.entry(-7, |e| {
            e.bytes(sealed);
            Ok(())
        })
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    let signature = signer
        .sign(SigLabel::LogEntry, &context(), &body)
        .map_err(|_| Cause::Resource("protected memory"))?;
    let mut envelope = Encoder::new();
    envelope.array(|e| {
        e.bytes(&body);
        e.bytes(signer.verifying_key().key_id().as_bytes());
        e.bytes(signature.as_bytes());
        Ok(())
    })?;
    Ok(envelope.finish(&Limits::FORMAT_0)?)
}

/// Seals and signs one entry: the envelope bytes. Refuses what a reader would: details that are
/// not deterministic CBOR or are too long, and an entry that passes the quota of its class.
pub(crate) fn seal_entry(
    keys: &LogKeys<'_>,
    signer: &EntrySigner<'_>,
    link: &Link,
    draft: &Draft,
) -> Result<Vec<u8>, Cause> {
    let sealed = seal_body(keys, link.seq.get(), draft, link.used_before)?;
    let fields = Fields {
        seq: link.seq.get(),
        prev: link.prev_hash.map(|hash| *hash.as_bytes()),
        vault: *keys.vault_id.as_bytes(),
        device: *signer.device_id.as_bytes(),
        time: link.time,
        root_seq: link.root_seq.get(),
    };
    let envelope = assemble(signer.key, &fields, &sealed)?;
    let len = u64::try_from(envelope.len()).map_err(|_| FormatError::Limit)?;
    if envelope.len() > MAX_ENTRY_LEN || link.used_before.plus(class_of(draft.kind), len).is_none()
    {
        return Err(Cause::Format(FormatError::Limit));
    }
    Ok(envelope)
}

pub(crate) type Refused = (Option<LogSeq>, Cause);

/// Checks one entry, given its envelope item, in the order of FS-93: the length, the envelope's
/// shape, the signer (FS-76), the signature on the raw body (FS-13), only then the body's CBOR
/// and fields, the binding to this vault and the certified device, the seal and the sealed
/// body's fields, and the quota.
pub(crate) fn open_entry(
    keys: &LogKeys<'_>,
    lookup: &dyn SignerLookup,
    item: RawItem<'_>,
) -> Result<Entry, Refused> {
    let envelope = item.as_bytes();
    if envelope.len() > MAX_ENTRY_LEN {
        return Err(unseen(FormatError::Limit));
    }
    let mut parts = item.decoder().array().map_err(unseen)?;
    let (Some(body), Some(signer), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(unseen(FormatError::Schema));
    };
    let body = body.and_then(|item| item.bytes()).map_err(unseen)?;
    let signer = signer
        .and_then(|item| item.bytes_exact::<32>())
        .and_then(KeyId::try_from_bytes)
        .map_err(unseen)?;
    let signature = signature
        .and_then(|item| item.bytes_exact::<64>())
        .map_err(unseen)?;
    let certified = lookup.signer(&signer).map_err(unseen)?;
    certified
        .key
        .verify(
            SigLabel::LogEntry,
            &context(),
            body,
            &Signature::from_bytes(signature),
        )
        .map_err(|error| match error {
            VerifyError::Memory(_) => (None, Cause::Resource("protected memory")),
            _ => unseen(FormatError::Signature),
        })?;
    open_body(keys, lookup, &certified, body, envelope)
}

/// The rest of [`open_entry`], after the signature holds: the body is decoded (under the limits
/// of FS-11 again, FS-08), then bound, opened and checked.
fn open_body(
    keys: &LogKeys<'_>,
    lookup: &dyn SignerLookup,
    certified: &CertifiedSigner,
    body: &[u8],
    envelope: &[u8],
) -> Result<Entry, Refused> {
    let len = u64::try_from(envelope.len()).map_err(|_| unseen(FormatError::Limit))?;
    let document = Document::parse(body, &Limits::FORMAT_0).map_err(unseen)?;
    let mut map = document.root().map().map_err(unseen)?;
    let seq = LogSeq::try_new(map.required(-1).and_then(|i| i.uint()).map_err(unseen)?)
        .map_err(unseen)?;
    let at = |error: FormatError| (Some(seq), Cause::Format(error));
    let prev_hash = match map.required(-2).map_err(at)?.nullable() {
        None => None,
        Some(item) => Some(
            item.bytes_exact::<32>()
                .and_then(LogEntryId::try_from_bytes)
                .map_err(at)?,
        ),
    };
    let vault = map
        .required(-3)
        .and_then(|i| i.bytes_exact::<16>())
        .and_then(VaultId::try_from_bytes)
        .map_err(at)?;
    let device = map
        .required(-4)
        .and_then(|i| i.bytes_exact::<16>())
        .and_then(DeviceId::try_from_bytes)
        .map_err(at)?;
    let time = map.required(-5).and_then(|i| i.uint()).map_err(at)?;
    let root_seq =
        RootSeq::try_new(map.required(-6).and_then(|i| i.uint()).map_err(at)?).map_err(at)?;
    let sealed = map.required(-7).and_then(|i| i.bytes()).map_err(at)?;
    map.finish().map_err(at)?;
    // 1 has no entry before it and every later entry names one (FS-84, FS-85).
    if prev_hash.is_none() != (seq == LogSeq::FIRST) {
        return Err(at(FormatError::Schema));
    }
    // Public IDs the AAD binds again below, not tags: plain equality does not decide
    // authenticity here (FS-15).
    if vault != keys.vault_id || device != certified.device_id {
        return Err(at(FormatError::Binding));
    }
    // FS-77: a device that a set revoked signs nothing for the root that revoked it or any later
    // one; what it signed before stays valid.
    if lookup
        .revoked_at(&certified.device_id)
        .is_some_and(|revoked| root_seq >= revoked)
    {
        return Err(at(FormatError::Revoked));
    }
    if sealed.len() > MAX_SEALED_LEN {
        return Err(at(FormatError::Limit));
    }
    let plain =
        cx_aead::open(keys.key, &body_aad(&vault, seq.get()), sealed).map_err(
            |error| match error {
                OpenError::Memory(_) => (Some(seq), Cause::Resource("protected memory")),
                OpenError::Format(error) => at(error),
                _ => at(FormatError::Decrypt),
            },
        )?;
    let document = Document::parse(plain.as_slice(), &Limits::FORMAT_0).map_err(at)?;
    let mut map = document.root().map().map_err(at)?;
    let kind = map.required(-1).and_then(|i| i.uint()).map_err(at)?;
    let details = map.required(-2).map_err(at)?.raw().as_bytes();
    if details.len() > MAX_DETAILS_LEN {
        return Err(at(FormatError::Limit));
    }
    let used_before = used_of(map.required(-3).map_err(at)?).map_err(at)?;
    map.finish().map_err(at)?;
    if used_before.plus(class_of(kind), len).is_none() {
        return Err(at(FormatError::Limit));
    }
    Ok(Entry {
        seq,
        prev_hash,
        hash: entry_hash(envelope).map_err(at)?,
        device_id: device,
        time,
        root_seq,
        kind,
        details: details.to_vec(),
        used_before,
        len,
    })
}

fn unseen(error: FormatError) -> Refused {
    (None, Cause::Format(error))
}

fn used_of(item: Decoder<'_>) -> Result<Used, FormatError> {
    let mut parts = item.array()?;
    match (parts.next(), parts.next(), parts.next()) {
        (Some(ordinary), Some(protected), None) => Ok(Used {
            ordinary: ordinary?.uint()?,
            protected: protected?.uint()?,
        }),
        _ => Err(FormatError::Schema),
    }
}

/// `H(hash/log-chain, envelope)`: the hash of the whole signed envelope.
///
/// # Errors
///
/// `ZeroValue` for an all-zero hash (never, in practice).
pub(crate) fn entry_hash(envelope: &[u8]) -> Result<LogEntryId, FormatError> {
    LogEntryId::try_from_bytes(*hash::hash(HashLabel::LogChain, envelope).as_bytes())
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::label::SigLabel;
    use crypthix_types::cbor::{Document, Limits};
    use crypthix_types::preamble::Preamble;
    use crypthix_types::registry::NestedType;

    use super::*;
    use crate::test_support::{Fixture, put};
    use crate::{KIND_APPROVAL, ORDINARY_QUOTA, PROTECTED_QUOTA, details};

    fn link(seq: u64, prev: Option<LogEntryId>, used_before: Used) -> Link {
        Link {
            seq: LogSeq::try_new(seq).expect("seq"),
            prev_hash: prev,
            time: 1_700_000_000,
            root_seq: RootSeq::try_new(5).expect("seq"),
            used_before,
        }
    }

    fn fields(f: &Fixture, seq: u64, prev: Option<[u8; 32]>) -> Fields {
        Fields {
            seq,
            prev,
            vault: *f.vault.as_bytes(),
            device: *f.device.as_bytes(),
            time: 1_700_000_000,
            root_seq: 5,
        }
    }

    fn open(
        f: &Fixture,
        lookup: &dyn SignerLookup,
        bytes: &[u8],
    ) -> Result<Entry, (Option<LogSeq>, Cause)> {
        let document = Document::parse(bytes, &Limits::FORMAT_0).expect("a document");
        open_entry(&f.keys(), lookup, document.root().raw())
    }

    fn err(result: Result<Entry, (Option<LogSeq>, Cause)>) -> Cause {
        result.expect_err("refused").1
    }

    fn seal(f: &Fixture, draft: &Draft, link: &Link) -> Vec<u8> {
        seal_entry(&f.keys(), &f.entry_signer(), link, draft).expect("seals")
    }

    #[test]
    fn an_entry_round_trips_with_every_field_and_a_hash_of_its_envelope() {
        let f = Fixture::new();
        let draft = put(7);
        let used = Used {
            ordinary: 1000,
            protected: 20,
        };
        let bytes = seal(&f, &draft, &link(1, None, used));
        let entry = open(&f, &f.lookup(), &bytes).expect("opens");
        assert_eq!(entry.seq.get(), 1);
        assert_eq!(entry.prev_hash, None);
        assert_eq!(entry.device_id, f.device);
        assert_eq!(entry.time, 1_700_000_000);
        assert_eq!(entry.root_seq.get(), 5);
        assert_eq!((entry.kind, &entry.details), (draft.kind, &draft.details));
        assert_eq!(entry.used_before, used);
        assert_eq!(entry.len, bytes.len() as u64);
        assert_eq!(entry.hash, entry_hash(&bytes).expect("hash"));
        // FS-84: the details are sealed, so a backend sees no object ID.
        assert!(!bytes.windows(16).any(|w| w == [7_u8; 16]));
        let prev = LogEntryId::try_from_bytes([3; 32]).expect("hash");
        let second = seal(&f, &draft, &link(2, Some(prev), used));
        assert_eq!(
            open(&f, &f.lookup(), &second).expect("opens").prev_hash,
            Some(prev)
        );
        assert_ne!(entry_hash(&bytes), entry_hash(&second));
    }

    #[test]
    fn a_signer_no_certificate_holds_is_a_cert_chain_error_and_another_device_is_a_binding_error() {
        let f = Fixture::new();
        let bytes = seal(&f, &put(1), &link(1, None, Used::default()));
        let mut lookup = f.lookup();
        lookup.allowed = false;
        assert_eq!(
            err(open(&f, &lookup, &bytes)),
            Cause::Format(FormatError::CertChain)
        );
        let mut other = f.lookup();
        other.device = DeviceId::try_from_bytes([5; 16]).expect("id");
        assert_eq!(
            err(open(&f, &other, &bytes)),
            Cause::Format(FormatError::Binding)
        );
    }

    #[test]
    fn the_signature_is_checked_on_the_raw_body_before_the_body_is_read() {
        let f = Fixture::new();
        let bytes = seal(&f, &put(1), &link(1, None, Used::default()));
        // Every byte of the envelope, one at a time: nothing but the sealed outcome is accepted,
        // and a change of the body or the signature is `Signature`, never a field error.
        for at in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[at] ^= 0x01;
            let Ok(document) = Document::parse(&bad, &Limits::FORMAT_0) else {
                continue;
            };
            let result = open_entry(&f.keys(), &f.lookup(), document.root().raw());
            assert!(result.is_err(), "a change at {at} was accepted");
        }
        // The time, a clear field, changed in place: the body fails its signature.
        let entry = open(&f, &f.lookup(), &bytes).expect("opens");
        let time = entry.time.to_be_bytes();
        let at = bytes
            .windows(4)
            .position(|w| w == &time[4..])
            .expect("the time");
        let mut bad = bytes.clone();
        bad[at + 3] ^= 0x01;
        assert_eq!(
            err(open(&f, &f.lookup(), &bad)),
            Cause::Format(FormatError::Signature)
        );
    }

    #[test]
    fn a_signature_made_for_another_structure_does_not_verify_as_an_entry() {
        // FS-13: the type label is signed, so a manifest signature is no entry signature.
        let f = Fixture::new();
        let bytes = seal(&f, &put(1), &link(1, None, Used::default()));
        let document = Document::parse(&bytes, &Limits::FORMAT_0).expect("a document");
        let mut items = document.root().array().expect("array");
        let body = items
            .next()
            .expect("body")
            .expect("ok")
            .bytes()
            .expect("bytes");
        let ctx = Preamble::synthetic_context(NestedType::LogEntry);
        let wrong = f
            .signer
            .sign(SigLabel::Manifest, &ctx, body)
            .expect("signs");
        let mut encoder = crypthix_types::cbor::Encoder::new();
        encoder
            .array(|e| {
                e.bytes(body);
                e.bytes(f.signer.verifying_key().key_id().as_bytes());
                e.bytes(wrong.as_bytes());
                Ok(())
            })
            .expect("encodes");
        let forged = encoder.finish(&Limits::FORMAT_0).expect("bytes");
        assert_eq!(
            err(open(&f, &f.lookup(), &forged)),
            Cause::Format(FormatError::Signature)
        );
    }

    #[test]
    fn the_vault_and_the_device_in_the_body_must_be_the_expected_ones() {
        let f = Fixture::new();
        let sealed = seal_body(&f.keys(), 1, &put(1), Used::default()).expect("seals");
        let mut other_vault = fields(&f, 1, None);
        other_vault.vault = [1; 16];
        let bytes = assemble(&f.signer, &other_vault, &sealed).expect("assembles");
        assert_eq!(
            err(open(&f, &f.lookup(), &bytes)),
            Cause::Format(FormatError::Binding)
        );
        let mut other_device = fields(&f, 1, None);
        other_device.device = [6; 16];
        let bytes = assemble(&f.signer, &other_device, &sealed).expect("assembles");
        assert_eq!(
            err(open(&f, &f.lookup(), &bytes)),
            Cause::Format(FormatError::Binding)
        );
    }

    #[test]
    fn a_body_sealed_for_another_sequence_number_or_key_does_not_open() {
        // M-8 style binding: the AAD holds the vault and the sequence number.
        let f = Fixture::new();
        let sealed_two = seal_body(&f.keys(), 2, &put(1), Used::default()).expect("seals");
        let prev = Some([3; 32]);
        let moved = assemble(&f.signer, &fields(&f, 3, prev), &sealed_two).expect("assembles");
        let (seq, cause) = open(&f, &f.lookup(), &moved).expect_err("refused");
        assert_eq!(
            (seq.map(LogSeq::get), cause),
            (Some(3), Cause::Format(FormatError::Decrypt))
        );
        let other = Fixture::new();
        let bytes = seal(&f, &put(1), &link(1, None, Used::default()));
        let document = Document::parse(&bytes, &Limits::FORMAT_0).expect("a document");
        // Another vault ID in the keys is a binding error; the right vault with another key is
        // a decrypt error.
        let elsewhere = LogKeys {
            vault_id: VaultId::try_from_bytes([1; 16]).expect("id"),
            key: &f.key,
        };
        let result = open_entry(&elsewhere, &f.lookup(), document.root().raw());
        assert_eq!(
            result.expect_err("refused").1,
            Cause::Format(FormatError::Binding)
        );
        let wrong_key = LogKeys {
            vault_id: f.vault,
            key: &other.key,
        };
        let result = open_entry(&wrong_key, &f.lookup(), document.root().raw());
        assert_eq!(
            result.expect_err("refused").1,
            Cause::Format(FormatError::Decrypt)
        );
    }

    #[test]
    fn the_previous_hash_is_null_at_one_and_a_hash_after() {
        let f = Fixture::new();
        let sealed = |seq| seal_body(&f.keys(), seq, &put(1), Used::default()).expect("seals");
        let cases = [
            (1, Some([3; 32]), FormatError::Schema),
            (2, None, FormatError::Schema),
            (0, None, FormatError::ZeroValue),
            (2, Some([0; 32]), FormatError::ZeroValue),
        ];
        for (seq, prev, expect) in cases {
            let bytes =
                assemble(&f.signer, &fields(&f, seq, prev), &sealed(seq)).expect("assembles");
            assert_eq!(
                err(open(&f, &f.lookup(), &bytes)),
                Cause::Format(expect),
                "{seq} {prev:?}"
            );
        }
    }

    #[test]
    fn details_are_bounded_and_must_be_deterministic_cbor() {
        let f = Fixture::new();
        let at = |details: Vec<u8>| {
            seal_entry(
                &f.keys(),
                &f.entry_signer(),
                &link(1, None, Used::default()),
                &Draft { kind: 1, details },
            )
        };
        // A byte string of exactly MAX_DETAILS_LEN bytes in all is accepted, one more is not.
        let item = |len: usize| {
            let mut e = crypthix_types::cbor::Encoder::new();
            e.bytes(&vec![0; len - 3]);
            e.finish(&Limits::FORMAT_0).expect("bytes")
        };
        assert_eq!(item(MAX_DETAILS_LEN).len(), MAX_DETAILS_LEN);
        assert!(at(item(MAX_DETAILS_LEN)).is_ok());
        assert_eq!(
            at(item(MAX_DETAILS_LEN + 1)),
            Err(Cause::Format(FormatError::Limit))
        );
        assert_eq!(
            at(vec![0x18, 0x01]),
            Err(Cause::Format(FormatError::NonCanonical))
        );
        assert_eq!(
            at(vec![0xf9, 0x3c, 0x00]),
            Err(Cause::Format(FormatError::NonCanonical))
        );
        assert_eq!(at(Vec::new()), Err(Cause::Format(FormatError::Truncated)));
        assert!(at(details::commit_details(1).expect("details")).is_ok());
    }

    #[test]
    fn an_entry_of_a_kind_nobody_knows_is_kept_and_a_grease_kind_is_read_too() {
        let f = Fixture::new();
        for kind in [0x0a0a, 22, u64::MAX] {
            let draft = Draft {
                kind,
                details: vec![0xa0],
            };
            let bytes = seal(&f, &draft, &link(1, None, Used::default()));
            let entry = open(&f, &f.lookup(), &bytes).expect("opens");
            assert_eq!(entry.kind, kind);
        }
    }

    #[test]
    fn an_entry_that_passes_its_quota_is_refused_and_a_protected_one_has_its_own() {
        let f = Fixture::new();
        let full = Used {
            ordinary: ORDINARY_QUOTA,
            protected: 0,
        };
        let result = seal_entry(&f.keys(), &f.entry_signer(), &link(1, None, full), &put(1));
        assert_eq!(result, Err(Cause::Format(FormatError::Limit)));
        let approval = Draft {
            kind: KIND_APPROVAL,
            details: vec![0xa0],
        };
        assert!(
            seal_entry(
                &f.keys(),
                &f.entry_signer(),
                &link(1, None, full),
                &approval
            )
            .is_ok()
        );
        let full_protected = Used {
            ordinary: 0,
            protected: PROTECTED_QUOTA,
        };
        let result = seal_entry(
            &f.keys(),
            &f.entry_signer(),
            &link(1, None, full_protected),
            &approval,
        );
        assert_eq!(result, Err(Cause::Format(FormatError::Limit)));
        // A reader refuses what a writer would not write: the same entry with the used count
        // forged to the quota (signed by the device) is `Limit`.
        let sealed = seal_body(&f.keys(), 1, &put(1), full).expect("a body seals");
        let bytes = assemble(&f.signer, &fields(&f, 1, None), &sealed).expect("assembles");
        assert_eq!(
            err(open(&f, &f.lookup(), &bytes)),
            Cause::Format(FormatError::Limit)
        );
    }

    #[test]
    fn a_sealed_body_or_envelope_over_its_cap_is_limit_before_it_is_opened() {
        let f = Fixture::new();
        let long = vec![0xaa; MAX_DETAILS_LEN + 200];
        let bytes = assemble(&f.signer, &fields(&f, 1, None), &long).expect("assembles");
        assert!(bytes.len() <= MAX_ENTRY_LEN + 400);
        assert_eq!(
            err(open(&f, &f.lookup(), &bytes)),
            Cause::Format(FormatError::Limit)
        );
        let huge = vec![0xaa; MAX_ENTRY_LEN];
        let bytes = assemble(&f.signer, &fields(&f, 1, None), &huge).expect("assembles");
        assert_eq!(
            err(open(&f, &f.lookup(), &bytes)),
            Cause::Format(FormatError::Limit)
        );
    }

    #[test]
    fn the_caps_are_tested_at_their_value_and_one_above() {
        let f = Fixture::new();
        // The sealed body: MAX_SEALED_LEN bytes get as far as the seal (and fail it), one more
        // is `Limit` before it is opened.
        let at_cap = vec![0xaa; MAX_SEALED_LEN];
        let bytes = assemble(&f.signer, &fields(&f, 1, None), &at_cap).expect("assembles");
        assert_eq!(
            err(open(&f, &f.lookup(), &bytes)),
            Cause::Format(FormatError::Decrypt)
        );
        let over = vec![0xaa; MAX_SEALED_LEN + 1];
        let bytes = assemble(&f.signer, &fields(&f, 1, None), &over).expect("assembles");
        assert_eq!(
            err(open(&f, &f.lookup(), &bytes)),
            Cause::Format(FormatError::Limit)
        );
        // The envelope: a body of any bytes, sized so the envelope is exactly MAX_ENTRY_LEN
        // bytes, is refused for its signature and not its size; one byte more is `Limit`.
        let envelope = |body_len: usize| {
            let mut e = Encoder::new();
            e.array(|e| {
                e.bytes(&vec![0; body_len]);
                e.bytes(f.signer.verifying_key().key_id().as_bytes());
                e.bytes(&[0; 64]);
                Ok(())
            })
            .expect("encodes");
            e.finish(&Limits::FORMAT_0).expect("bytes")
        };
        let body_len = 8000 + (MAX_ENTRY_LEN - envelope(8000).len());
        assert_eq!(envelope(body_len).len(), MAX_ENTRY_LEN);
        assert_eq!(
            err(open(&f, &f.lookup(), &envelope(body_len))),
            Cause::Format(FormatError::Signature)
        );
        assert_eq!(envelope(body_len + 1).len(), MAX_ENTRY_LEN + 1);
        assert_eq!(
            err(open(&f, &f.lookup(), &envelope(body_len + 1))),
            Cause::Format(FormatError::Limit)
        );
    }
}
