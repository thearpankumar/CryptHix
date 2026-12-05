//! The root as a whole: what a writer makes, every step of FS-79 in order, and the monotonicity
//! rules with the verified root they apply to.

use std::fmt::Debug;

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::{HashLabel, SigLabel};
use crypthix_types::cbor::{Document, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{
    DeviceId, DeviceSetSeq, Epoch, KeyringGen, LogEntryId, LogHead, LogSeq, RootSeq,
};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::{Features, FileType};

use super::test_support::{Fixture, Resign, device, map_with_extra, pad, plain_of, vault};
use super::*;
use crate::error::{ReadError, WriteError};
use crate::table::test_support::hash as hash_of;
use crate::table::test_support::{bstr, map, uint};

/// The signature of a root file's envelope.
fn signature_of(file: &[u8]) -> [u8; 64] {
    let (_, body) = Preamble::parse(file).expect("a root file");
    let document = Document::parse(body, &Limits::FORMAT_0).expect("envelope");
    let mut items = document.root().array().expect("array");
    items.next();
    items.next();
    items
        .next()
        .expect("a signature")
        .expect("item")
        .bytes_exact()
        .expect("64 bytes")
}

/// The format error of a failed read; any other kind of failure is a bug in the test.
fn code<T: Debug>(result: &Result<T, ReadError>) -> Result<(), FormatError> {
    match result {
        Ok(_) => Ok(()),
        Err(ReadError::Format(error)) => Err(*error),
        Err(other) => panic!("not a format error: {other:?}"),
    }
}

fn write_code<T: Debug>(result: &Result<T, WriteError>) -> Result<(), FormatError> {
    match result {
        Ok(_) => Ok(()),
        Err(WriteError::Format(error)) => Err(*error),
        Err(other) => panic!("not a format error: {other:?}"),
    }
}

fn fail(error: FormatError) -> Result<(), FormatError> {
    Err(error)
}

const NOTHING: LastAccepted = LastAccepted::Nothing;

fn first(fx: &Fixture) -> Vec<u8> {
    fx.seal(None).bytes().to_vec()
}

#[test]
fn a_first_root_is_written_read_and_opened() {
    let fx = Fixture::new();
    let sealed = fx.seal(None);
    let file = sealed.bytes();
    assert_eq!(file[12], 0x09, "file type: vault root");
    assert_eq!(&file[..8], &Preamble::MAGIC);
    assert_eq!(
        usize::try_from(u32::from_be_bytes(file[16..20].try_into().expect("four"))),
        Ok(file.len() - 20)
    );
    let opened = fx.open(file, &NOTHING).expect("opens");
    assert_eq!(opened.root_seq().get(), 1);
    assert_eq!(opened.chain(), Chain::Start);
    assert_eq!(opened.root_hash(), sealed.root_hash());
    assert_eq!(*opened.root_hash(), hash::hash(HashLabel::RootChain, file));
    assert_eq!(opened.verified().prev_root_hash(), None);
    let expected = Fixture::draft().content;
    assert_eq!(opened.index(), &expected.index);
    assert_eq!(opened.key_table(), &expected.key_table);
    assert_eq!(opened.location(), &expected.location);
    assert_eq!(opened.pack_table(), &expected.pack_table);
    assert_eq!(opened.epochs(), &expected.epochs[..]);
    assert_eq!(opened.keyring_gen(), expected.keyring_gen);
    assert_eq!(opened.gc_candidates(), expected.gc_candidates.as_ref());
    assert_eq!(opened.device_names(), &expected.device_names[..]);
    assert_eq!(
        opened.superseded_share_sets(),
        &expected.superseded_share_sets[..]
    );
    assert_eq!(opened.verified().issued_at(), 1_700_000_000);
    assert_eq!(opened.verified().signer_device_id(), &device());
    assert_eq!(opened.verified().vault_id(), &vault());
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn two_seals_of_the_same_content_differ_and_each_opens() {
    // The sealed part has a hedged nonce: sealing twice gives two roots, so a replayed seal is
    // never mistaken for the same root (FS-29), and each still opens.
    let fx = Fixture::new();
    let (a, b) = (fx.seal(None), fx.seal(None));
    assert_ne!(a.bytes(), b.bytes());
    assert_ne!(a.root_hash(), b.root_hash());
    assert!(fx.open(b.bytes(), &NOTHING).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_successor_names_its_predecessor_and_may_follow_it() {
    let fx = Fixture::new();
    let one = first(&fx);
    let accepted_one = fx.accepted(&one);
    let two = fx.seal(Some(&accepted_one));
    let last = LastAccepted::Root(accepted_one);
    let opened = fx.open(two.bytes(), &last).expect("opens");
    assert_eq!(opened.chain(), Chain::Direct);
    assert_eq!(opened.root_seq().get(), 2);
    assert_eq!(
        opened.verified().prev_root_hash(),
        Some(accepted_one.root_hash())
    );
    assert_eq!(accepted_one.check_successor(opened.verified()), Ok(()));
    // The same root again is no successor, and neither is one that skips.
    let again = fx
        .verify(&one, &last)
        .expect("the accepted root is read again");
    assert_eq!(again.chain(), Chain::Same);
    assert_eq!(
        accepted_one.check_successor(&again),
        Err(FormatError::Rollback)
    );
    let accepted_two = opened.accepted();
    let three = fx.seal(Some(&accepted_two));
    let skipped = fx.verify(three.bytes(), &last).expect("verifies");
    assert_eq!(skipped.chain(), Chain::Gap { skipped: 1 });
    // A newer root is no rollback: its link to the accepted one is what is missing (`Binding`).
    assert_eq!(
        accepted_one.check_successor(&skipped),
        Err(FormatError::Binding)
    );
    assert_eq!(accepted_two.check_successor(&skipped), Ok(()));
    // A different root at the accepted sequence is a fork.
    let other_two = fx.seal(Some(&accepted_one));
    let other = fx.verify(other_two.bytes(), &NOTHING).expect("verifies");
    assert_eq!(accepted_two.check_successor(&other), Err(FormatError::Fork));
    // So is another root at the first one's sequence (the very hash is `Same`, above).
    let other_one = fx.seal(None);
    let other = fx.verify(other_one.bytes(), &NOTHING).expect("verifies");
    assert_eq!(accepted_one.check_successor(&other), Err(FormatError::Fork));
    // A root older than the accepted one is a rollback.
    assert_eq!(
        accepted_two.check_successor(&again),
        Err(FormatError::Rollback)
    );
}

// ---- The writer refuses what a reader rejects ----

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_writer_refuses_a_write_with_an_unknown_ro_compat_bit_the_configs_included() {
    let mut fx = Fixture::new();
    let mut draft = Fixture::draft();
    draft.features = Features::new(0, 1 << Features::RO_COMPAT_ERASURE, 0);
    assert_eq!(
        write_code(&fx.try_seal(None, &draft)),
        fail(FormatError::Feature)
    );
    // A bit in the config makes every root carry it, and a writer that knows no such bit
    // refuses, whether or not the draft repeats it.
    fx.config.features = Features::new(0, 1 << Features::RO_COMPAT_ERASURE, 0);
    let mut with_bit = Fixture::draft();
    with_bit.features = fx.config.features;
    assert_eq!(
        write_code(&fx.try_seal(None, &with_bit)),
        fail(FormatError::Feature)
    );
    assert_eq!(
        write_code(&fx.try_seal(None, &Fixture::draft())),
        fail(FormatError::Feature)
    );
    // The same root is read: an unknown ro_compat bit allows reading.
    let plain = Fixture::new();
    let file = plain.seal(None);
    let forged = Fixture::forge(file.bytes(), |f| f.fields.features = fx.config.features);
    assert_eq!(code(&fx.verify(&forged, &NOTHING)), Ok(()));
}

#[test]
fn a_writer_refuses_an_incompat_bit_and_features_below_the_configs() {
    let mut fx = Fixture::new();
    let mut draft = Fixture::draft();
    draft.features = Features::new(0, 0, 1 << Features::INCOMPAT_MULTI_WRITER);
    assert_eq!(
        write_code(&fx.try_seal(None, &draft)),
        fail(FormatError::Feature)
    );
    // GREASE bits and unknown compat bits do not stop a write.
    draft.features = Features::new(1 << 7 | 1 << 42, 1 << 58, 1 << 63);
    assert_eq!(write_code(&fx.try_seal(None, &draft)), Ok(()));
    fx.config.features = Features::new(1 << 7, 0, 0);
    assert_eq!(
        write_code(&fx.try_seal(None, &Fixture::draft())),
        fail(FormatError::Downgrade),
        "a root must carry every bit of the config"
    );
}

#[test]
fn a_writer_refuses_a_minimum_format_below_the_configs_or_above_its_own_format() {
    let mut fx = Fixture::new();
    fx.config.min_format_version = 1;
    let mut draft = Fixture::draft();
    draft.min_format_version = 0;
    assert_eq!(
        write_code(&fx.try_seal(None, &draft)),
        fail(FormatError::Downgrade)
    );
    draft.min_format_version = 1;
    assert_eq!(
        write_code(&fx.try_seal(None, &draft)),
        fail(FormatError::Downgrade)
    );
}

#[test]
fn a_writer_refuses_what_the_inputs_forbid() {
    let mut fx = Fixture::new();
    fx.certs.clear();
    assert_eq!(
        write_code(&fx.try_seal(None, &Fixture::draft())),
        fail(FormatError::CertChain)
    );
    let mut fx = Fixture::new();
    fx.set.devices[0].status = DeviceStatus::Revoked;
    assert_eq!(
        write_code(&fx.try_seal(None, &Fixture::draft())),
        fail(FormatError::Revoked)
    );
    let mut fx = Fixture::new();
    fx.certs[0] = VerifiedCertificate::from_verified(
        fx.signer.verifying_key(),
        vault(),
        device(),
        hash_of(9),
        0b10,
    );
    assert_eq!(
        write_code(&fx.try_seal(None, &Fixture::draft())),
        fail(FormatError::CertChain)
    );
    // A signing key that is not the certificate's.
    let fx = Fixture::new();
    let other = crypthix_crypto::sign::SigningKey::from_seed(&[9; 32]).expect("seed");
    let refused =
        fx.with_inputs(|inputs| seal_root(inputs, &other, Predecessor::First, &Fixture::draft()));
    assert_eq!(write_code(&refused), fail(FormatError::CertChain));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_writer_refuses_an_epoch_set_that_disagrees_with_the_active_epoch() {
    let fx = Fixture::new();
    for edit in [
        (|c: &mut RootContent| c.epochs.clear()) as fn(&mut RootContent),
        |c| c.epochs[1].state = EpochState::Draining,
        |c| c.epochs[0].state = EpochState::Active,
        |c| c.epochs[1].file_hash = hash_of(99),
        |c| {
            c.epochs.remove(1);
        },
    ] {
        let mut draft = Fixture::draft();
        edit(&mut draft.content);
        assert_eq!(
            write_code(&fx.try_seal(None, &draft)),
            fail(FormatError::Binding)
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_writer_stops_at_a_sequence_that_would_wrap_and_at_a_body_over_the_cap() {
    let fx = Fixture::new();
    let top = AcceptedRoot::from_state(
        RootSeq::try_new(u64::MAX).expect("non-zero"),
        hash_of(3),
        0,
        DeviceSetSeq::try_new(6).expect("non-zero"),
        Features::EMPTY,
    );
    assert_eq!(
        write_code(&fx.try_seal(Some(&top), &Fixture::draft())),
        fail(FormatError::Limit)
    );
    let mut draft = Fixture::draft();
    draft.content.device_names = (1..=u16::MAX)
        .map(|n| {
            let mut id = [0u8; 16];
            id[..2].copy_from_slice(&n.to_be_bytes());
            DeviceName {
                device_id: DeviceId::try_from_bytes(id).expect("non-zero"),
                name: "a device name of a fair length".to_owned(),
            }
        })
        .collect();
    assert_eq!(
        write_code(&fx.try_seal(None, &draft)),
        fail(FormatError::Limit)
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_writer_refuses_a_predecessor_it_may_not_follow() {
    let fx = Fixture::new();
    let accepted = fx.accepted(&first(&fx));
    let remembered = |min: u16, set: u64, features: Features| {
        AcceptedRoot::from_state(
            accepted.root_seq(),
            *accepted.root_hash(),
            min,
            DeviceSetSeq::try_new(set).expect("non-zero"),
            features,
        )
    };
    let mut fx = Fixture::new();
    fx.config.min_format_version = 0;
    // The previous root had a higher device set, minimum format or more feature bits.
    assert_eq!(
        write_code(&fx.try_seal(Some(&remembered(0, 7, Features::EMPTY)), &Fixture::draft())),
        fail(FormatError::Rollback)
    );
    assert_eq!(
        write_code(&fx.try_seal(Some(&remembered(1, 6, Features::EMPTY)), &Fixture::draft())),
        fail(FormatError::Downgrade)
    );
    assert_eq!(
        write_code(&fx.try_seal(
            Some(&remembered(0, 6, Features::new(1 << 7, 0, 0))),
            &Fixture::draft()
        )),
        fail(FormatError::Downgrade)
    );
    assert_eq!(
        write_code(&fx.try_seal(Some(&remembered(0, 6, Features::EMPTY)), &Fixture::draft())),
        Ok(())
    );
}

// ---- FS-79 step 1: the preamble, the type, the config's features, the envelope ----

#[test]
fn step_one_reads_the_preamble_in_the_order_of_fs_07() {
    let fx = Fixture::new();
    let file = first(&fx);
    let parse =
        |bytes: &[u8]| fx.with_inputs(|inputs| ParsedRoot::parse(bytes, inputs.config).map(|_| ()));
    let edit = |at: usize, value: u8| {
        let mut bytes = file.clone();
        bytes[at] = value;
        bytes
    };
    assert_eq!(parse(&file), Ok(()));
    assert_eq!(parse(&edit(0, 0)), Err(FormatError::Magic));
    assert_eq!(parse(&file[..19]), Err(FormatError::Truncated));
    assert_eq!(parse(&edit(9, 1)), Err(FormatError::UnsupportedFormat));
    assert_eq!(parse(&edit(11, 2)), Err(FormatError::UnsupportedSuite));
    assert_eq!(parse(&edit(12, 0x20)), Err(FormatError::UnknownType));
    assert_eq!(parse(&edit(13, 2)), Err(FormatError::UnsupportedStruct));
    assert_eq!(parse(&edit(15, 1)), Err(FormatError::Flags));
    assert_eq!(parse(&file[..file.len() - 1]), Err(FormatError::Truncated));
    assert_eq!(
        parse(&[file.as_slice(), &[0]].concat()),
        Err(FormatError::TrailingBytes)
    );
    // A file of another type, however valid, is not a root (FS-06).
    assert_eq!(parse(&edit(12, 0x01)), Err(FormatError::NameMismatch));
    assert_eq!(parse(&edit(12, 0x10)), Err(FormatError::NameMismatch));
    let mut capped = file.clone();
    capped[16..20].copy_from_slice(&((1u32 << 20) + 1).to_be_bytes());
    assert_eq!(parse(&capped), Err(FormatError::Limit));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_body_is_accepted_at_exactly_one_mebibyte_and_refused_one_above() {
    let fx = Fixture::new();
    let file = first(&fx);
    let of_len = |target: usize| {
        let mut size = 200usize;
        for _ in 0..6 {
            let forged = Fixture::forge(&file, |f| f.fields.sealed = vec![7; size]);
            let len = forged.len() - Preamble::LEN;
            if len == target {
                return forged;
            }
            size = usize::try_from(
                isize::try_from(size).expect("fits") + target.cast_signed() - len.cast_signed(),
            )
            .expect("positive");
        }
        panic!("no sealed length gives a body of {target} bytes");
    };
    let at_cap = of_len(1 << 20);
    // Verified, since the signature is right, and the seal does not open.
    assert!(fx.verify(&at_cap, &NOTHING).is_ok());
    assert_eq!(
        code(&fx.open(&at_cap, &NOTHING)),
        fail(FormatError::Decrypt)
    );
    let above = Fixture::forge(&file, |f| {
        f.fields.sealed = vec![7; 1 << 20];
    });
    assert!(above.len() - Preamble::LEN > 1 << 20);
    assert_eq!(code(&fx.verify(&above, &NOTHING)), fail(FormatError::Limit));
}

#[test]
fn step_one_checks_the_config_for_an_unknown_incompat_bit_after_the_preamble() {
    let mut fx = Fixture::new();
    let file = first(&fx);
    fx.config.features = Features::new(0, 0, 1 << Features::INCOMPAT_MULTI_WRITER);
    assert_eq!(
        code(&fx.verify(&file, &NOTHING)),
        fail(FormatError::Feature)
    );
    let mut bad_magic = file.clone();
    bad_magic[0] = 0;
    assert_eq!(
        code(&fx.verify(&bad_magic, &NOTHING)),
        fail(FormatError::Magic)
    );
    // GREASE bits in the config are ignored.
    fx.config.features = Features::new(1 << 42, 1 << 58, 1 << 63);
    let forged = Fixture::forge(&file, |f| f.fields.features = fx.config.features);
    assert_eq!(code(&fx.verify(&forged, &NOTHING)), Ok(()));
}

#[test]
fn the_envelope_must_be_one_array_of_a_body_a_signer_and_a_signature() {
    use crate::table::test_support::{array, bstr, uint};
    let fx = Fixture::new();
    let file = first(&fx);
    let with_body = |body: Vec<u8>| {
        let mut bytes = Preamble::new(FileType::VaultRoot, 0)
            .expect("cap")
            .to_bytes()
            .to_vec();
        let len = u32::try_from(body.len()).expect("fits");
        bytes[16..20].copy_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(&body);
        bytes
    };
    let envelope = |body: &[u8], signer: &[u8], signature: &[u8]| {
        array(&[bstr(body), bstr(signer), bstr(signature)])
    };
    let cases: Vec<(Vec<u8>, FormatError)> = vec![
        (array(&[]), FormatError::Schema),
        (array(&[bstr(b""), bstr(&[1; 32])]), FormatError::Schema),
        (
            array(&[bstr(b""), bstr(&[1; 32]), bstr(&[1; 64]), uint(1)]),
            FormatError::Schema,
        ),
        (uint(1), FormatError::Schema),
        (envelope(b"", &[1; 31], &[1; 64]), FormatError::Schema),
        (envelope(b"", &[1; 32], &[1; 63]), FormatError::Schema),
        (envelope(b"", &[0; 32], &[1; 64]), FormatError::ZeroValue),
        (vec![0x83, 0x40], FormatError::Limit),
        (vec![0x98], FormatError::Truncated),
        (vec![0x9f, 0xff], FormatError::NonCanonical),
        (
            vec![0x98, 0x03, 0x40, 0x40, 0x40],
            FormatError::NonCanonical,
        ),
    ];
    for (body, error) in cases {
        let bytes = with_body(body.clone());
        assert_eq!(
            code(&fx.verify(&bytes, &NOTHING)),
            fail(error),
            "{body:02x?}"
        );
    }
    let unknown = Fixture::forge(&file, |f| {
        f.envelope_signer =
            Some(crypthix_types::id::KeyId::try_from_bytes([1; 32]).expect("non-zero"));
    });
    assert_eq!(
        code(&fx.verify(&unknown, &NOTHING)),
        fail(FormatError::CertChain)
    );
}

// ---- FS-79 step 2: the certificate and the signature ----

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn step_two_finds_the_certificate_by_the_signers_key_id_and_checks_it() {
    let file = first(&Fixture::new());
    let mut fx = Fixture::new();
    fx.certs.clear();
    assert_eq!(
        code(&fx.verify(&file, &NOTHING)),
        fail(FormatError::CertChain)
    );
    let mut fx = Fixture::new();
    let other = crypthix_crypto::sign::SigningKey::from_seed(&[9; 32]).expect("seed");
    fx.certs[0] = VerifiedCertificate::from_verified(
        other.verifying_key(),
        vault(),
        device(),
        hash_of(9),
        0b1,
    );
    assert_eq!(
        code(&fx.verify(&file, &NOTHING)),
        fail(FormatError::CertChain),
        "another key"
    );
    let mut fx = Fixture::new();
    fx.certs[0] = VerifiedCertificate::from_verified(
        fx.signer.verifying_key(),
        crypthix_types::id::VaultId::try_from_bytes([2; 16]).expect("non-zero"),
        device(),
        hash_of(9),
        0b11,
    );
    assert_eq!(
        code(&fx.verify(&file, &NOTHING)),
        fail(FormatError::CertChain),
        "another vault"
    );
    for capabilities in [0, 0b10, 0b1000] {
        let mut fx = Fixture::new();
        fx.certs[0] = VerifiedCertificate::from_verified(
            fx.signer.verifying_key(),
            vault(),
            device(),
            hash_of(9),
            capabilities,
        );
        assert_eq!(
            code(&fx.verify(&file, &NOTHING)),
            fail(FormatError::CertChain),
            "{capabilities:#b}"
        );
    }
    let mut fx = Fixture::new();
    fx.certs[0] = VerifiedCertificate::from_verified(
        fx.signer.verifying_key(),
        vault(),
        device(),
        hash_of(9),
        CAPABILITY_SIGN_ROOT,
    );
    assert_eq!(code(&fx.verify(&file, &NOTHING)), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn step_two_verifies_the_signature_over_the_raw_body_with_the_root_label_and_context() {
    let fx = Fixture::new();
    let file = first(&fx);
    let flip = |byte: usize| -> Box<dyn FnOnce([u8; 64]) -> [u8; 64]> {
        Box::new(move |mut signature| {
            signature[byte] ^= 1;
            signature
        })
    };
    let bad = Fixture::forge(&file, |f| f.signature = Some(flip(0)));
    assert_eq!(
        code(&fx.verify(&bad, &NOTHING)),
        fail(FormatError::Signature)
    );
    let bad = Fixture::forge(&file, |f| f.signature = Some(flip(63)));
    assert_eq!(
        code(&fx.verify(&bad, &NOTHING)),
        fail(FormatError::Signature)
    );
    // A signature by another key, under the signer's key ID.
    let other = crypthix_crypto::sign::SigningKey::from_seed(&[9; 32]).expect("seed");
    let forged = Fixture::forge(&file, |f| {
        f.signer = other;
        f.envelope_signer = Some(signing_id());
    });
    assert_eq!(
        code(&fx.verify(&forged, &NOTHING)),
        fail(FormatError::Signature)
    );
    // File-type and label confusion: a manifest, config or device-set signature is no root's.
    let config_context = Preamble::new(FileType::VaultConfig, 0)
        .expect("cap")
        .context();
    let manifest_context =
        Preamble::synthetic_context(crypthix_types::registry::NestedType::Manifest);
    for (label, context) in [
        (
            SigLabel::Manifest,
            Preamble::new(FileType::VaultRoot, 0)
                .expect("cap")
                .context(),
        ),
        (SigLabel::Manifest, manifest_context),
        (SigLabel::Root, manifest_context),
        (SigLabel::Root, config_context),
        (
            SigLabel::Config,
            Preamble::new(FileType::VaultRoot, 0)
                .expect("cap")
                .context(),
        ),
        (SigLabel::DeviceSet, config_context),
    ] {
        let forged = Fixture::forge(&file, |f| {
            f.label = label;
            f.context = context;
        });
        assert_eq!(
            code(&fx.verify(&forged, &NOTHING)),
            fail(FormatError::Signature),
            "{label:?}"
        );
    }
    // The signature covers the body: the body of a field changed after signing, under the
    // signature of the original, fails; the same edit signed afresh is a valid root.
    let original = signature_of(&file);
    let edited = Fixture::forge(&file, |f| {
        f.fields.issued_at += 1;
        f.signature = Some(Box::new(move |_| original));
    });
    assert_eq!(
        code(&fx.verify(&edited, &NOTHING)),
        fail(FormatError::Signature)
    );
    let resigned = Fixture::forge(&file, |f| f.fields.issued_at += 1);
    assert_eq!(code(&fx.verify(&resigned, &NOTHING)), Ok(()));
}

fn signing_id() -> crypthix_types::id::KeyId {
    super::test_support::signing_key().verifying_key().key_id()
}

// ---- FS-79 step 3: decode and bind ----

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn step_three_decodes_only_what_the_signature_covers_and_binds_the_certificate() {
    let fx = Fixture::new();
    let file = first(&fx);
    let bind = |edit: fn(&mut super::fields::RootFields)| {
        let forged = Fixture::forge(&file, |f| edit(&mut f.fields));
        code(&fx.verify(&forged, &NOTHING))
    };
    assert_eq!(
        bind(|f| f.vault_id =
            crypthix_types::id::VaultId::try_from_bytes([2; 16]).expect("non-zero")),
        fail(FormatError::Binding)
    );
    assert_eq!(
        bind(|f| f.signer_device_id = DeviceId::try_from_bytes([2; 16]).expect("non-zero")),
        fail(FormatError::Binding)
    );
    assert_eq!(
        bind(|f| f.signer_cert_hash = hash_of(2)),
        fail(FormatError::Binding)
    );
    assert_eq!(bind(|_| ()), Ok(()));
    // A body that is not a map is a schema error, but only once its signature holds.
    let garbage = Fixture::forge(&file, |f| f.raw_body = Some(vec![0x01]));
    assert_eq!(
        code(&fx.verify(&garbage, &NOTHING)),
        fail(FormatError::Schema)
    );
    let unsigned_garbage = Fixture::forge(&file, |f| {
        f.raw_body = Some(vec![0x01]);
        f.signature = Some(Box::new(|mut s| {
            s[5] ^= 1;
            s
        }));
    });
    assert_eq!(
        code(&fx.verify(&unsigned_garbage, &NOTHING)),
        fail(FormatError::Signature)
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn step_three_checks_format_suite_minimum_and_features_before_the_binding() {
    let mut fx = Fixture::new();
    let file = first(&fx);
    let check = |fx: &Fixture, edit: &dyn Fn(&mut super::fields::RootFields)| {
        let forged = Fixture::forge(&file, |f| edit(&mut f.fields));
        code(&fx.verify(&forged, &NOTHING))
    };
    assert_eq!(
        check(&fx, &|f| f.format_version = 1),
        fail(FormatError::UnsupportedFormat)
    );
    assert_eq!(
        check(&fx, &|f| f.suite_id = 2),
        fail(FormatError::UnsupportedSuite)
    );
    assert_eq!(
        check(&fx, &|f| f.min_format_version = 1),
        fail(FormatError::Downgrade),
        "above its own format"
    );
    assert_eq!(
        check(&fx, &|f| f.features =
            Features::new(0, 0, 1 << Features::INCOMPAT_MULTI_WRITER)),
        fail(FormatError::Feature)
    );
    assert_eq!(
        check(&fx, &|f| f.features =
            Features::new(0, 1 << Features::RO_COMPAT_LOG, 0)),
        Ok(())
    );
    fx.config.features = Features::new(1 << 7, 2, 0);
    assert_eq!(
        check(&fx, &|f| f.features = Features::new(1 << 7, 0, 0)),
        fail(FormatError::Downgrade)
    );
    assert_eq!(
        check(&fx, &|f| f.features = Features::new(1 << 7, 2, 0)),
        Ok(())
    );
    assert_eq!(
        check(&fx, &|f| f.features = Features::new(1 << 7 | 1, 3, 0)),
        Ok(())
    );
    let mut fx = Fixture::new();
    fx.config.min_format_version = 1;
    assert_eq!(
        check(&fx, &|f| f.min_format_version = 0),
        fail(FormatError::Downgrade)
    );
}

// ---- FS-79 step 4: the config, the device set, the signer and the epoch ----

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn step_four_binds_the_config_the_device_set_and_the_active_epoch_by_hash() {
    let fx = Fixture::new();
    let file = first(&fx);
    let check = |edit: &dyn Fn(&mut super::fields::RootFields)| {
        let forged = Fixture::forge(&file, |f| edit(&mut f.fields));
        code(&fx.verify(&forged, &NOTHING))
    };
    let binding = fail(FormatError::Binding);
    assert_eq!(check(&|f| f.config_hash = hash_of(2)), binding);
    assert_eq!(check(&|f| f.device_set_hash = hash_of(2)), binding);
    assert_eq!(
        check(&|f| f.device_set_seq = DeviceSetSeq::try_new(7).expect("non-zero")),
        binding
    );
    assert_eq!(
        check(&|f| f.active_epoch = Epoch::try_new(3).expect("non-zero")),
        binding
    );
    assert_eq!(check(&|f| f.active_epoch_file_hash = hash_of(2)), binding);
    assert_eq!(check(&|_| ()), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn step_four_requires_an_active_signer_with_the_named_certificate_in_the_set() {
    let file = first(&Fixture::new());
    let run = |edit: &dyn Fn(&mut Fixture)| {
        let mut fx = Fixture::new();
        edit(&mut fx);
        code(&fx.verify(&file, &NOTHING))
    };
    assert_eq!(
        run(&|fx| fx.set.devices.clear()),
        fail(FormatError::CertChain)
    );
    assert_eq!(
        run(&|fx| fx.set.devices[0].cert_hash = hash_of(2)),
        fail(FormatError::CertChain)
    );
    assert_eq!(
        run(&|fx| fx.set.devices[0].status = DeviceStatus::Revoked),
        fail(FormatError::Revoked)
    );
    assert_eq!(
        run(&|fx| {
            fx.set.devices[0].status = DeviceStatus::Revoked;
            fx.set.devices[0].cert_hash = hash_of(2);
        }),
        fail(FormatError::Revoked)
    );
    assert_eq!(
        run(&|fx| fx.set.vault_id =
            crypthix_types::id::VaultId::try_from_bytes([2; 16]).expect("non-zero")),
        fail(FormatError::Binding)
    );
    assert_eq!(run(&|_| ()), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn step_four_holds_the_device_set_to_the_configs_minimum() {
    let file = first(&Fixture::new());
    let run = |seq: u64, hash: Hash32| {
        let mut fx = Fixture::new();
        fx.config.min_device_set_seq = DeviceSetSeq::try_new(seq).expect("non-zero");
        fx.config.min_device_set_hash = hash;
        code(&fx.verify(&file, &NOTHING))
    };
    assert_eq!(
        run(7, hash_of(0x31)),
        fail(FormatError::Rollback),
        "one above"
    );
    assert_eq!(run(6, hash_of(7)), Ok(()), "exactly the minimum");
    assert_eq!(run(5, hash_of(0x31)), Ok(()), "one below");
    assert_eq!(
        run(6, hash_of(0x31)),
        fail(FormatError::Binding),
        "another set at the minimum's sequence"
    );
    assert_eq!(run(u64::MAX, hash_of(7)), fail(FormatError::Rollback));
}

// ---- FS-79 step 5: monotonicity, with the verified root it applies to ----

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn step_five_applies_the_last_accepted_root() {
    let fx = Fixture::new();
    let one = first(&fx);
    let accepted_one = fx.accepted(&one);
    let two = fx.seal(Some(&accepted_one));
    let accepted_two = fx.accepted_after(two.bytes(), &accepted_one);
    let run = |file: &[u8], last: LastAccepted| fx.verify(file, &last).map(|v| v.chain());
    assert_eq!(run(&one, NOTHING).ok(), Some(Chain::Start));
    assert_eq!(run(two.bytes(), NOTHING).ok(), Some(Chain::Unanchored));
    assert_eq!(
        run(&one, LastAccepted::Root(accepted_one)).ok(),
        Some(Chain::Same)
    );
    assert_eq!(
        run(two.bytes(), LastAccepted::Root(accepted_one)).ok(),
        Some(Chain::Direct)
    );
    assert_eq!(
        code(&run(&one, LastAccepted::Root(accepted_two))),
        fail(FormatError::Rollback)
    );
    let fork = fx.seal(Some(&accepted_one));
    assert_eq!(
        code(&run(fork.bytes(), LastAccepted::Root(accepted_two))),
        fail(FormatError::Fork)
    );
    // The next root must name the accepted root's hash.
    let wrong_prev = Fixture::forge(two.bytes(), |f| f.fields.prev_root_hash = Some(hash_of(2)));
    assert_eq!(
        code(&run(&wrong_prev, LastAccepted::Root(accepted_one))),
        fail(FormatError::Fork)
    );
}

impl Fixture {
    fn accepted_after(&self, file: &[u8], last: &AcceptedRoot) -> AcceptedRoot {
        self.open(file, &LastAccepted::Root(*last))
            .expect("opens")
            .accepted()
    }
}

// ---- FS-79 step 6: the sealed part ----

#[test]
fn step_six_needs_the_active_epochs_key() {
    let fx = Fixture::new();
    let file = first(&fx);
    let verified = fx.verify(&file, &NOTHING).expect("verifies");
    let other_kek = KdfKey::from_bytes([6; 32]).expect("non-zero");
    let open = |verified: VerifiedRoot, epoch: u32, file_hash: Hash32, kek: &KdfKey| {
        code(&verified.open(&ActiveEpoch::from_verified(
            Epoch::try_new(epoch).expect("non-zero"),
            file_hash,
            kek,
        )))
    };
    assert_eq!(open(verified.clone(), 2, hash_of(12), &fx.kek), Ok(()));
    assert_eq!(
        open(verified.clone(), 3, hash_of(12), &fx.kek),
        fail(FormatError::MissingKey)
    );
    assert_eq!(
        open(verified.clone(), 2, hash_of(13), &fx.kek),
        fail(FormatError::Binding)
    );
    assert_eq!(
        open(verified, 2, hash_of(12), &other_kek),
        fail(FormatError::Decrypt)
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn step_six_opens_only_the_sealed_part_of_this_root() {
    let fx = Fixture::new();
    let file = first(&fx);
    let plain = plain_of(&Fixture::draft().content);
    let with_sealed = |seq: u64, plain: &[u8]| {
        let sealed = fx.seal_plain(seq, plain);
        let forged = Fixture::forge(&file, |f| f.fields.sealed = sealed);
        code(&fx.open(&forged, &NOTHING))
    };
    assert_eq!(with_sealed(1, &plain), Ok(()));
    // T-43: the sealed part of another root, even with a valid signature over the whole.
    assert_eq!(with_sealed(2, &plain), fail(FormatError::Decrypt));
    assert_eq!(with_sealed(u64::MAX, &plain), fail(FormatError::Decrypt));
    let short = Fixture::forge(&file, |f| f.fields.sealed = vec![7; 71]);
    assert_eq!(
        code(&fx.open(&short, &NOTHING)),
        fail(FormatError::Truncated)
    );
    let empty = Fixture::forge(&file, |f| f.fields.sealed = Vec::new());
    assert_eq!(
        code(&fx.open(&empty, &NOTHING)),
        fail(FormatError::Truncated)
    );
    let zero_nonce = Fixture::forge(&file, |f| f.fields.sealed = vec![0; 100]);
    assert_eq!(
        code(&fx.open(&zero_nonce, &NOTHING)),
        fail(FormatError::ZeroValue)
    );
    let tampered = Fixture::forge(&file, |f| {
        let last = f.fields.sealed.len() - 1;
        f.fields.sealed[last] ^= 1;
    });
    assert_eq!(
        code(&fx.open(&tampered, &NOTHING)),
        fail(FormatError::Decrypt)
    );
    let mut other_vault = Fixture::new();
    other_vault.kek = KdfKey::from_bytes([5; 32]).expect("non-zero");
    // Padding and schema are the plaintext's, after the seal.
    let mut longer = plain.clone();
    longer.push(0);
    assert_eq!(with_sealed(1, &longer), fail(FormatError::Padding));
    assert_eq!(
        with_sealed(1, &[0xa0, 0, 0, 0, 0, 0, 0, 0]),
        fail(FormatError::Padding)
    );
    assert_eq!(with_sealed(1, &[0xa0]), fail(FormatError::Schema));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn step_six_checks_the_epoch_set_against_the_clear_fields() {
    let fx = Fixture::new();
    let file = first(&fx);
    let check = |edit: fn(&mut RootContent)| {
        let mut content = Fixture::draft().content;
        edit(&mut content);
        let sealed = fx.seal_plain(1, &plain_of(&content));
        let forged = Fixture::forge(&file, |f| f.fields.sealed = sealed);
        code(&fx.open(&forged, &NOTHING))
    };
    assert_eq!(check(|_| ()), Ok(()));
    let binding = fail(FormatError::Binding);
    assert_eq!(check(|c| c.epochs.clear()), binding);
    assert_eq!(check(|c| c.epochs[1].state = EpochState::Draining), binding);
    assert_eq!(check(|c| c.epochs[0].state = EpochState::Active), binding);
    assert_eq!(check(|c| c.epochs[1].file_hash = hash_of(99)), binding);
    assert_eq!(check(|c| c.epochs.truncate(1)), binding);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_reserved_field_without_its_feature_bit_is_refused_when_the_root_is_opened() {
    // Key 2 (`log_head`) in the sealed part with no ro_compat bit 0 in the clear fields.
    let fx = Fixture::new();
    let file = first(&fx);
    let content = Fixture::draft().content;
    let head = map(&[(-1, uint(1)), (-2, bstr(&[1; 32]))]);
    let plain = pad(&map_with_extra(&plain_of(&content), 2, head));
    let sealed = fx.seal_plain(1, &plain);
    let forged = Fixture::forge(&file, |f| f.fields.sealed = sealed.clone());
    assert_eq!(code(&fx.open(&forged, &NOTHING)), fail(FormatError::Schema));
    let with_bit = Fixture::forge(&file, |f| {
        f.fields.sealed = sealed.clone();
        f.fields.features = Features::new(0, 1, 0);
    });
    assert_eq!(code(&fx.open(&with_bit, &NOTHING)), Ok(()));
}

// ---- Two failures: the first in the order of FS-79 is the one reported ----

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn of_two_failures_the_earlier_step_decides() {
    let file = first(&Fixture::new());
    let fx = Fixture::new();
    let wrong_signature: fn(&mut super::test_support::Forge) = |f| {
        f.signature = Some(Box::new(|mut s| {
            s[0] ^= 1;
            s
        }));
    };
    // Step 1 before everything.
    let mut config_feature = Fixture::new();
    config_feature.config.features = Features::new(0, 0, 8);
    let mut bad_magic = file.clone();
    bad_magic[0] = 0;
    assert_eq!(
        code(&config_feature.verify(&bad_magic, &NOTHING)),
        fail(FormatError::Magic)
    );
    // Step 2: the certificate before the signature, the signature before the body.
    let mut no_cert = Fixture::new();
    no_cert.certs.clear();
    let bad_sig = Fixture::forge(&file, wrong_signature);
    assert_eq!(
        code(&no_cert.verify(&bad_sig, &NOTHING)),
        fail(FormatError::CertChain)
    );
    let mut weak = Fixture::new();
    weak.certs[0] = VerifiedCertificate::from_verified(
        weak.signer.verifying_key(),
        vault(),
        device(),
        hash_of(9),
        0,
    );
    assert_eq!(
        code(&weak.verify(&bad_sig, &NOTHING)),
        fail(FormatError::CertChain)
    );
    let bad_body_and_sig = Fixture::forge(&file, |f| {
        wrong_signature(f);
        f.raw_body = Some(vec![0x01]);
    });
    assert_eq!(
        code(&fx.verify(&bad_body_and_sig, &NOTHING)),
        fail(FormatError::Signature)
    );
    // Step 3: a decode error before the checks of format, features and binding; those before
    // the binding of the certificate.
    let critical = Fixture::forge(&file, |f| {
        let mut body = f.fields.encode().expect("encodes");
        body = map_with_extra(&body, -14, vec![0x01]);
        f.raw_body = Some(body);
        f.fields.vault_id = crypthix_types::id::VaultId::try_from_bytes([2; 16]).expect("non-zero");
    });
    assert_eq!(
        code(&fx.verify(&critical, &NOTHING)),
        fail(FormatError::UnknownCritical)
    );
    let feature_and_binding = Fixture::forge(&file, |f| {
        f.fields.features = Features::new(0, 0, 8);
        f.fields.signer_device_id = DeviceId::try_from_bytes([2; 16]).expect("non-zero");
    });
    assert_eq!(
        code(&fx.verify(&feature_and_binding, &NOTHING)),
        fail(FormatError::Feature)
    );
    let downgrade_and_binding = Fixture::forge(&file, |f| {
        f.fields.min_format_version = 1;
        f.fields.signer_device_id = DeviceId::try_from_bytes([2; 16]).expect("non-zero");
    });
    assert_eq!(
        code(&fx.verify(&downgrade_and_binding, &NOTHING)),
        fail(FormatError::Downgrade)
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn of_two_failures_in_steps_three_to_six_the_earlier_step_decides() {
    let file = first(&Fixture::new());
    let fx = Fixture::new();
    let revoked = {
        let mut revoked = Fixture::new();
        revoked.set.devices[0].status = DeviceStatus::Revoked;
        revoked
    };
    // Step 3 (binding) before step 4 (device set).
    let wrong_device = Fixture::forge(&file, |f| {
        f.fields.signer_device_id = DeviceId::try_from_bytes([2; 16]).expect("non-zero");
    });
    assert_eq!(
        code(&revoked.verify(&wrong_device, &NOTHING)),
        fail(FormatError::Binding)
    );
    // Step 4: hashes before the minimum and the signer; the signer before the epoch; all of
    // step 4 before monotonicity.
    let mut min_too_high = Fixture::new();
    min_too_high.config.min_device_set_seq = DeviceSetSeq::try_new(9).expect("non-zero");
    let wrong_config = Fixture::forge(&file, |f| f.fields.config_hash = hash_of(2));
    assert_eq!(
        code(&min_too_high.verify(&wrong_config, &NOTHING)),
        fail(FormatError::Binding)
    );
    assert_eq!(
        code(&min_too_high.verify(&file, &NOTHING)),
        fail(FormatError::Rollback)
    );
    let mut revoked_and_min = Fixture::new();
    revoked_and_min.set.devices[0].status = DeviceStatus::Revoked;
    revoked_and_min.config.min_device_set_seq = DeviceSetSeq::try_new(9).expect("non-zero");
    assert_eq!(
        code(&revoked_and_min.verify(&file, &NOTHING)),
        fail(FormatError::Rollback)
    );
    let newer = LastAccepted::Root(AcceptedRoot::from_state(
        RootSeq::try_new(9).expect("non-zero"),
        hash_of(3),
        0,
        DeviceSetSeq::try_new(6).expect("non-zero"),
        Features::EMPTY,
    ));
    assert_eq!(
        code(&revoked.verify(&file, &newer)),
        fail(FormatError::Revoked)
    );
    let wrong_epoch = Fixture::forge(&file, |f| f.fields.active_epoch_file_hash = hash_of(2));
    assert_eq!(
        code(&fx.verify(&wrong_epoch, &newer)),
        fail(FormatError::Binding)
    );
    // Step 5 before step 6: an old root with a seal that would not open is a rollback.
    let old_and_sealed_wrong = Fixture::forge(&file, |f| f.fields.sealed = vec![7; 100]);
    assert_eq!(
        code(&fx.open(&old_and_sealed_wrong, &newer)),
        fail(FormatError::Rollback)
    );
    assert_eq!(
        code(&fx.open(&old_and_sealed_wrong, &NOTHING)),
        fail(FormatError::Decrypt)
    );
}

// ---- Tampering ----

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn no_single_bit_flip_truncation_or_extension_of_a_root_is_accepted() {
    let fx = Fixture::new();
    let accepted = fx.accepted(&first(&fx));
    let file = fx.seal(Some(&accepted)).bytes().to_vec();
    let last = LastAccepted::Root(accepted);
    assert_eq!(code(&fx.open(&file, &last)), Ok(()));
    // All eight bits of the preamble, the envelope's heads and the signer (the first 128
    // bytes) and of the signature (the last 64); in the rest the bit rotates through all eight
    // over the file, since a flip there costs a signature check and the sealed part is
    // authenticated as a whole.
    for at in 0..file.len() {
        let all = at < 128 || at >= file.len() - 64;
        for bit in 0..8 {
            if !all && bit != at % 8 {
                continue;
            }
            let mut bytes = file.clone();
            bytes[at] ^= 1 << bit;
            assert!(fx.open(&bytes, &last).is_err(), "byte {at} bit {bit}");
        }
    }
    for len in 0..file.len() {
        assert!(fx.open(&file[..len], &last).is_err(), "cut to {len}");
    }
    let mut longer = file.clone();
    longer.push(0);
    assert!(fx.open(&longer, &last).is_err());
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn every_clear_field_changed_with_a_valid_signature_is_caught_by_the_check_that_owns_it() {
    let fx = Fixture::new();
    let accepted = fx.accepted(&first(&fx));
    let file = fx.seal(Some(&accepted)).bytes().to_vec();
    let last = LastAccepted::Root(accepted);
    let case = |edit: &dyn Fn(&mut super::fields::RootFields)| {
        let forged = Fixture::forge(&file, |f| edit(&mut f.fields));
        code(&fx.open(&forged, &last))
    };
    let seq = |n: u64| RootSeq::try_new(n).expect("non-zero");
    let id = |n: u8| DeviceId::try_from_bytes([n; 16]).expect("non-zero");
    assert_eq!(case(&|_| ()), Ok(()));
    assert_eq!(case(&|f| f.root_seq = seq(1)), fail(FormatError::Schema));
    assert_eq!(case(&|f| f.root_seq = seq(3)), fail(FormatError::Decrypt));
    assert_eq!(
        case(&|f| f.root_seq = seq(2).checked_next().expect("room")),
        fail(FormatError::Decrypt)
    );
    assert_eq!(
        case(&|f| f.prev_root_hash = Some(hash_of(2))),
        fail(FormatError::Fork)
    );
    assert_eq!(
        case(&|f| f.prev_root_hash = None),
        fail(FormatError::Schema)
    );
    assert_eq!(
        case(&|f| f.vault_id =
            crypthix_types::id::VaultId::try_from_bytes([2; 16]).expect("non-zero")),
        fail(FormatError::Binding)
    );
    assert_eq!(
        case(&|f| f.format_version = 1),
        fail(FormatError::UnsupportedFormat)
    );
    assert_eq!(
        case(&|f| f.min_format_version = 1),
        fail(FormatError::Downgrade)
    );
    assert_eq!(
        case(&|f| f.suite_id = 2),
        fail(FormatError::UnsupportedSuite)
    );
    assert_eq!(
        case(&|f| f.features = Features::new(0, 0, 8)),
        fail(FormatError::Feature)
    );
    assert_eq!(
        case(&|f| f.active_epoch = Epoch::try_new(3).expect("non-zero")),
        fail(FormatError::Binding)
    );
    assert_eq!(
        case(&|f| f.active_epoch_file_hash = hash_of(2)),
        fail(FormatError::Binding)
    );
    assert_eq!(
        case(&|f| f.config_hash = hash_of(2)),
        fail(FormatError::Binding)
    );
    assert_eq!(
        case(&|f| f.device_set_seq = DeviceSetSeq::try_new(7).expect("non-zero")),
        fail(FormatError::Binding)
    );
    assert_eq!(
        case(&|f| f.device_set_hash = hash_of(2)),
        fail(FormatError::Binding)
    );
    assert_eq!(
        case(&|f| f.signer_device_id = id(2)),
        fail(FormatError::Binding)
    );
    assert_eq!(
        case(&|f| f.signer_cert_hash = hash_of(2)),
        fail(FormatError::Binding)
    );
    assert_eq!(case(&|f| f.sealed[10] ^= 1), fail(FormatError::Decrypt));
    // `issued_at` carries no rule of its own: it is signed, and a signer may set it as it likes.
    let later = Fixture::forge(&file, |f| f.fields.issued_at = 5);
    assert_eq!(
        fx.open(&later, &last)
            .map(|o| o.verified().issued_at())
            .ok(),
        Some(5)
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_root_cannot_be_mixed_with_parts_of_another_root_of_another_time() {
    // T-43. Roots A (sequence 1) and B (sequence 2), and a later device set, config and epoch.
    let fx = Fixture::new();
    let a = first(&fx);
    let accepted = fx.accepted(&a);
    let b = fx.seal(Some(&accepted));
    let last = LastAccepted::Root(accepted);
    // B's sealed part under A's clear fields and A's under B's, each signed afresh.
    let take_sealed = |from: &[u8]| {
        let mut sealed = Vec::new();
        Fixture::forge(from, |f| sealed = f.fields.sealed.clone());
        sealed
    };
    let a_with_b = Fixture::forge(&a, |f| f.fields.sealed = take_sealed(b.bytes()));
    assert_eq!(
        code(&fx.open(&a_with_b, &NOTHING)),
        fail(FormatError::Decrypt)
    );
    let b_with_a = Fixture::forge(b.bytes(), |f| f.fields.sealed = take_sealed(&a));
    assert_eq!(code(&fx.open(&b_with_a, &last)), fail(FormatError::Decrypt));
    // Spliced without a new signature, a file does not verify at all: B's sealed part or B's
    // clear fields under A's signature, and the other way round (and, at one sequence, the
    // clear fields of another root with the same sequence).
    let keep = |signature: [u8; 64]| -> Resign { Box::new(move |_| signature) };
    let a_signature = signature_of(&a);
    let spliced_sealed = Fixture::forge(&a, |f| {
        f.fields.sealed = take_sealed(b.bytes());
        f.signature = Some(keep(a_signature));
    });
    assert_eq!(
        code(&fx.verify(&spliced_sealed, &NOTHING)),
        fail(FormatError::Signature)
    );
    let b_clear = Fixture::forge(b.bytes(), |f| f.fields.sealed = take_sealed(&a));
    let spliced_clear = Fixture::forge(&a, |f| {
        f.fields = Fixture::forge_fields(&b_clear);
        f.signature = Some(keep(a_signature));
    });
    assert_eq!(
        code(&fx.verify(&spliced_clear, &NOTHING)),
        fail(FormatError::Signature)
    );
    let another_one = fx.seal(None);
    let spliced_same_seq = Fixture::forge(&a, |f| {
        f.fields = Fixture::forge_fields(another_one.bytes());
        f.signature = Some(keep(a_signature));
    });
    assert_eq!(
        code(&fx.verify(&spliced_same_seq, &NOTHING)),
        fail(FormatError::Signature)
    );
    // The same root under an older or newer config, device set or epoch file.
    for edit in [
        (|fx: &mut Fixture| fx.config.config_hash = hash_of(0x44)) as fn(&mut Fixture),
        |fx| fx.set.hash = hash_of(0x44),
        |fx| fx.epoch_hash = hash_of(0x44),
    ] {
        let mut other = Fixture::new();
        edit(&mut other);
        assert_eq!(
            code(&other.verify(b.bytes(), &last)),
            fail(FormatError::Binding)
        );
    }
}

// ---- Inputs, pairs of failures and limits that the first tests did not reach ----

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_root_is_verified_against_the_config_it_was_parsed_with() {
    let fx = Fixture::new();
    let file = first(&fx);
    let parsed_with = VerifiedConfig::from_verified(fx.config);
    let verify_with =
        |edit: &dyn Fn(&mut Fixture)| {
            let mut other = Fixture::new();
            edit(&mut other);
            code(&other.with_inputs(|inputs| {
                ParsedRoot::parse(&file, &parsed_with)?.verify(inputs, &NOTHING)
            }))
        };
    assert_eq!(verify_with(&|_| ()), Ok(()));
    assert_eq!(
        verify_with(&|other| other.config.config_hash = hash_of(0x44)),
        fail(FormatError::Binding)
    );
    assert_eq!(
        verify_with(&|other| other.config.min_format_version = 1),
        fail(FormatError::Binding)
    );
    assert_eq!(
        verify_with(&|other| other.config.features = Features::new(1, 0, 0)),
        fail(FormatError::Binding)
    );
}

#[test]
fn two_certificates_for_one_key_are_refused_and_never_chosen_between() {
    let file = first(&Fixture::new());
    let mut fx = Fixture::new();
    // A re-issued certificate of the same device and key, listed after the first.
    fx.certs.push(VerifiedCertificate::from_verified(
        fx.signer.verifying_key(),
        vault(),
        device(),
        hash_of(10),
        0b11,
    ));
    assert_eq!(
        code(&fx.verify(&file, &NOTHING)),
        fail(FormatError::CertChain)
    );
    fx.certs.reverse();
    assert_eq!(
        code(&fx.verify(&file, &NOTHING)),
        fail(FormatError::CertChain)
    );
    // The certificate check comes before the signature.
    let bad_signature = Fixture::forge(&file, |f| {
        f.signature = Some(Box::new(|mut sig| {
            sig[0] ^= 1;
            sig
        }));
    });
    assert_eq!(
        code(&fx.verify(&bad_signature, &NOTHING)),
        fail(FormatError::CertChain)
    );
    // The writer refuses them as well.
    assert_eq!(
        write_code(&fx.try_seal(None, &Fixture::draft())),
        fail(FormatError::CertChain)
    );
    // Another device's certificate in the list does not matter.
    let mut fx = Fixture::new();
    let other = crypthix_crypto::sign::SigningKey::from_seed(&[9; 32]).expect("seed");
    fx.certs.push(VerifiedCertificate::from_verified(
        other.verifying_key(),
        vault(),
        DeviceId::try_from_bytes([9; 16]).expect("non-zero"),
        hash_of(10),
        0b11,
    ));
    assert_eq!(code(&fx.verify(&file, &NOTHING)), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn of_two_failures_inside_steps_two_and_four_the_earlier_check_decides() {
    let file = first(&Fixture::new());
    let bad_signature = Fixture::forge(&file, |f| {
        f.signature = Some(Box::new(|mut sig| {
            sig[0] ^= 1;
            sig
        }));
    });
    // Step 2: the certificate (of another vault, without `sign-root`) before the signature.
    let mut other_vault = Fixture::new();
    other_vault.certs[0] = VerifiedCertificate::from_verified(
        other_vault.signer.verifying_key(),
        crypthix_types::id::VaultId::try_from_bytes([2; 16]).expect("non-zero"),
        device(),
        hash_of(9),
        0b11,
    );
    assert_eq!(
        code(&other_vault.verify(&bad_signature, &NOTHING)),
        fail(FormatError::CertChain)
    );
    // Step 4. Hashes before the sequence rules: a wrong device set hash, or a wrong sequence
    // (which is a binding, not the minimum's rollback), before the minimum.
    let run = |file: &[u8], edit: &dyn Fn(&mut Fixture)| {
        let mut fx = Fixture::new();
        edit(&mut fx);
        code(&fx.verify(file, &NOTHING))
    };
    let seq = |n: u64| DeviceSetSeq::try_new(n).expect("non-zero");
    let binding = fail(FormatError::Binding);
    let wrong_set_hash = Fixture::forge(&file, |f| f.fields.device_set_hash = hash_of(2));
    assert_eq!(
        run(&wrong_set_hash, &|fx| fx.config.min_device_set_seq = seq(9)),
        binding
    );
    let old_set_seq = Fixture::forge(&file, |f| f.fields.device_set_seq = seq(3));
    assert_eq!(
        run(&old_set_seq, &|fx| fx.config.min_device_set_seq = seq(5)),
        binding
    );
    // The minimum (`Rollback`, or `Binding` for the set it pins) before the signer.
    assert_eq!(
        run(&file, &|fx| {
            fx.config.min_device_set_seq = seq(9);
            fx.set.devices.clear();
        }),
        fail(FormatError::Rollback)
    );
    assert_eq!(
        run(&file, &|fx| {
            fx.config.min_device_set_seq = seq(6);
            fx.set.devices.clear();
        }),
        binding
    );
    assert_eq!(
        run(&file, &|fx| {
            fx.config.min_device_set_seq = seq(9);
            fx.set.devices[0].status = DeviceStatus::Revoked;
        }),
        fail(FormatError::Rollback)
    );
    // The signer (missing: `CertChain`, revoked, another certificate) before the epoch.
    let wrong_epoch = Fixture::forge(&file, |f| f.fields.active_epoch_file_hash = hash_of(2));
    assert_eq!(
        run(&wrong_epoch, &|fx| fx.set.devices.clear()),
        fail(FormatError::CertChain)
    );
    assert_eq!(
        run(&wrong_epoch, &|fx| fx.set.devices[0].cert_hash = hash_of(2)),
        fail(FormatError::CertChain)
    );
    assert_eq!(
        run(&wrong_epoch, &|fx| fx.set.devices[0].status =
            DeviceStatus::Revoked),
        fail(FormatError::Revoked)
    );
    assert_eq!(run(&wrong_epoch, &|_| ()), binding);
}

#[test]
fn a_root_is_read_at_the_largest_sequence_number() {
    let fx = Fixture::new();
    let file = first(&fx);
    let top = RootSeq::try_new(u64::MAX).expect("non-zero");
    let sealed = fx.seal_plain(
        u64::MAX,
        &plain_of(&crate::root::root_content::tests::content()),
    );
    let at_top = Fixture::forge(&file, |f| {
        f.fields.root_seq = top;
        f.fields.prev_root_hash = Some(hash_of(3));
        f.fields.sealed = sealed;
    });
    let opened = fx.open(&at_top, &NOTHING).expect("opens");
    assert_eq!(opened.root_seq(), top);
    assert_eq!(opened.chain(), Chain::Unanchored);
    // No root can follow it (the writer stops: `a_writer_stops_at_a_sequence_that_would_wrap_and_at_a_body_over_the_cap`).
    let last = LastAccepted::Root(opened.accepted());
    assert_eq!(code(&fx.open(&file, &last)), fail(FormatError::Rollback));
}

#[test]
fn the_other_epochs_file_hashes_are_checked_against_the_root() {
    let fx = Fixture::new();
    let opened = fx.open(&first(&fx), &NOTHING).expect("opens");
    let epoch = |n: u32| Epoch::try_new(n).expect("non-zero");
    assert_eq!(opened.check_epoch_file(epoch(2), &hash_of(12)), Ok(()));
    assert_eq!(opened.check_epoch_file(epoch(1), &hash_of(11)), Ok(()));
    assert_eq!(
        opened.check_epoch_file(epoch(1), &hash_of(12)),
        Err(FormatError::Binding)
    );
    assert_eq!(
        opened.check_epoch_file(epoch(2), &hash_of(11)),
        Err(FormatError::Binding)
    );
    assert_eq!(
        opened.check_epoch_file(epoch(3), &hash_of(12)),
        Err(FormatError::MissingKey)
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_writer_reaches_the_cap_in_padme_steps_and_refuses_the_step_over_it() {
    // A writer's body is the sealed part (a Padmé length, 72 bytes more) in an envelope, so it
    // grows in steps of 16 KiB near 1 MiB and cannot land on the cap itself: the body of the
    // largest step under it is accepted, and the first plaintext that pads to the next step,
    // one byte longer, is refused (`Limit`). The reader's cap at exactly 1 MiB is
    // `the_body_is_accepted_at_exactly_one_mebibyte_and_refused_one_above`.
    let fx = Fixture::new();
    let step = 1usize << 14;
    let largest = (1usize << 20) - step;
    let draft_of = |name_len: usize| {
        let mut draft = Fixture::draft();
        draft.content.device_names[0].name = "x".repeat(name_len);
        draft
    };
    let item_len = |draft: &RootDraft| {
        let plain = draft.content.to_plaintext(Features::EMPTY).expect("writes");
        let (item, _) = Document::parse_prefix(&plain, &Limits::FORMAT_0).expect("an item");
        item.as_bytes().len()
    };
    let mut name_len = largest - item_len(&draft_of(0)) - 4;
    while item_len(&draft_of(name_len)) < largest {
        name_len += 1;
    }
    while item_len(&draft_of(name_len)) > largest {
        name_len -= 1;
    }
    assert_eq!(item_len(&draft_of(name_len)), largest);
    let at = fx
        .try_seal(None, &draft_of(name_len))
        .expect("under the cap");
    let body_len = at.bytes().len() - Preamble::LEN;
    assert!(
        body_len < 1 << 20 && body_len > (1 << 20) - 2 * step,
        "{body_len}"
    );
    assert_eq!(
        write_code(&fx.try_seal(None, &draft_of(name_len + 1))),
        fail(FormatError::Limit)
    );
    assert!(fx.open(at.bytes(), &NOTHING).is_ok());
}

// ---- A sealed part made outside this code ----

/// A root of sequence 1 written by the test-vector generator (`root-file-one` of its fuzz
/// seeds), which has its own CBOR writer, `H`, `KDF`, CX-AEAD, Padmé and signature input,
/// written from format spec 5, 7 and 14.1 and not from this code. Its sealed part is a real
/// seal under `K_root_s` and the AAD of 14.1, so it opens only if the key's label and context,
/// the AAD's fields and their order, the padding and the map's layout are what the spec says.
const GENERATED_ROOT: &str = concat!(
    "894348580d0a1a0a000000010901000000000561835904f9ad20500101010101",
    "0101010101010101010101210122f623002400250126a3200021002200278202",
    "58200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
    "0c0c285820050505050505050505050505050505050505050505050505050505",
    "0505050505298206582007070707070707070707070707070707070707070707",
    "070707070707070707072a825008080808080808080808080808080808582009",
    "090909090909090909090909090909090909090909090909090909090909092b",
    "1a6553f1002c590428665483b82fb89337df622a536297b57b5d16a3deedb8f1",
    "e8a81d4c146d95b28fdbe3b9fc914b840e2faa126af728760d11ab2988e8c464",
    "68bb2cbcd066340ce1d45d471daddaab66d6a7dff8e6998def3cca95e4efe2f6",
    "48d1c450909b4cc0cb3e4e47f481d77a7ae10735624088dc23f676f0235e7d31",
    "c78a797503d20b75b0b227d4cc4dab23b472159bacfbab36d7a100d22bde943e",
    "0de7acb3345b37849eb1d8ccccbea59cfe298e2f0786eaecf85cb6af86ac002b",
    "3d9d1a090330d26dd42a8621f2a7e1e7442e67f668b116ae14eb3ad96c311159",
    "6bc62ae79166e0859bfe86eb13ad00cdd42a7383ffd52215debdfbb1d96b8263",
    "81f41af34efed7bd634eea292da8368264bcac54e0e836e514740ac48ec12e9a",
    "96e85df543bb30ef5aff538099904198eee8b98cdaa43cd7cedf4b6ae201ba91",
    "39f1ba6bfed867afc5f3a9312df8c02b8609b2f261219131aeb03b1a349b4f00",
    "4195aa7a8a711ce93f4f8c1c1df6ee377e290130c4813a5d964baf4228655978",
    "d3075533e5fb13d2464e0ac52aafa488f51de551e683460de07d426c60337883",
    "9d2470b5958cd5da04b439bf34b55758322845f5e07fdae1e8b72c7064689461",
    "8587dd7e3e269d1e577e7d5d3b5638a2e16b5f207afc219e9fda64d931ed9c95",
    "a290288d2c26a6673291343103163e63f8f7a15855b7397f4f269a74c29c708e",
    "860ad087ca3ce41f1fe35395b73a2439c1353ef7d864a1ac433d0e7064f01010",
    "d26c91a3ec550e906de7ba16ae0568963a7c3f9a8d0cbdaaa20bc67f125f62dd",
    "2f1cfd87bd0255542ae1ea2c69b1443a38584276d835a69b97dc4d4558c5618b",
    "4f2963ac87a3d32c281f8a4090dd125a1058e14a705bb7a1a9eabbe0cb39936e",
    "588d108c91330f41ba2d5039f783f98c0ba29697a2f83dbab3642379d6b0c52d",
    "00a6bf8ee84117e0c0f56f8f67575c9f62dbc3fd4de28b8ea078af6de09d0645",
    "bf7e83315425d4f92440bc4dd7761e59425e72ddbe8636c96ee8cf32c958239f",
    "d80c471bf2cbf03c125fa7f34f55ffd54e4305230298d8732d67d44284833932",
    "a26e2c0ea416a5c53cd98a3faa876a5283b57d9d0708ca053403c65c7daf184a",
    "e75ce7ddfa7ee9df76bbb91ac70bae297c44bae47bd74a90996dc9472fd0b525",
    "20b258a377bfa4bdacb7163dd6c76eedeb3fe3c181c94db99716796192af667c",
    "1320bedc613e078e12fa40dc3cf1c4394dcd235c754157a5c12b3fff983350e4",
    "af4f45007febf663029d2f9ef7221f75686a41f2adb4f36454d275769af1a303",
    "351b4069f54db6704f9addca51abab202b9ff810a4e6ac4aafc64aefc3f69a41",
    "56dfef7b7040ae3fc1af9dd4e47905c999ee48ed3dec220094baaae19ca4eb5e",
    "d3dd00e5462bde883bcca2fa3ebd27c11ad27e329856daaea3852dc9f02e0310",
    "0e7c27e846de58ba7a6ab0a1b52bb9d6fb59fabb2a241dfdf0c60ab6e3a6004c",
    "34ed9c46d78f3f108397f42aec3a37381558207961e7b42041740d700391cc13",
    "f4cfd646aa7a0e4fd3ae2fdeadbd4f237da8305840813bc38ededdc9bee7c1cb",
    "4bc839adc224e238fcbe9b29b878eb98e7fb5d0c8acd595010e35dd4ae254364",
    "9c939947517bc83aa7d6bc487003738de5d61dc604",
);

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_root_sealed_by_the_generator_opens_with_this_codes_key_and_aad() {
    let fx = Fixture::new();
    let file = unhex(GENERATED_ROOT);
    let opened = fx.open(&file, &NOTHING).expect("opens");
    assert_eq!(opened.chain(), Chain::Start);
    assert_eq!(opened.root_seq().get(), 1);
    let expected = Fixture::draft().content;
    assert_eq!(opened.index(), &expected.index);
    assert_eq!(opened.key_table(), &expected.key_table);
    // The generator's location and pack records are its own; their counts are the same.
    assert_eq!(opened.location().count, expected.location.count);
    assert_eq!(opened.pack_table().count, expected.pack_table.count);
    assert_eq!(opened.epochs(), &expected.epochs[..]);
    assert_eq!(opened.keyring_gen(), expected.keyring_gen);
    assert_eq!(opened.gc_candidates(), expected.gc_candidates.as_ref());
    assert_eq!(opened.device_names(), &expected.device_names[..]);
    assert_eq!(
        opened.superseded_share_sets(),
        &expected.superseded_share_sets[..]
    );
    // The same seal under the sequence number of another root does not open: `K_root_s` and the
    // AAD name it (T-43).
    let two = Fixture::forge(&file, |f| {
        f.fields.root_seq = RootSeq::try_new(2).expect("non-zero");
        f.fields.prev_root_hash = Some(hash_of(3));
    });
    assert_eq!(code(&fx.open(&two, &NOTHING)), fail(FormatError::Decrypt));
    // This code's own seal of the same plaintext has the generator's length: Padmé and the
    // seal's overhead agree.
    let mine = fx.seal(None);
    assert_eq!(mine.bytes().len(), file.len());
}

// ---- Pinned bytes ----

/// One root, built by hand: the 20-byte preamble, the envelope `[body, signer, signature]`, the
/// body's thirteen keys in deterministic order, a sealed part of 100 bytes of 0xAB (a real seal is pinned by `GENERATED_ROOT` below; the seal
/// itself is the CX-AEAD's, which TV-15 pins), signed by the Ed25519 key of seed `[8; 32]`.
/// These bytes, the key ID, the signature and the chain hash were computed by a short Python
/// program written from RFC 8032, the BLAKE3 specification and format spec 5.1, 5.2, 7.1, 13 and
/// 14.1, without this code.
const PINNED_ROOT: &str = concat!(
    "894348580d0a1a0a00000001090100000000019c83590134ad20500101010101",
    "0101010101010101010101210122f623002400250126a3200021002200278202",
    "58200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
    "0c0c285820050505050505050505050505050505050505050505050505050505",
    "0505050505298206582007070707070707070707070707070707070707070707",
    "070707070707070707072a825008080808080808080808080808080808582009",
    "090909090909090909090909090909090909090909090909090909090909092b",
    "1a6553f1002c5864abababababababababababababababababababababababab",
    "abababababababababababababababababababababababababababababababab",
    "abababababababababababababababababababababababababababababababab",
    "abababababababababababab58207961e7b42041740d700391cc13f4cfd646aa",
    "7a0e4fd3ae2fdeadbd4f237da8305840b30f02c55d15a2651215d1f27d84a961",
    "3dc275013e92d562880e2e8290f0b80c2bb9ded1e73546b9448f70dd6d6d1ea3",
    "d27f6fde11d44b4c87ad113dbb240e04",
);
const PINNED_KEY_ID: &str = "7961e7b42041740d700391cc13f4cfd646aa7a0e4fd3ae2fdeadbd4f237da830";
const PINNED_SIGNATURE: &str = "b30f02c55d15a2651215d1f27d84a9613dc275013e92d562880e2e8290f0b80c2bb9ded1e73546b9448f70dd6d6d1ea3d27f6fde11d44b4c87ad113dbb240e04";
const PINNED_ROOT_HASH: &str = "d9bf80d3c1c3b9345822bb8b5a94dd3cd71e37f4463e561315b0e361dc5bdbdf";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn a_root_built_by_hand_has_the_bytes_this_code_writes_and_verifies() {
    let fx = Fixture::new();
    let pinned = unhex(PINNED_ROOT);
    // The code writes the same bytes: the CBOR encoder, the signature input and the signer.
    let template = first(&fx);
    let rebuilt = Fixture::forge(&template, |f| f.fields.sealed = vec![0xAB; 100]);
    assert_eq!(rebuilt, pinned);
    assert_eq!(
        fx.signer.verifying_key().key_id().as_bytes().as_slice(),
        unhex(PINNED_KEY_ID)
    );
    assert!(
        pinned
            .windows(64)
            .any(|window| window == unhex(PINNED_SIGNATURE))
    );
    // The code reads them: steps 1 to 5 pass, the chain hash is the independent one, and the
    // sealed part, which is not a real seal, does not open.
    let verified = fx.verify(&pinned, &NOTHING).expect("verifies");
    assert_eq!(
        verified.root_hash().as_bytes().as_slice(),
        unhex(PINNED_ROOT_HASH)
    );
    assert_eq!(verified.chain(), Chain::Start);
    assert_eq!(
        code(&fx.open(&pinned, &NOTHING)),
        fail(FormatError::Decrypt)
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_keyring_generation_never_goes_down_from_one_root_to_the_next() {
    // content() has keyring_gen 3. A writer refuses a lower one (a rolled-back root's keyring)
    // and a reader that holds the last accepted root refuses it too; equal and higher are fine.
    let fx = Fixture::new();
    let first = fx.seal(None);
    let opened = fx
        .open(first.bytes(), &LastAccepted::Nothing)
        .expect("opens");
    let previous = opened.accepted();
    assert_eq!(previous.keyring_gen(), Some(opened.keyring_gen()));
    let with_gen = |value: u32| {
        let mut draft = Fixture::draft();
        draft.content.keyring_gen = KeyringGen::try_new(value).expect("non-zero");
        draft
    };
    for allowed in [3, 4, u32::MAX] {
        assert!(
            fx.try_seal(Some(&previous), &with_gen(allowed)).is_ok(),
            "generation {allowed}"
        );
    }
    for lower in [2, 1] {
        assert!(
            matches!(
                fx.try_seal(Some(&previous), &with_gen(lower)),
                Err(WriteError::Format(FormatError::Rollback))
            ),
            "generation {lower}"
        );
    }
    // A reader that holds the last root checks the opened root against it.
    let higher = fx.seal(Some(&previous));
    let next = fx
        .open(higher.bytes(), &LastAccepted::Root(previous))
        .expect("opens");
    assert_eq!(next.check_keyring_gen(&previous), Ok(()));
    let newer = next.accepted();
    let lower_state = previous.with_keyring_gen(KeyringGen::try_new(9).expect("non-zero"));
    assert_eq!(
        next.check_keyring_gen(&lower_state),
        Err(FormatError::Rollback)
    );
    assert_eq!(
        lower_state.check_keyring_gen(newer.keyring_gen().expect("known")),
        Err(FormatError::Rollback)
    );
    // Reading the root checks it: a reader cannot reach the content of a root whose keyring
    // generation is below the last accepted root's, with no call of its own (FS-80).
    assert!(
        matches!(
            fx.open(higher.bytes(), &LastAccepted::Root(lower_state)),
            Err(ReadError::Format(FormatError::Rollback))
        ),
        "open refuses a lower generation"
    );
    // A device state of FS-81 holds no generation, so nothing is compared against it.
    let state = AcceptedRoot::from_state(
        previous.root_seq(),
        *previous.root_hash(),
        0,
        DeviceSetSeq::try_new(6).expect("non-zero"),
        Features::EMPTY,
    );
    assert_eq!(state.keyring_gen(), None);
    assert_eq!(next.check_keyring_gen(&state), Ok(()));
    assert!(fx.open(higher.bytes(), &LastAccepted::Root(state)).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_lock_counters_never_go_down_from_one_root_to_the_next() {
    // M-95: the tick counter and the next pending number only move up. A writer refuses a
    // lower one and a reader that holds the last accepted root refuses it too.
    use crypthix_types::snapshot_lock::SnapshotLock;
    let fx = Fixture::new();
    let with_lock = |ticks: u64, next_id: u64| {
        let mut draft = Fixture::draft();
        draft.features = Features::new(0, 1 << Features::RO_COMPAT_SNAPSHOTS, 0);
        draft.content.snapshot_lock = SnapshotLock {
            ticks,
            next_id,
            ..SnapshotLock::default()
        };
        draft
    };
    let first = fx.try_seal(None, &with_lock(5, 4)).expect("seals");
    let opened = fx
        .open(first.bytes(), &LastAccepted::Nothing)
        .expect("opens");
    let previous = opened.accepted();
    for (ticks, next_id) in [(5, 4), (6, 4), (5, 9), (99, 99)] {
        let next = fx
            .try_seal(Some(&previous), &with_lock(ticks, next_id))
            .unwrap_or_else(|e| panic!("{ticks} {next_id}: {e:?}"));
        let reopened = fx
            .open(next.bytes(), &LastAccepted::Root(previous))
            .unwrap_or_else(|e| panic!("{ticks} {next_id}: {e:?}"));
        assert_eq!(reopened.check_snapshot_lock(&previous), Ok(()));
    }
    for (ticks, next_id) in [(4, 4), (5, 3), (0, 0)] {
        let draft = if ticks == 0 {
            Fixture::draft()
        } else {
            with_lock(ticks, next_id)
        };
        assert!(
            matches!(
                fx.try_seal(Some(&previous), &draft),
                Err(WriteError::Format(FormatError::Rollback))
            ),
            "a writer refuses {ticks} {next_id}"
        );
    }
    // A reader: a device state of FS-81 holds no counters, so a writer that holds only that
    // can seal a lower one, and the reader that holds the last accepted root refuses it when
    // it opens it.
    let state = AcceptedRoot::from_state(
        previous.root_seq(),
        *previous.root_hash(),
        0,
        DeviceSetSeq::try_new(6).expect("non-zero"),
        Features::EMPTY,
    );
    let lower = fx
        .try_seal(Some(&state), &with_lock(2, 2))
        .expect("a state without counters compares nothing");
    assert!(matches!(
        fx.open(lower.bytes(), &LastAccepted::Root(previous)),
        Err(ReadError::Format(FormatError::Rollback))
    ));
    let lower_opened = fx
        .open(lower.bytes(), &LastAccepted::Root(state))
        .expect("opens");
    assert_eq!(
        lower_opened.check_snapshot_lock(&previous),
        Err(FormatError::Rollback)
    );
    assert_eq!(lower_opened.check_snapshot_lock(&state), Ok(()));
}

// ---- The genome log: feature bit 0 and the head the root commits to (FS-85) ----

fn log_draft(head: Option<LogHead>) -> RootDraft {
    let mut draft = Fixture::draft();
    draft.features = Features::new(0, 1 << Features::RO_COMPAT_LOG, 0);
    draft.content.log_head = head;
    draft
}

fn head(seq: u64, byte: u8) -> LogHead {
    LogHead {
        seq: LogSeq::try_new(seq).expect("non-zero"),
        hash: LogEntryId::try_from_bytes([byte; 32]).expect("non-zero"),
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_writer_that_knows_the_log_bit_writes_a_root_with_its_head_and_a_reader_opens_it() {
    let fx = Fixture::new();
    let sealed = fx
        .try_seal(None, &log_draft(Some(head(3, 7))))
        .expect("seals");
    let opened = fx.open(sealed.bytes(), &NOTHING).expect("opens");
    assert_eq!(opened.log_head(), Some(head(3, 7)));
    assert_eq!(
        opened.verified().features(),
        Features::new(0, 1 << Features::RO_COMPAT_LOG, 0)
    );
    // A root with no bit has no head to show.
    let plain = fx.open(fx.seal(None).bytes(), &NOTHING).expect("opens");
    assert_eq!(plain.log_head(), None);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_root_with_the_log_bit_and_no_head_or_a_head_and_no_bit_is_never_written() {
    let fx = Fixture::new();
    assert_eq!(
        write_code(&fx.try_seal(None, &log_draft(None))),
        fail(FormatError::Schema)
    );
    let mut stray = Fixture::draft();
    stray.content.log_head = Some(head(1, 1));
    assert_eq!(
        write_code(&fx.try_seal(None, &stray)),
        fail(FormatError::Schema)
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_log_head_of_a_root_is_checked_against_the_head_a_device_saw() {
    // Rollback: a head behind the one seen; Fork: another hash at the same sequence number;
    // a root whose bit is gone while a head was seen; and a head that moved on is accepted.
    let fx = Fixture::new();
    let sealed = fx
        .try_seal(None, &log_draft(Some(head(5, 7))))
        .expect("seals");
    let opened = fx.open(sealed.bytes(), &NOTHING).expect("opens");
    assert_eq!(opened.check_log_head(None), Ok(()));
    assert_eq!(opened.check_log_head(Some(head(5, 7))), Ok(()));
    assert_eq!(opened.check_log_head(Some(head(4, 1))), Ok(()));
    assert_eq!(
        opened.check_log_head(Some(head(6, 7))),
        Err(FormatError::Rollback)
    );
    assert_eq!(
        opened.check_log_head(Some(head(5, 8))),
        Err(FormatError::Fork)
    );
    let plain = fx.open(fx.seal(None).bytes(), &NOTHING).expect("opens");
    assert_eq!(plain.check_log_head(None), Ok(()));
    assert_eq!(
        plain.check_log_head(Some(head(1, 1))),
        Err(FormatError::Rollback)
    );
}
