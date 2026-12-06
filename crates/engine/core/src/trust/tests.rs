use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::{KdfKey, KeyError, SealKey};
use crypthix_crypto::label::{HashLabel, SigLabel};
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{CertSeq, ConfigSeq, DeviceId, DeviceSetSeq, Epoch, RootSeq, VaultId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::{Features, FileType, NestedType};

use super::certificate::{pop_body, write_fields};
use super::envelope;
use super::*;
use crate::error::{ReadError, WriteError};
use crate::root::test_support::Fixture;
use crate::root::{
    ActiveEpoch, CAPABILITY_ADMIN, CAPABILITY_SIGN_LOG, CAPABILITY_SIGN_MANIFEST,
    CAPABILITY_SIGN_ROOT, DeviceSetEntry, DeviceStatus, LastAccepted, ParsedRoot, Predecessor,
    RootInputs, VerifiedCertificate, VerifiedDeviceSet, seal_root,
};
use crate::table::test_support::hash as test_hash;

fn master() -> SigningKey {
    SigningKey::from_seed(&[1; 32]).expect("seed")
}

fn device_key() -> SigningKey {
    SigningKey::from_seed(&[8; 32]).expect("seed")
}

fn nonce() -> [u8; 16] {
    [3; 16]
}

fn vault() -> VaultId {
    master().verifying_key().vault_id(&nonce()).expect("id")
}

fn device_id() -> DeviceId {
    DeviceId::try_from_bytes([8; 16]).expect("id")
}

fn k_cfg() -> SealKey {
    SealKey::from_bytes([4; 32]).expect("key")
}

fn seed() -> KdfKey {
    KdfKey::from_bytes([6; 32]).expect("seed")
}

fn file_hash(file: &[u8]) -> Hash32 {
    hash::hash(HashLabel::File, file)
}

fn cert_params(capabilities: u64, cert_seq: u64) -> CertificateParams {
    CertificateParams {
        vault_id: vault(),
        device_id: device_id(),
        capabilities,
        valid_from: 1_700_000_000,
        valid_until: 0,
        cert_seq: CertSeq::try_new(cert_seq).expect("seq"),
    }
}

fn config_params(seq: u64, min_set: Hash32) -> ConfigParams {
    ConfigParams {
        vault_nonce: nonce(),
        root_commit: file_hash(b"root commit"),
        config_seq: ConfigSeq::try_new(seq).expect("seq"),
        pack_size_classes: vec![18, 20, 22],
        created_at: 1_700_000_000,
        min_device_set: (DeviceSetSeq::try_new(1).expect("seq"), min_set),
        features: Features::EMPTY,
    }
}

fn config(seq: u64) -> Vec<u8> {
    seal_config(
        &master(),
        &k_cfg(),
        &seed(),
        &config_params(seq, file_hash(b"set")),
    )
    .expect("seals")
}

fn format<T>(result: &Result<T, ReadError>) -> Result<(), FormatError> {
    match result {
        Ok(_) => Ok(()),
        Err(ReadError::Format(error)) => Err(*error),
        Err(other) => panic!("not a format error: {other:?}"),
    }
}

fn write_format(result: &Result<Vec<u8>, WriteError>) -> Result<(), FormatError> {
    match result {
        Ok(_) => Ok(()),
        Err(WriteError::Format(error)) => Err(*error),
        Err(other) => panic!("not a format error: {other:?}"),
    }
}

/// A byte of `file` that lies inside `needle`, flipped.
fn flip_in(file: &[u8], needle: &[u8]) -> Vec<u8> {
    let at = file
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("the needle is in the file");
    let mut changed = file.to_vec();
    changed[at + needle.len() / 2] ^= 1;
    changed
}

#[test]
fn a_config_round_trips_and_gives_its_chunker_seed() {
    let file = config(1);
    let opened = ConfigFile::open(&file, &vault(), None).expect("opens");
    assert_eq!(opened.master_pk(), &master().verifying_key());
    assert_eq!(opened.vault_nonce(), &nonce());
    assert_eq!(opened.config_seq(), ConfigSeq::try_new(1).expect("seq"));
    assert_eq!(opened.pack_size_classes(), &[18, 20, 22]);
    assert_eq!(opened.root_commit(), &file_hash(b"root commit"));
    let facts = opened.verified().facts();
    assert_eq!(facts.vault_id, vault());
    assert_eq!(facts.config_hash, file_hash(&file));
    let got = opened.chunker_seed(&k_cfg()).expect("seed");
    assert_eq!(got.to_bytes(), seed().to_bytes());
    assert_eq!(
        opened
            .chunker_seed(&SealKey::from_bytes([5; 32]).expect("key"))
            .map(|_| ()),
        Err(KeyError::Format(FormatError::Decrypt)),
        "another K_cfg"
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_config_is_pinned_by_its_vault_id_and_its_signature() {
    let file = config(1);
    let other_vault = VaultId::try_from_bytes([9; 16]).expect("id");
    assert_eq!(
        format(&ConfigFile::open(&file, &other_vault, None)),
        Err(FormatError::VaultId)
    );
    // Another master key for the same vault ID: its own config names another ID.
    let other = SigningKey::from_seed(&[2; 32]).expect("seed");
    let foreign = seal_config(
        &other,
        &k_cfg(),
        &seed(),
        &config_params(1, file_hash(b"set")),
    )
    .expect("seals");
    assert_eq!(
        format(&ConfigFile::open(&foreign, &vault(), None)),
        Err(FormatError::VaultId)
    );
    // A changed field, and the signature itself.
    let body_changed = flip_in(&file, &1_700_000_000u32.to_be_bytes());
    assert_eq!(
        format(&ConfigFile::open(&body_changed, &vault(), None)),
        Err(FormatError::Signature)
    );
    let mut sig_changed = file.clone();
    *sig_changed.last_mut().expect("byte") ^= 1;
    // The last bytes are the minimum device set's hash, inside the signed body: the change is a
    // bad signature, never accepted.
    assert_eq!(
        format(&ConfigFile::open(&sig_changed, &vault(), None)),
        Err(FormatError::Signature)
    );
    // The file of another type.
    let mut typed = file.clone();
    typed[12] = 0x06;
    assert_eq!(
        format(&ConfigFile::open(&typed, &vault(), None)),
        Err(FormatError::NameMismatch)
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_config_below_the_devices_sequence_is_a_rollback() {
    let file = config(3);
    let at = |n: u64| Some(ConfigSeq::try_new(n).expect("seq"));
    assert!(ConfigFile::open(&file, &vault(), at(3)).is_ok(), "equal");
    assert!(ConfigFile::open(&file, &vault(), at(2)).is_ok());
    assert_eq!(
        format(&ConfigFile::open(&file, &vault(), at(4))),
        Err(FormatError::Rollback)
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_writer_refuses_the_config_a_reader_would() {
    let build = |classes: Vec<u8>, features: Features| {
        let mut params = config_params(1, file_hash(b"set"));
        params.pack_size_classes = classes;
        params.features = features;
        write_format(&seal_config(&master(), &k_cfg(), &seed(), &params))
    };
    assert_eq!(build(vec![18], Features::EMPTY), Ok(()));
    assert_eq!(
        build((18..=24).collect(), Features::EMPTY),
        Ok(()),
        "seven classes"
    );
    assert_eq!(build(vec![], Features::EMPTY), Err(FormatError::Schema));
    assert_eq!(
        build((17..=24).collect(), Features::EMPTY),
        Err(FormatError::Schema),
        "eight"
    );
    assert_eq!(build(vec![17], Features::EMPTY), Err(FormatError::Schema));
    assert_eq!(build(vec![25], Features::EMPTY), Err(FormatError::Schema));
    assert_eq!(
        build(vec![20, 20], Features::EMPTY),
        Err(FormatError::Schema)
    );
    assert_eq!(
        build(vec![22, 20], Features::EMPTY),
        Err(FormatError::Schema)
    );
    assert_eq!(
        build(vec![18], Features::new(0, 0, 1 << 5)),
        Err(FormatError::Feature)
    );
    assert_eq!(
        build(vec![18], Features::new(1 << 5, 1 << 6, 0)),
        Ok(()),
        "known to be ignorable"
    );
}

fn open_cert(file: &[u8]) -> Result<VerifiedCertificate, ReadError> {
    VerifiedCertificate::open(file, &master().verifying_key(), &vault())
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_certificate_round_trips_with_its_proof_of_possession() {
    let caps = CAPABILITY_SIGN_ROOT | CAPABILITY_SIGN_MANIFEST;
    let file = seal_certificate(&master(), &device_key(), &cert_params(caps, 2)).expect("seals");
    let cert = open_cert(&file).expect("opens");
    assert_eq!(cert.cert_seq(), CertSeq::try_new(2).expect("seq"));
    assert_eq!(cert.key(), &device_key().verifying_key());
    assert_eq!(cert.cert_hash(), &file_hash(&file));
    assert_eq!(cert.capabilities(), caps);
    let signer = cert.manifest_signer(&vault()).expect("may sign manifests");
    assert_eq!(signer.device_id(), &device_id());
    assert_eq!(signer.key(), &device_key().verifying_key());
    assert_eq!(
        cert.manifest_signer(&VaultId::try_from_bytes([9; 16]).expect("id"))
            .map(|_| ()),
        Err(FormatError::CertChain)
    );
    let root_only = open_cert(
        &seal_certificate(
            &master(),
            &device_key(),
            &cert_params(CAPABILITY_SIGN_ROOT, 1),
        )
        .expect("seals"),
    )
    .expect("opens");
    assert_eq!(
        root_only.manifest_signer(&vault()).map(|_| ()),
        Err(FormatError::CertChain)
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_sign_log_capability_is_bit_two_and_a_certificate_without_it_signs_no_entry() {
    // Format spec 13.2: bit 2 is `sign-log`; FS-76: the capability for the action is checked.
    assert_eq!(CAPABILITY_SIGN_LOG, 1 << 2);
    let caps = CAPABILITY_SIGN_ROOT | CAPABILITY_SIGN_MANIFEST | CAPABILITY_SIGN_LOG;
    let file = seal_certificate(&master(), &device_key(), &cert_params(caps, 1)).expect("seals");
    let cert = open_cert(&file).expect("a certificate with the capability opens");
    let signer = cert.log_signer(&vault()).expect("may sign log entries");
    assert_eq!(signer.device_id, device_id());
    assert_eq!(signer.key, device_key().verifying_key());
    assert_eq!(
        cert.log_signer(&VaultId::try_from_bytes([9; 16]).expect("id"))
            .map(|_| ()),
        Err(FormatError::CertChain)
    );
    for without in [
        CAPABILITY_SIGN_ROOT | CAPABILITY_SIGN_MANIFEST | CAPABILITY_ADMIN,
        CAPABILITY_SIGN_MANIFEST,
        0,
    ] {
        let file =
            seal_certificate(&master(), &device_key(), &cert_params(without, 1)).expect("seals");
        let cert = open_cert(&file).expect("opens");
        assert_eq!(
            cert.log_signer(&vault()).map(|_| ()),
            Err(FormatError::CertChain),
            "{without:#b}"
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_snapshot_is_signed_by_a_certificate_with_sign_root_of_this_vault() {
    // E11 (v0.53): the device that may sign roots may sign a snapshot record, which names one.
    let file = seal_certificate(
        &master(),
        &device_key(),
        &cert_params(CAPABILITY_SIGN_ROOT, 1),
    )
    .expect("seals");
    let cert = open_cert(&file).expect("opens");
    let signer = cert.snapshot_signer(&vault()).expect("may sign snapshots");
    assert_eq!(signer.device_id, device_id());
    assert_eq!(signer.key, device_key().verifying_key());
    assert_eq!(
        cert.snapshot_signer(&VaultId::try_from_bytes([9; 16]).expect("id"))
            .map(|_| ()),
        Err(FormatError::CertChain)
    );
    for without in [
        CAPABILITY_SIGN_MANIFEST | CAPABILITY_SIGN_LOG | CAPABILITY_ADMIN,
        0,
    ] {
        let file =
            seal_certificate(&master(), &device_key(), &cert_params(without, 1)).expect("seals");
        let cert = open_cert(&file).expect("opens");
        assert_eq!(
            cert.snapshot_signer(&vault()).map(|_| ()),
            Err(FormatError::CertChain),
            "{without:#b}"
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_certificate_must_be_the_masters_and_this_vaults_and_untouched() {
    let file = seal_certificate(&master(), &device_key(), &cert_params(0b11, 1)).expect("seals");
    let other_master = SigningKey::from_seed(&[2; 32])
        .expect("seed")
        .verifying_key();
    assert_eq!(
        format(&VerifiedCertificate::open(&file, &other_master, &vault())),
        Err(FormatError::CertChain),
        "signed by another key"
    );
    assert_eq!(
        format(&VerifiedCertificate::open(
            &file,
            &master().verifying_key(),
            &VaultId::try_from_bytes([9; 16]).expect("id")
        )),
        Err(FormatError::CertChain),
        "another vault"
    );
    let changed = flip_in(&file, &1_700_000_000u32.to_be_bytes());
    assert_eq!(format(&open_cert(&changed)), Err(FormatError::Signature));
    assert_eq!(
        format(&open_cert(&file[..file.len() - 1])),
        Err(FormatError::Truncated)
    );
}

/// A certificate file signed by the master whose body and proof the test chooses.
fn forged(
    params: &CertificateParams,
    sig_pk_bytes: &[u8; 32],
    pop_signer: &SigningKey,
    pop_over: &CertificateParams,
) -> Vec<u8> {
    let pop_pk = pop_signer.verifying_key();
    let body_key = VerifyingKey::from_bytes(sig_pk_bytes).unwrap_or(pop_pk);
    let body_of_pop = pop_body(pop_over, &body_key).expect("pop body");
    let signature = pop_signer
        .sign(
            SigLabel::DevicePop,
            &envelope::nested(NestedType::DeviceProofOfPossession),
            &body_of_pop,
        )
        .expect("signs");
    let signer_id = pop_pk.key_id();
    let mut encoder = Encoder::new();
    encoder
        .map(|map| {
            map.entry(-1, |e| {
                e.bytes(params.vault_id.as_bytes());
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.bytes(params.device_id.as_bytes());
                Ok(())
            })?;
            map.entry(-3, |e| {
                e.bytes(sig_pk_bytes);
                Ok(())
            })?;
            for (key, value) in [
                (-4, params.capabilities),
                (-5, params.valid_from),
                (-6, params.valid_until),
                (-7, params.cert_seq.get()),
            ] {
                map.entry(key, |e| {
                    e.uint(value);
                    Ok(())
                })?;
            }
            map.entry(-8, |e| {
                envelope::put(e, &signer_id, &body_of_pop, &signature)
            })
        })
        .expect("map");
    let body = encoder.finish(&Limits::FORMAT_0).expect("body");
    envelope::file(
        FileType::DeviceCertificate,
        &master(),
        SigLabel::DeviceCert,
        &body,
    )
    .expect("file")
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_proof_of_possession_must_be_the_devices_over_exactly_the_fields() {
    let params = cert_params(0b11, 1);
    let device = device_key();
    let pk = *device.verifying_key().as_bytes();
    let good = forged(&params, &pk, &device, &params);
    assert!(
        open_cert(&good).is_ok(),
        "the forging helper makes a good certificate"
    );
    // A proof by another key than `sig_pk`: the master vouched for a key that cannot sign.
    let thief = SigningKey::from_seed(&[9; 32]).expect("seed");
    assert_eq!(
        format(&open_cert(&forged(&params, &pk, &thief, &params))),
        Err(FormatError::CertChain)
    );
    // A proof over other fields (another capability set, so a replayed proof does not carry).
    let other = cert_params(0b1111, 1);
    assert_eq!(
        format(&open_cert(&forged(&params, &pk, &device, &other))),
        Err(FormatError::Binding)
    );
    // `sig_pk` of small order (the identity point) is a weak key, whoever signed.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert_eq!(
        format(&open_cert(&forged(&params, &identity, &device, &params))),
        Err(FormatError::WeakKey)
    );
    let _ = (
        VerifyingKey::from_bytes(&pk).expect("key"),
        write_fields as fn(_, _, _) -> _,
    );
}

fn entry(device: u8, status: DeviceStatus) -> DeviceSetEntry {
    DeviceSetEntry {
        device_id: DeviceId::try_from_bytes([device; 16]).expect("id"),
        cert_hash: file_hash(&[device]),
        status,
        revoked_at: None,
    }
}

fn set_params(devices: Vec<(DeviceSetEntry, Option<RootSeq>)>) -> DeviceSetParams {
    DeviceSetParams {
        vault_id: vault(),
        seq: DeviceSetSeq::try_new(4).expect("seq"),
        devices,
    }
}

fn open_set(file: &[u8]) -> Result<VerifiedDeviceSet, ReadError> {
    VerifiedDeviceSet::open(file, &master().verifying_key(), &vault())
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_device_set_is_sorted_signed_and_this_vaults() {
    let revoked_at = Some(RootSeq::try_new(7).expect("seq"));
    let file = seal_device_set(
        &master(),
        &set_params(vec![
            (entry(9, DeviceStatus::Revoked), revoked_at),
            (entry(2, DeviceStatus::Active), None),
        ]),
    )
    .expect("seals");
    let set = open_set(&file).expect("opens");
    let facts = set.facts();
    assert_eq!(facts.seq, DeviceSetSeq::try_new(4).expect("seq"));
    assert_eq!(facts.hash, file_hash(&file));
    let statuses: Vec<(u8, DeviceStatus)> = facts
        .devices
        .iter()
        .map(|d| (d.device_id.as_bytes()[0], d.status))
        .collect();
    assert_eq!(
        statuses,
        [(2, DeviceStatus::Active), (9, DeviceStatus::Revoked)],
        "sorted"
    );
    // The revocation's root is kept, for the log's per-entry check (FS-77).
    let revoked: Vec<(u8, Option<RootSeq>)> = facts
        .devices
        .iter()
        .map(|d| (d.device_id.as_bytes()[0], d.revoked_at))
        .collect();
    assert_eq!(revoked, [(2, None), (9, revoked_at)]);
    let other = SigningKey::from_seed(&[2; 32])
        .expect("seed")
        .verifying_key();
    assert_eq!(
        format(&VerifiedDeviceSet::open(&file, &other, &vault())),
        Err(FormatError::CertChain)
    );
    assert_eq!(
        format(&VerifiedDeviceSet::open(
            &file,
            &master().verifying_key(),
            &VaultId::try_from_bytes([9; 16]).expect("id")
        )),
        Err(FormatError::CertChain)
    );
    let changed = flip_in(&file, entry(2, DeviceStatus::Active).cert_hash.as_bytes());
    assert_eq!(format(&open_set(&changed)), Err(FormatError::Signature));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_writer_refuses_a_set_a_reader_would() {
    let write = |devices| write_format(&seal_device_set(&master(), &set_params(devices)));
    let at = Some(RootSeq::try_new(1).expect("seq"));
    assert_eq!(write(vec![]), Ok(()), "an empty set");
    assert_eq!(write(vec![(entry(2, DeviceStatus::Revoked), None)]), Ok(()));
    assert_eq!(
        write(vec![(entry(2, DeviceStatus::Active), at)]),
        Err(FormatError::Schema),
        "a revocation sequence on an active device"
    );
    assert_eq!(
        write(vec![
            (entry(2, DeviceStatus::Active), None),
            (entry(2, DeviceStatus::Revoked), None)
        ]),
        Err(FormatError::Schema),
        "two entries for one device"
    );
}

/// The whole chain with real files: certificate, device set, config, then a root signed by the
/// device and read through the checked types.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_root_is_written_and_read_through_checked_files_only() {
    let cert_file = seal_certificate(
        &master(),
        &device_key(),
        &cert_params(CAPABILITY_SIGN_ROOT | CAPABILITY_SIGN_MANIFEST, 1),
    )
    .expect("cert");
    let cert = open_cert(&cert_file).expect("opens");
    let set_file = seal_device_set(
        &master(),
        &set_params(vec![(
            DeviceSetEntry {
                device_id: device_id(),
                cert_hash: file_hash(&cert_file),
                status: DeviceStatus::Active,
                revoked_at: None,
            },
            None,
        )]),
    )
    .expect("set");
    let mut params = config_params(1, file_hash(&set_file));
    params.min_device_set.0 = DeviceSetSeq::try_new(4).expect("seq");
    let config_file = seal_config(&master(), &k_cfg(), &seed(), &params).expect("config");
    let config = ConfigFile::open(&config_file, &vault(), None).expect("config opens");
    let set = open_set(&set_file).expect("set opens");
    let kek = KdfKey::from_bytes([5; 32]).expect("kek");
    let epoch = ActiveEpoch::from_verified(Epoch::try_new(2).expect("epoch"), test_hash(12), &kek);
    let certificates = [cert];
    let inputs = RootInputs {
        config: config.verified(),
        device_set: &set,
        certificates: &certificates,
        active_epoch: &epoch,
    };
    let sealed = seal_root(
        &inputs,
        &device_key(),
        Predecessor::First,
        &Fixture::draft(),
    )
    .expect("seals a root under checked inputs");
    ParsedRoot::parse(sealed.bytes(), inputs.config)
        .and_then(|parsed| {
            parsed
                .verify(&inputs, &LastAccepted::Nothing)
                .map_err(|_| FormatError::Binding)
        })
        .expect("and reads it back");
    assert_eq!(
        Preamble::parse(sealed.bytes())
            .expect("preamble")
            .0
            .file_type(),
        FileType::VaultRoot
    );
}

fn cert_of(device: u8, seq: u64, key_seed: u8) -> Vec<u8> {
    let params = CertificateParams {
        device_id: DeviceId::try_from_bytes([device; 16]).expect("id"),
        ..cert_params(CAPABILITY_SIGN_ROOT, seq)
    };
    let key = SigningKey::from_seed(&[key_seed; 32]).expect("seed");
    seal_certificate(&master(), &key, &params).expect("certificate")
}

fn set_naming(certs: &[(u8, &[u8])]) -> VerifiedDeviceSet {
    let devices = certs
        .iter()
        .map(|(device, file)| {
            (
                DeviceSetEntry {
                    device_id: DeviceId::try_from_bytes([*device; 16]).expect("id"),
                    cert_hash: file_hash(file),
                    status: DeviceStatus::Active,
                    revoked_at: None,
                },
                None,
            )
        })
        .collect();
    open_set(&seal_device_set(&master(), &set_params(devices)).expect("set")).expect("opens")
}

fn select(files: &[&[u8]], set: &VerifiedDeviceSet) -> Result<Vec<u8>, FormatError> {
    match select_certificates(files, &master().verifying_key(), &vault(), set) {
        Ok(chosen) => Ok(chosen.iter().map(|c| c.device_id().as_bytes()[0]).collect()),
        Err(ReadError::Format(error)) => Err(error),
        Err(other) => panic!("not a format error: {other:?}"),
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_certificate_a_root_is_checked_against_is_the_newest_the_set_names() {
    let (a1, a2, b1) = (cert_of(1, 1, 11), cert_of(1, 2, 11), cert_of(2, 1, 12));
    let set = set_naming(&[(1, &a2), (2, &b1)]);
    assert_eq!(
        select(&[&a1, &a2, &b1], &set),
        Ok(vec![1, 2]),
        "the newest of device 1"
    );
    assert_eq!(select(&[&b1, &a2], &set), Ok(vec![1, 2]), "in set order");
    let stale = set_naming(&[(1, &a1), (2, &b1)]);
    assert_eq!(
        select(&[&a1, &a2, &b1], &stale),
        Err(FormatError::CertChain),
        "the set names a certificate with a newer one in the store"
    );
    assert_eq!(
        select(&[&a1, &b1], &stale),
        Ok(vec![1, 2]),
        "the stale one alone is the newest held"
    );
    assert_eq!(
        select(&[&a2], &set),
        Err(FormatError::CertChain),
        "no certificate for device 2"
    );
    let unlisted = set_naming(&[(1, &a2)]);
    assert_eq!(
        select(&[&a2, &b1], &unlisted),
        Ok(vec![1]),
        "a device the set does not list is dropped"
    );
    let same_seq = cert_of(1, 2, 13);
    assert_eq!(
        select(&[&a2, &same_seq], &set),
        Err(FormatError::CertChain),
        "two certificates of one device with one cert_seq"
    );
    let shared_key = cert_of(2, 1, 11);
    let two_devices = set_naming(&[(1, &a2), (2, &shared_key)]);
    assert_eq!(
        select(&[&a2, &shared_key], &two_devices),
        Err(FormatError::CertChain),
        "two devices certifying one key"
    );
    assert_eq!(
        select(&[&a2[..a2.len() - 1], &b1], &set),
        Err(FormatError::Truncated),
        "a file that does not open is its own error"
    );
}
