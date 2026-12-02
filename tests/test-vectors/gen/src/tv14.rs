//! TV-14: the signed config, device certificates with their proof of possession, the device set
//! and the choice of certificates (FS-02, FS-13, FS-14, FS-74 to FS-77).
//!
//! Every file is built here from section 13: its own CBOR, signature inputs, AADs and seals; only
//! the Ed25519 signature is `ed25519-dalek`'s, deterministic per RFC 8032. The Ed25519 cases
//! beyond this (the speccheck set) are TV-01's external vectors.

use std::fmt::Write;

use crypthix_crypto::test_rng::Stream;

use crate::cbor;
use crate::cx;
use crate::keyfiles::{
    WEAK_KEY, add_ell, bstr, envelope, envelope_with, file, file_ctx, key_id, nested_ctx,
    public_key, seal, sign, u64be, uint,
};
use crate::labels::full;
use crate::test_case::{Input, TestCase};
use crate::vector_set::VectorSet;

fn seed() -> [u8; 32] {
    *blake3::hash(b"crypthix-vector-gen TV-14").as_bytes()
}

fn vault_id_of(pk: &[u8; 32], nonce: &[u8; 16]) -> [u8; 16] {
    let digest = cx::h(full("hash", "vault-id"), &[&pk[..], &nonce[..]].concat());
    digest[..16].try_into().expect("16 bytes")
}

fn file_hash(bytes: &[u8]) -> [u8; 32] {
    cx::h(full("hash", "file"), bytes)
}

fn features(compat: u64, ro: u64, incompat: u64) -> Vec<u8> {
    cbor::map(&[uint(-1, compat), uint(-2, ro), uint(-3, incompat)])
}

/// Everything a config says, with each field open to a change.
#[derive(Clone)]
struct Config {
    sign_seed: [u8; 32],
    master_pk: [u8; 32],
    vault_id: [u8; 16],
    nonce: [u8; 16],
    format: u64,
    min_format: u64,
    suite: u64,
    features: Vec<u8>,
    root_commit: [u8; 32],
    seq: u64,
    classes: Vec<u64>,
    created: u64,
    sealed: Vec<u8>,
    min_set: (u64, [u8; 32]),
    extra: Vec<(i64, Vec<u8>)>,
    label: &'static str,
}

impl Config {
    fn body(&self) -> Vec<u8> {
        let mut entries = vec![
            bstr(-1, &self.vault_id),
            bstr(-2, &self.nonce),
            bstr(-3, &self.master_pk),
            uint(-4, self.format),
            uint(-5, self.min_format),
            uint(-6, self.suite),
            (-7, self.features.clone()),
            bstr(-8, &self.root_commit),
            uint(-9, self.seq),
            (
                -10,
                cbor::array(
                    &self
                        .classes
                        .iter()
                        .map(|c| cbor::uint(*c))
                        .collect::<Vec<_>>(),
                ),
            ),
            uint(-11, self.created),
            bstr(-12, &self.sealed),
            (
                -13,
                cbor::map(&[uint(-1, self.min_set.0), bstr(-2, &self.min_set.1)]),
            ),
        ];
        entries.extend(self.extra.iter().cloned());
        cbor::map(&entries)
    }

    fn file(&self) -> Vec<u8> {
        let ctx = file_ctx(0x01);
        file(
            0x01,
            &envelope(&self.sign_seed, self.label, &ctx, &self.body()),
        )
    }
}

struct ConfigFixture {
    config: Config,
    k_cfg: [u8; 32],
    chunker_seed: [u8; 32],
    stream: Stream,
}

fn sealed_secrets(
    k_cfg: &[u8; 32],
    vault: &[u8; 16],
    seq: u64,
    seed: &[u8; 32],
    scheme: u64,
    stream: &mut Stream,
) -> Vec<u8> {
    let plain = cbor::map(&[bstr(-1, seed), uint(-2, scheme)]);
    let aad = cx::aad(full("aad", "config-seal"), &[vault, &u64be(seq)]);
    seal(k_cfg, &aad, &plain, stream)
}

fn config_fixture(seed: &[u8; 32]) -> ConfigFixture {
    let mut stream = Stream::new(seed, "config");
    let master_seed: [u8; 32] = stream.bytes();
    let nonce: [u8; 16] = stream.bytes();
    let k_cfg: [u8; 32] = stream.bytes();
    let chunker_seed: [u8; 32] = stream.bytes();
    let root_commit: [u8; 32] = stream.bytes();
    let min_hash: [u8; 32] = stream.bytes();
    let master_pk = public_key(&master_seed);
    let vault_id = vault_id_of(&master_pk, &nonce);
    let sealed = sealed_secrets(&k_cfg, &vault_id, 2, &chunker_seed, 1, &mut stream);
    ConfigFixture {
        config: Config {
            sign_seed: master_seed,
            master_pk,
            vault_id,
            nonce,
            format: 0,
            min_format: 0,
            suite: 1,
            features: features(0, 0, 0),
            root_commit,
            seq: 2,
            classes: vec![18, 20, 22],
            created: 1_700_000_000,
            sealed,
            min_set: (1, min_hash),
            extra: vec![],
            label: "crypthix/v0/sig/config",
        },
        k_cfg,
        chunker_seed,
        stream,
    }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn config_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut f = config_fixture(seed);
    let good = f.config.clone();
    let other_seed: [u8; 32] = f.stream.bytes();
    let other_pk = public_key(&other_seed);
    let other_nonce: [u8; 16] = f.stream.bytes();
    let other_vault: [u8; 16] = f.stream.bytes();
    let k_cfg = f.k_cfg;
    let case =
        |comment, flags: &[&'static str], expect, vault: &[u8; 16], last: i64, config: &Config| {
            let bytes = config.file();
            let test = TestCase::new(
                comment,
                flags,
                expect,
                vec![
                    ("vaultId", Input::bytes(vault)),
                    ("lastConfigSeq", Input::Int(last)),
                    ("kCfg", Input::bytes(&k_cfg)),
                    ("file", Input::bytes(&bytes)),
                ],
            );
            if expect == "Ok" {
                test.with_outputs(vec![
                    ("masterPk", Input::bytes(&config.master_pk)),
                    (
                        "configSeq",
                        Input::Int(i64::try_from(config.seq).expect("small")),
                    ),
                    ("rootCommit", Input::bytes(&config.root_commit)),
                    ("configHash", Input::bytes(&file_hash(&bytes))),
                    ("chunkerSeed", Input::bytes(&f.chunker_seed)),
                ])
            } else {
                test
            }
        };
    let v = good.vault_id;
    let with = |change: &dyn Fn(&mut Config)| {
        let mut c = good.clone();
        change(&mut c);
        c
    };
    // A config of another master key that claims this vault's ID: the ID does not follow from
    // its key and nonce.
    let stolen = with(&|c| {
        c.sign_seed = other_seed;
        c.master_pk = other_pk;
    });
    // A config that is its own vault, validly: another key and nonce, signed by that key.
    let foreign = with(&|c| {
        c.sign_seed = other_seed;
        c.master_pk = other_pk;
        c.nonce = other_nonce;
        c.vault_id = vault_id_of(&other_pk, &other_nonce);
    });
    // Signed by another key than `master_pk`, validly under that other key.
    let impostor = with(&|c| c.sign_seed = other_seed);
    // The signature of the right key under the wrong type label (a certificate's).
    let wrong_label = with(&|c| c.label = "crypthix/v0/sig/device-cert");
    let mut tampered = good.file();
    let at = tampered.len() - 40;
    tampered[at] ^= 1;
    let mut bad_sig = good.file();
    // The signature is the 64 bytes before the end of the envelope (the signer is before it).
    let sig_at = bad_sig.len() - 1;
    bad_sig[sig_at] ^= 1;
    let weak = with(&|c| {
        c.master_pk = WEAK_KEY;
        c.vault_id = vault_id_of(&WEAK_KEY, &c.nonce);
    });
    let classes = |classes: Vec<u64>| with(&|c| c.classes.clone_from(&classes));
    #[rustfmt::skip]
    let tests = vec![
        case("a config", &["ConfigOpen"], "Ok", &v, 0, &good),
        case("the config of the device's own sequence", &["Rollback"], "Ok", &v, 2, &good),
        case("seven pack size classes", &["Classes"], "Ok", &v, 0, &classes(vec![18, 19, 20, 21, 22, 23, 24])),
        case("a config for another vault ID than the user holds", &["VaultPin"], "VaultId", &other_vault, 0, &good),
        case("another master key under this vault's ID", &["VaultPin"], "VaultId", &v, 0, &stolen),
        case("another vault's own config where this vault is expected", &["VaultPin"], "VaultId", &v, 0, &foreign),
        case("a master key of small order", &["WeakKey"], "WeakKey", &vault_id_of(&WEAK_KEY, &good.nonce), 0, &weak),
        case("signed by a key other than master_pk", &["Signature"], "CertChain", &v, 0, &impostor),
        case("signed under the certificate label", &["Signature"], "Signature", &v, 0, &wrong_label),
        case("a config sequence below the device's", &["Rollback"], "Rollback", &v, 3, &good),
        case("a vault nonce of zeros", &["ZeroKey"], "ZeroValue", &vault_id_of(&good.master_pk, &[0; 16]), 0, &with(&|c| { c.nonce = [0; 16]; c.vault_id = vault_id_of(&c.master_pk, &[0; 16]); })),
        case("a config sequence of 0", &["ZeroKey"], "ZeroValue", &v, 0, &with(&|c| c.seq = 0)),
        case("format version 1", &["Format"], "UnsupportedFormat", &v, 0, &with(&|c| { c.format = 1; c.min_format = 0; })),
        case("suite 2", &["Format"], "UnsupportedSuite", &v, 0, &with(&|c| c.suite = 2)),
        case("a minimum format above the format", &["Format"], "Downgrade", &v, 0, &with(&|c| c.min_format = 1)),
        case("an unknown incompat bit", &["Format"], "Feature", &v, 0, &with(&|c| c.features = features(0, 0, 1 << 5))),
        case("unknown compat and ro_compat bits are readable", &["Format"], "Ok", &v, 0, &with(&|c| c.features = features(1 << 5, 1 << 6, 0))),
        case("no pack size classes", &["Classes"], "Schema", &v, 0, &classes(vec![])),
        case("eight pack size classes", &["Classes"], "Schema", &v, 0, &classes(vec![17, 18, 19, 20, 21, 22, 23, 24])),
        case("a class of 17", &["Classes"], "Schema", &v, 0, &classes(vec![17, 20])),
        case("a class of 25", &["Classes"], "Schema", &v, 0, &classes(vec![20, 25])),
        case("a repeated class", &["Classes"], "Schema", &v, 0, &classes(vec![20, 20])),
        case("classes out of order", &["Classes"], "Schema", &v, 0, &classes(vec![22, 20])),
        case("an unknown critical key", &["UnknownKey"], "UnknownCritical", &v, 0, &with(&|c| c.extra = vec![(-14, cbor::uint(0))])),
        case("key 1 (erasure_default, reserved P4) and a non-critical key ride along", &["UnknownKey"], "Ok", &v, 0, &with(&|c| c.extra = vec![(1, cbor::map(&[uint(-1, 1), uint(-2, 0)])), (4096, cbor::uint(7))])),
    ];
    let mut tests = tests;
    // The tampered bytes: a field of the signed body, and the signature itself.
    let raw = |comment, flags: &[&'static str], expect, bytes: &[u8]| {
        TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("vaultId", Input::bytes(&v)),
                ("lastConfigSeq", Input::Int(0)),
                ("kCfg", Input::bytes(&k_cfg)),
                ("file", Input::bytes(bytes)),
            ],
        )
    };
    tests.push(raw(
        "a byte of the signed body changed",
        &["Signature"],
        "Signature",
        &tampered,
    ));
    tests.push(raw(
        "a byte of the signature changed",
        &["Signature"],
        "Signature",
        &bad_sig,
    ));
    // The sealed part: a wrong padding scheme is a bad plaintext, found when the seed is read.
    let scheme2 = sealed_secrets(&k_cfg, &v, 2, &f.chunker_seed, 2, &mut f.stream);
    let zero_seed = sealed_secrets(&k_cfg, &v, 2, &[0; 32], 1, &mut f.stream);
    let moved = sealed_secrets(&k_cfg, &v, 3, &f.chunker_seed, 1, &mut f.stream);
    for (comment, expect, sealed) in [
        ("a padding scheme other than 1", "Schema", scheme2),
        ("a chunker seed of zeros", "ZeroValue", zero_seed),
        (
            "a sealed part made for another config sequence",
            "Decrypt",
            moved,
        ),
    ] {
        let config = with(&|c| c.sealed.clone_from(&sealed));
        tests.push(TestCase::new(
            comment,
            &["SealedConfig"],
            expect,
            vec![
                ("vaultId", Input::bytes(&v)),
                ("lastConfigSeq", Input::Int(0)),
                ("kCfg", Input::bytes(&k_cfg)),
                ("file", Input::bytes(&config.file())),
            ],
        ));
    }
    tests
}

/// A certificate's fields -1 to -7.
#[derive(Clone)]
struct Cert {
    vault: [u8; 16],
    device: [u8; 16],
    sig_pk: [u8; 32],
    caps: u64,
    valid_from: u64,
    valid_until: u64,
    seq: u64,
}

impl Cert {
    fn entries(&self) -> Vec<(i64, Vec<u8>)> {
        vec![
            bstr(-1, &self.vault),
            bstr(-2, &self.device),
            bstr(-3, &self.sig_pk),
            uint(-4, self.caps),
            uint(-5, self.valid_from),
            uint(-6, self.valid_until),
            uint(-7, self.seq),
        ]
    }
}

/// How a certificate file is built: whose proof, over what, and how the outer envelope is signed.
struct CertBuild {
    master_seed: [u8; 32],
    outer_label: &'static str,
    pop_seed: [u8; 32],
    pop_over: Cert,
    pop_label: &'static str,
    drop_pop: bool,
    extra: Vec<(i64, Vec<u8>)>,
    mutate_outer_signature: Option<fn([u8; 64]) -> [u8; 64]>,
}

fn certificate_file(cert: &Cert, build: &CertBuild) -> Vec<u8> {
    let pop_body = cbor::map(&build.pop_over.entries());
    let pop_ctx = nested_ctx(0x22);
    let pop = envelope(&build.pop_seed, build.pop_label, &pop_ctx, &pop_body);
    let mut entries = cert.entries();
    if !build.drop_pop {
        entries.push((-8, pop));
    }
    entries.extend(build.extra.iter().cloned());
    let body = cbor::map(&entries);
    let ctx = file_ctx(0x06);
    let envelope_bytes = match build.mutate_outer_signature {
        None => envelope(&build.master_seed, build.outer_label, &ctx, &body),
        Some(change) => {
            let signature = change(sign(&build.master_seed, build.outer_label, &ctx, &body));
            envelope_with(&key_id(&public_key(&build.master_seed)), &signature, &body)
        }
    };
    file(0x06, &envelope_bytes)
}

const SIG_CERT: &str = "crypthix/v0/sig/device-cert";
const SIG_POP: &str = "crypthix/v0/sig/device-pop";

struct CertFixture {
    master_seed: [u8; 32],
    vault: [u8; 16],
    device_seed: [u8; 32],
    cert: Cert,
    stream: Stream,
}

fn cert_fixture(seed: &[u8; 32]) -> CertFixture {
    let mut stream = Stream::new(seed, "certificate");
    let master_seed: [u8; 32] = stream.bytes();
    let nonce: [u8; 16] = stream.bytes();
    let device_seed: [u8; 32] = stream.bytes();
    let device: [u8; 16] = stream.bytes();
    let vault = vault_id_of(&public_key(&master_seed), &nonce);
    CertFixture {
        master_seed,
        vault,
        device_seed,
        cert: Cert {
            vault,
            device,
            sig_pk: public_key(&device_seed),
            caps: 0b11,
            valid_from: 1_700_000_000,
            valid_until: 0,
            seq: 1,
        },
        stream,
    }
}

fn plain_build(f: &CertFixture) -> CertBuild {
    CertBuild {
        master_seed: f.master_seed,
        outer_label: SIG_CERT,
        pop_seed: f.device_seed,
        pop_over: f.cert.clone(),
        pop_label: SIG_POP,
        drop_pop: false,
        extra: vec![],
        mutate_outer_signature: None,
    }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn certificate_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut f = cert_fixture(seed);
    let master_pk = public_key(&f.master_seed);
    let other_master: [u8; 32] = f.stream.bytes();
    let thief_seed: [u8; 32] = f.stream.bytes();
    let other_vault: [u8; 16] = f.stream.bytes();
    let cert = f.cert.clone();
    let base = plain_build(&f);
    let case = |comment,
                flags: &[&'static str],
                expect,
                master: &[u8; 32],
                vault: &[u8; 16],
                bytes: &[u8]| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("masterPk", Input::bytes(master)),
                ("vaultId", Input::bytes(vault)),
                ("file", Input::bytes(bytes)),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![
                ("sigPk", Input::bytes(&cert.sig_pk)),
                ("deviceId", Input::bytes(&cert.device)),
                ("certSeq", Input::Int(1)),
                (
                    "capabilities",
                    Input::Int(i64::try_from(cert.caps).expect("small")),
                ),
                ("certHash", Input::bytes(&file_hash(bytes))),
            ])
        } else {
            test
        }
    };
    let build = |change: &dyn Fn(&mut Cert, &mut CertBuild)| {
        let mut c = cert.clone();
        let mut b = plain_build(&f);
        change(&mut c, &mut b);
        certificate_file(&c, &b)
    };
    let good = certificate_file(&cert, &base);
    let mp = master_pk;
    let v = f.vault;
    #[rustfmt::skip]
    let tests = vec![
        case("a certificate", &["CertificateOpen"], "Ok", &mp, &v, &good),
        case("a certificate with GREASE capability bits", &["CertificateOpen"], "Ok", &mp, &v, &build(&|c, b| { c.caps = (1 << 42) | 1; b.pop_over = c.clone(); })),
        case("signed by another master key", &["CertChain"], "CertChain", &public_key(&other_master), &v, &good),
        case("a certificate of another vault", &["CertChain"], "CertChain", &mp, &other_vault, &good),
        case("a proof by a key other than sig_pk", &["PopSigner"], "CertChain", &mp, &v, &build(&|_, b| b.pop_seed = thief_seed)),
        case("a proof over other fields (a replayed proof)", &["PopFields"], "Binding", &mp, &v, &build(&|_, b| b.pop_over.caps = 0b1111)),
        case("a proof signed under the certificate label", &["PopFields"], "Signature", &mp, &v, &build(&|_, b| b.pop_label = SIG_CERT)),
        case("a certificate signed under the proof label", &["Signature"], "Signature", &mp, &v, &build(&|_, b| b.outer_label = SIG_POP)),
        case("no proof of possession", &["PopFields"], "Schema", &mp, &v, &build(&|_, b| b.drop_pop = true)),
        case("sig_pk of small order", &["WeakKey"], "WeakKey", &mp, &v, &build(&|c, b| { c.sig_pk = WEAK_KEY; b.pop_over = c.clone(); })),
        case("a certificate sequence of 0", &["ZeroKey"], "ZeroValue", &mp, &v, &build(&|c, b| { c.seq = 0; b.pop_over = c.clone(); })),
        case("an unknown critical key", &["UnknownKey"], "UnknownCritical", &mp, &v, &build(&|_, b| b.extra = vec![(-9, cbor::uint(0))])),
        case("keys 1 and 2 (reserved P4) ride along", &["UnknownKey"], "Ok", &mp, &v, &build(&|_, b| b.extra = vec![(1, cbor::bstr(&[1])), (2, cbor::bstr(&[2]))])),
        case("a signature whose S is not canonical", &["Strict"], "Signature", &mp, &v, &build(&|_, b| b.mutate_outer_signature = Some(|sig| {
            let s: [u8; 32] = sig[32..].try_into().expect("S");
            [&sig[..32], &add_ell(&s)[..]].concat().try_into().expect("64 bytes")
        }))),
        case("a signature whose R is of small order", &["Strict"], "Signature", &mp, &v, &build(&|_, b| b.mutate_outer_signature = Some(|sig| {
            [&WEAK_KEY[..], &sig[32..]].concat().try_into().expect("64 bytes")
        }))),
    ];
    let mut tests = tests;
    // The GREASE capability bits are what this certificate says, not the fixture's.
    for (name, output) in &mut tests[1].outputs {
        if let ("capabilities", Input::Int(caps)) = (*name, output) {
            *caps = i64::try_from((1u64 << 42) | 1).expect("fits");
        }
    }
    // A byte of a field in the signed body.
    let mut changed = good.clone();
    // The fields are small integers in CBOR, so flip a byte of the device ID.
    let device_at = good
        .windows(16)
        .position(|w| w == cert.device)
        .expect("the device ID");
    changed[device_at] ^= 1;
    tests.push(case(
        "a byte of the device ID in the signed body changed",
        &["Signature"],
        "Signature",
        &mp,
        &v,
        &changed,
    ));
    tests
}

fn set_body(vault: &[u8; 16], seq: u64, entries: &[Vec<u8>]) -> Vec<u8> {
    cbor::map(&[bstr(-1, vault), uint(-2, seq), (-3, cbor::array(entries))])
}

fn set_entry(
    device: &[u8; 16],
    cert_hash: &[u8; 32],
    status: u64,
    revoked_at: Option<u64>,
) -> Vec<u8> {
    let mut entries = vec![bstr(-1, device), bstr(-2, cert_hash), uint(-3, status)];
    if let Some(at) = revoked_at {
        entries.push(uint(-4, at));
    }
    cbor::map(&entries)
}

fn set_file(seed: &[u8; 32], label: &str, body: &[u8]) -> Vec<u8> {
    file(0x10, &envelope(seed, label, &file_ctx(0x10), body))
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn device_set_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut f = cert_fixture(seed);
    let master_pk = public_key(&f.master_seed);
    let other_master: [u8; 32] = f.stream.bytes();
    let other_vault: [u8; 16] = f.stream.bytes();
    let (dev_a, dev_b, dev_c) = ([1u8; 16], [2u8; 16], [3u8; 16]);
    let hash_a: [u8; 32] = f.stream.bytes();
    let hash_b: [u8; 32] = f.stream.bytes();
    let v = f.vault;
    let label = "crypthix/v0/sig/device-set";
    let ms = f.master_seed;
    let make = |entries: &[Vec<u8>]| set_file(&ms, label, &set_body(&v, 4, entries));
    let active = |d, h| set_entry(d, h, 1, None);
    let good = make(&[
        active(&dev_a, &hash_a),
        set_entry(&dev_b, &hash_b, 2, Some(7)),
    ]);
    let case = |comment,
                flags: &[&'static str],
                expect,
                master: &[u8; 32],
                vault: &[u8; 16],
                bytes: &[u8]| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("masterPk", Input::bytes(master)),
                ("vaultId", Input::bytes(vault)),
                ("file", Input::bytes(bytes)),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![
                ("deviceSetSeq", Input::Int(4)),
                ("setHash", Input::bytes(&file_hash(bytes))),
            ])
        } else {
            test
        }
    };
    let mut tampered = good.clone();
    let at = good.windows(32).position(|w| w == hash_a).expect("a hash");
    tampered[at] ^= 1;
    let wrong_label = set_file(
        &ms,
        "crypthix/v0/sig/config",
        &set_body(&v, 4, &[active(&dev_a, &hash_a)]),
    );
    #[rustfmt::skip]
    let tests = vec![
        case("a device set with an active and a revoked device", &["DeviceSetOpen"], "Ok", &master_pk, &v, &good),
        case("an empty device set", &["DeviceSetOpen"], "Ok", &master_pk, &v, &make(&[])),
        case("a revoked device without its revocation sequence", &["DeviceSetOpen"], "Ok", &master_pk, &v, &make(&[set_entry(&dev_a, &hash_a, 2, None)])),
        case("signed by another master key", &["CertChain"], "CertChain", &public_key(&other_master), &v, &good),
        case("a device set of another vault", &["CertChain"], "CertChain", &master_pk, &other_vault, &good),
        case("signed under the config label", &["Signature"], "Signature", &master_pk, &v, &wrong_label),
        case("a byte of a certificate hash changed", &["Signature"], "Signature", &master_pk, &v, &tampered),
        case("entries out of order", &["Order"], "Schema", &master_pk, &v, &make(&[active(&dev_b, &hash_b), active(&dev_a, &hash_a)])),
        case("two entries for one device", &["Order"], "Schema", &master_pk, &v, &make(&[active(&dev_a, &hash_a), active(&dev_a, &hash_b)])),
        case("a status of 3", &["Status"], "Schema", &master_pk, &v, &make(&[set_entry(&dev_a, &hash_a, 3, None)])),
        case("a revocation sequence on an active device", &["Status"], "Schema", &master_pk, &v, &make(&[set_entry(&dev_a, &hash_a, 1, Some(5))])),
        case("a revocation sequence of 0", &["Status"], "ZeroValue", &master_pk, &v, &make(&[set_entry(&dev_a, &hash_a, 2, Some(0))])),
        case("a certificate hash of zeros", &["ZeroKey"], "ZeroValue", &master_pk, &v, &make(&[active(&dev_c, &[0; 32])])),
        case("a device set sequence of 0", &["ZeroKey"], "ZeroValue", &master_pk, &v, &set_file(&ms, label, &set_body(&v, 0, &[]))),
    ];
    tests
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn selection_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut f = cert_fixture(seed);
    let master_pk = public_key(&f.master_seed);
    let v = f.vault;
    let label = "crypthix/v0/sig/device-set";
    let ms = f.master_seed;
    let device_a = [1u8; 16];
    let device_b = [2u8; 16];
    let seed_a: [u8; 32] = f.stream.bytes();
    let seed_b: [u8; 32] = f.stream.bytes();
    let other_vault: [u8; 16] = f.stream.bytes();
    let make = |device: [u8; 16], key_seed: [u8; 32], seq: u64, vault: [u8; 16]| {
        let cert = Cert {
            vault,
            device,
            sig_pk: public_key(&key_seed),
            caps: 1,
            valid_from: 1_700_000_000,
            valid_until: 0,
            seq,
        };
        certificate_file(
            &cert,
            &CertBuild {
                master_seed: ms,
                outer_label: SIG_CERT,
                pop_seed: key_seed,
                pop_over: cert.clone(),
                pop_label: SIG_POP,
                drop_pop: false,
                extra: vec![],
                mutate_outer_signature: None,
            },
        )
    };
    let a1 = make(device_a, seed_a, 1, v);
    let a2 = make(device_a, seed_a, 2, v);
    let a2_other_key = make(device_a, seed_b, 2, v);
    let b1 = make(device_b, seed_b, 1, v);
    let b1_shared_key = make(device_b, seed_a, 1, v);
    let foreign = make(device_b, seed_b, 1, other_vault);
    let set_of = |named: &[(&[u8; 16], &[u8])]| {
        let entries: Vec<Vec<u8>> = named
            .iter()
            .map(|(d, c)| set_entry(d, &file_hash(c), 1, None))
            .collect();
        set_file(&ms, label, &set_body(&v, 4, &entries))
    };
    let case =
        |comment, flags: &[&'static str], expect, files: &[&[u8]], set: &[u8], chosen: &str| {
            let hexes: Vec<String> = files
                .iter()
                .map(|bytes| {
                    bytes.iter().fold(String::new(), |mut text, byte| {
                        write!(text, "{byte:02x}").expect("a string takes text");
                        text
                    })
                })
                .collect();
            let test = TestCase::new(
                comment,
                flags,
                expect,
                vec![
                    ("masterPk", Input::bytes(&master_pk)),
                    ("vaultId", Input::bytes(&v)),
                    ("certificates", Input::Text(hexes.join(" "))),
                    ("deviceSet", Input::bytes(set)),
                ],
            );
            if expect == "Ok" {
                test.with_outputs(vec![("devices", Input::Text(chosen.to_owned()))])
            } else {
                test
            }
        };
    let both = set_of(&[(&device_a, &a2), (&device_b, &b1)]);
    let stale = set_of(&[(&device_a, &a1), (&device_b, &b1)]);
    let only_a = set_of(&[(&device_a, &a2)]);
    let shared = set_of(&[(&device_a, &a2), (&device_b, &b1_shared_key)]);
    vec![
        case(
            "the newest certificate of each device, as the set names them",
            &["Selection"],
            "Ok",
            &[&a1, &a2, &b1],
            &both,
            "01 02",
        ),
        case(
            "a stale certificate alone is the newest held",
            &["Selection"],
            "Ok",
            &[&a1, &b1],
            &stale,
            "01 02",
        ),
        case(
            "a certificate of a device the set does not list is dropped",
            &["Selection"],
            "Ok",
            &[&a2, &b1],
            &only_a,
            "01",
        ),
        case(
            "the set names a stale certificate and a newer one is held",
            &["StaleCertificate"],
            "CertChain",
            &[&a1, &a2, &b1],
            &stale,
            "",
        ),
        case(
            "a device of the set has no certificate",
            &["StaleCertificate"],
            "CertChain",
            &[&a2],
            &both,
            "",
        ),
        case(
            "two certificates of one device with one sequence",
            &["StaleCertificate"],
            "CertChain",
            &[&a2, &a2_other_key, &b1],
            &both,
            "",
        ),
        case(
            "two devices certify one key",
            &["StaleCertificate"],
            "CertChain",
            &[&a2, &b1_shared_key],
            &shared,
            "",
        ),
        case(
            "a certificate of another vault",
            &["StaleCertificate"],
            "CertChain",
            &[&a2, &foreign],
            &both,
            "",
        ),
    ]
}

/// One valid file of each kind that has a number or an ID in its store name (FS-92), with what
/// a reader opens it with, for the name-against-content vectors of TV-20.
pub(crate) struct NamedFiles {
    /// The config file, its vault ID and its `config_seq`.
    pub(crate) config: (Vec<u8>, [u8; 16], u64),
    /// The device set file, the master key, the vault ID and its `device_set_seq`.
    pub(crate) set: (Vec<u8>, [u8; 32], [u8; 16], u64),
    /// The certificate file, the master key, the vault ID and its `device_id`.
    pub(crate) certificate: (Vec<u8>, [u8; 32], [u8; 16], [u8; 16]),
}

/// The three trust files of one tiny vault, made from the keys given (TV-20's golden vault).
pub(crate) struct GoldenTrust {
    pub(crate) vault_id: [u8; 16],
    pub(crate) config: Vec<u8>,
    pub(crate) certificate: Vec<u8>,
    pub(crate) device_set: Vec<u8>,
    pub(crate) config_hash: [u8; 32],
    pub(crate) certificate_hash: [u8; 32],
    pub(crate) device_set_hash: [u8; 32],
}

/// A config (sequence 1, pinning device set 1), the certificate of `device` (capabilities
/// `0b11`) and device set 1 that names it as active, all of one vault.
pub(crate) fn golden_trust(
    master_seed: &[u8; 32],
    nonce: &[u8; 16],
    (device_seed, device): (&[u8; 32], [u8; 16]),
    (k_cfg, chunker_seed): (&[u8; 32], &[u8; 32]),
    stream: &mut Stream,
) -> GoldenTrust {
    let master_pk = public_key(master_seed);
    let vault = vault_id_of(&master_pk, nonce);
    let cert = Cert {
        vault,
        device,
        sig_pk: public_key(device_seed),
        caps: 0b11,
        valid_from: 1_700_000_000,
        valid_until: 0,
        seq: 1,
    };
    let build = CertBuild {
        master_seed: *master_seed,
        outer_label: SIG_CERT,
        pop_seed: *device_seed,
        pop_over: cert.clone(),
        pop_label: SIG_POP,
        drop_pop: false,
        extra: vec![],
        mutate_outer_signature: None,
    };
    let certificate = certificate_file(&cert, &build);
    let certificate_hash = file_hash(&certificate);
    let device_set = set_file(
        master_seed,
        "crypthix/v0/sig/device-set",
        &set_body(&vault, 1, &[set_entry(&device, &certificate_hash, 1, None)]),
    );
    let device_set_hash = file_hash(&device_set);
    let root_commit: [u8; 32] = stream.bytes();
    let sealed = sealed_secrets(k_cfg, &vault, 1, chunker_seed, 1, stream);
    let config = Config {
        sign_seed: *master_seed,
        master_pk,
        vault_id: vault,
        nonce: *nonce,
        format: 0,
        min_format: 0,
        suite: 1,
        features: features(0, 0, 0),
        root_commit,
        seq: 1,
        classes: vec![18, 20, 22],
        created: 1_700_000_000,
        sealed,
        min_set: (1, device_set_hash),
        extra: vec![],
        label: "crypthix/v0/sig/config",
    }
    .file();
    GoldenTrust {
        vault_id: vault,
        config_hash: file_hash(&config),
        config,
        certificate,
        device_set,
        certificate_hash,
        device_set_hash,
    }
}

pub(crate) fn named_files() -> NamedFiles {
    let seed = seed();
    let config = config_fixture(&seed).config;
    let f = cert_fixture(&seed);
    let master_pk = public_key(&f.master_seed);
    let certificate = certificate_file(&f.cert, &plain_build(&f));
    let (dev_a, hash_a) = ([1u8; 16], [7u8; 32]);
    let set = set_file(
        &f.master_seed,
        "crypthix/v0/sig/device-set",
        &set_body(&f.vault, 4, &[set_entry(&dev_a, &hash_a, 1, None)]),
    );
    NamedFiles {
        config: (config.file(), config.vault_id, config.seq),
        set: (set, master_pk, f.vault, 4),
        certificate: (certificate, master_pk, f.vault, f.cert.device),
    }
}

#[allow(clippy::too_many_lines, reason = "the notes of the set")]
pub(crate) fn set() -> VectorSet {
    let seed = seed();
    VectorSet {
        file: "tv-14-trust-files.json",
        set: "TV-14",
        structure: "trust-files",
        seed: Some(seed),
        extra: vec![],
        notes: vec![
            (
                "ConfigOpen",
                &["FS-02", "FS-74", "M-14", "T-37"],
                "A config opens to its master key, root commitment and sealed chunker seed.",
            ),
            (
                "VaultPin",
                &["FS-02", "T-37", "M-14"],
                "The vault ID the user holds pins the master key: another ID, or a key whose ID is not this one, is `VaultId`, checked before the signature.",
            ),
            (
                "Signature",
                &["FS-13", "FS-14", "M-37", "T-83"],
                "The signature is over the raw body under the file's own type label and preamble, by the key it names.",
            ),
            (
                "Rollback",
                &["FS-74", "T-41"],
                "A config sequence below the device's is `Rollback`; equal is accepted.",
            ),
            (
                "WeakKey",
                &["FS-14", "FS-75", "M-37"],
                "A key of small order is never accepted.",
            ),
            (
                "Strict",
                &["FS-14", "M-37", "T-83"],
                "Ed25519 verification is strict: a non-canonical S and a small-order R are refused.",
            ),
            (
                "ZeroKey",
                &["FS-03", "FS-04", "T-39"],
                "A zero nonce, seed, hash or counter is refused.",
            ),
            (
                "Format",
                &["FS-16", "FS-18", "FS-21", "M-33"],
                "The config's format, suite, minimum format and feature bits are checked as a reader must.",
            ),
            (
                "Classes",
                &["FS-59", "T-39", "M-39"],
                "One to seven strictly increasing pack size classes in 18 to 24.",
            ),
            (
                "UnknownKey",
                &["FS-20", "FS-22", "T-39"],
                "An unknown critical key is refused; reserved and non-critical keys are ignored.",
            ),
            (
                "SealedConfig",
                &["FS-27", "FS-52", "M-9"],
                "The sealed part holds the chunker seed under K_cfg, bound to the vault and sequence, with padding scheme 1.",
            ),
            (
                "CertificateOpen",
                &["FS-75", "M-14", "T-34"],
                "A certificate has the master key's signature and the device's proof of possession over exactly its fields.",
            ),
            (
                "CertChain",
                &["FS-76", "M-14", "T-37"],
                "A certificate of another master key or vault is `CertChain`.",
            ),
            (
                "PopSigner",
                &["FS-75", "M-14", "T-37"],
                "The proof must be signed by `sig_pk`.",
            ),
            (
                "PopFields",
                &["FS-75", "FS-13", "T-83"],
                "The proof covers exactly the fields -1 to -7 under its own label and nested type.",
            ),
            (
                "DeviceSetOpen",
                &["FS-77", "M-14"],
                "A device set is signed by the master key and lists each device once, sorted.",
            ),
            (
                "Order",
                &["FS-77", "T-83"],
                "Entries are strictly ascending by device ID.",
            ),
            (
                "Status",
                &["FS-77", "M-14"],
                "A status is 1 or 2; a revocation sequence belongs to a revoked device and is not 0.",
            ),
            (
                "Selection",
                &["FS-76", "FS-77", "M-14"],
                "A root is checked against the newest certificate of each device, which the set names.",
            ),
            (
                "StaleCertificate",
                &["FS-76", "FS-77", "M-14", "T-34"],
                "A stale, missing, tied or shared certificate is `CertChain`.",
            ),
        ],
        groups: vec![
            ("ConfigOpen", config_tests(&seed)),
            ("CertificateOpen", certificate_tests(&seed)),
            ("DeviceSetOpen", device_set_tests(&seed)),
            ("CertificateSelection", selection_tests(&seed)),
        ],
    }
}
