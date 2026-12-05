//! TV-06: key wraps: the keyring, epoch, vault signing key and device key files, and the DEK and
//! pack-key wraps (FS-03, FS-32 to FS-36, FS-50, section 9).
//!
//! Every wrap is sealed with this crate's own reading of CX-AEAD and section 8's key derivation,
//! and every file's CBOR is written by hand, so `crypthix-keys` and `crypthix-crypto` are checked
//! against an independent reading of the spec.

use crypthix_crypto::test_rng::Stream;

use crate::cbor;
use crate::cx;
use crate::keyfiles::{WEAK_KEY, bstr, file, public_key, seal, u32be, u64be, uint};
use crate::labels::full;
use crate::test_case::{Input, TestCase};
use crate::vector_set::VectorSet;

fn seed() -> [u8; 32] {
    *blake3::hash(b"crypthix-vector-gen TV-06").as_bytes()
}

/// A shared set of keys and IDs for one group, drawn from its own stream.
struct Fixture {
    root_key: [u8; 32],
    vault: [u8; 16],
    keyring_key: [u8; 32],
    kek: [u8; 32],
    secret: [u8; 32],
    stream: Stream,
}

impl Fixture {
    fn new(seed: &[u8; 32], label: &str) -> Self {
        let mut stream = Stream::new(seed, label);
        Self {
            root_key: stream.bytes(),
            vault: stream.bytes(),
            keyring_key: stream.bytes(),
            kek: stream.bytes(),
            secret: stream.bytes(),
            stream,
        }
    }
}

fn keyring_wrap_key(root_key: &[u8; 32], vault: &[u8; 16], generation: u32) -> [u8; 32] {
    cx::kdf(
        root_key,
        None,
        full("kdf", "keyring-wrap"),
        &[&vault[..], &u32be(generation)].concat(),
    )
}

fn keyring_file(clear_gen: u32, wrap: &[u8]) -> Vec<u8> {
    file(
        0x03,
        &cbor::map(&[uint(-1, u64::from(clear_gen)), bstr(-2, wrap)]),
    )
}

fn keyring_wrap(f: &mut Fixture, generation: u32, plain: &[u8; 32]) -> Vec<u8> {
    let key = keyring_wrap_key(&f.root_key, &f.vault, generation);
    let aad = cx::aad(full("aad", "keyring"), &[&f.vault, &u32be(generation)]);
    seal(&key, &aad, plain, &mut f.stream)
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn keyring_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut f = Fixture::new(seed, "keyring");
    let keyring_key = f.keyring_key;
    let wrap = keyring_wrap(&mut f, 3, &keyring_key);
    let good = keyring_file(3, &wrap);
    let other_root: [u8; 32] = f.stream.bytes();
    let other_vault: [u8; 16] = f.stream.bytes();
    let mut flipped = good.clone();
    *flipped.last_mut().expect("byte") ^= 1;
    let moved = keyring_file(4, &wrap);
    let zero = keyring_file(3, &keyring_wrap(&mut f, 3, &[0; 32]));
    let zero_gen = keyring_file(0, &keyring_wrap(&mut f, 0, &keyring_key));
    let extra = file(
        0x03,
        &cbor::map(&[uint(-1, 3), bstr(-2, &wrap), (1000, cbor::bstr(&[0xaa]))]),
    );
    let case = |comment,
                flags: &[&'static str],
                expect,
                root: &[u8; 32],
                vault: &[u8; 16],
                file: &[u8]| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("rootKey", Input::bytes(root)),
                ("vaultId", Input::bytes(vault)),
                ("file", Input::bytes(file)),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![("key", Input::bytes(&f.keyring_key))])
        } else {
            test
        }
    };
    vec![
        case(
            "a keyring file",
            &["KeyWrap"],
            "Ok",
            &f.root_key,
            &f.vault,
            &good,
        ),
        case(
            "opened under another root key",
            &["WrapMoved"],
            "Decrypt",
            &other_root,
            &f.vault,
            &good,
        ),
        case(
            "opened for another vault",
            &["WrapMoved"],
            "Decrypt",
            &f.root_key,
            &other_vault,
            &good,
        ),
        case(
            "the generation in the clear changed",
            &["WrapMoved"],
            "Decrypt",
            &f.root_key,
            &f.vault,
            &moved,
        ),
        case(
            "the last byte of the wrap flipped",
            &["WrapMoved"],
            "Decrypt",
            &f.root_key,
            &f.vault,
            &flipped,
        ),
        case(
            "a wrapped key of zeros",
            &["ZeroKey"],
            "ZeroValue",
            &f.root_key,
            &f.vault,
            &zero,
        ),
        case(
            "generation 0",
            &["ZeroKey"],
            "ZeroValue",
            &f.root_key,
            &f.vault,
            &zero_gen,
        ),
        case(
            "an entry the AAD does not cover",
            &["UncoveredKey"],
            "Schema",
            &f.root_key,
            &f.vault,
            &extra,
        ),
    ]
}

pub(crate) fn epoch_aad(vault: &[u8; 16], epoch: u32, generation: u32, created_at: u64) -> Vec<u8> {
    cx::aad(
        full("aad", "epoch"),
        &[vault, &u32be(epoch), &u32be(generation), &u64be(created_at)],
    )
}

pub(crate) fn epoch_file(clear: (u32, u32, u64), wrap: &[u8], extra: Option<i64>) -> Vec<u8> {
    let mut entries = vec![
        uint(-1, u64::from(clear.0)),
        uint(-2, u64::from(clear.1)),
        uint(-3, clear.2),
        bstr(-4, wrap),
    ];
    if let Some(key) = extra {
        entries.push((key, cbor::bstr(&[0xaa])));
    }
    file(0x04, &cbor::map(&entries))
}

fn epoch_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut f = Fixture::new(seed, "epoch");
    let created = 1_700_000_000u64;
    let wrap_for = |f: &mut Fixture, epoch, generation, created_at, plain: &[u8; 32]| {
        let aad = epoch_aad(&f.vault, epoch, generation, created_at);
        let key = f.keyring_key;
        seal(&key, &aad, plain, &mut f.stream)
    };
    let kek = f.kek;
    let wrap = wrap_for(&mut f, 2, 1, created, &kek);
    let good = epoch_file((2, 1, created), &wrap, None);
    let other_vault: [u8; 16] = f.stream.bytes();
    let zero = epoch_file(
        (2, 1, created),
        &wrap_for(&mut f, 2, 1, created, &[0; 32]),
        None,
    );
    let zero_epoch = epoch_file(
        (0, 1, created),
        &wrap_for(&mut f, 0, 1, created, &kek),
        None,
    );
    let case = |comment, flags: &[&'static str], expect, vault: &[u8; 16], file: &[u8]| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("keyringKey", Input::bytes(&f.keyring_key)),
                ("vaultId", Input::bytes(vault)),
                ("file", Input::bytes(file)),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![("key", Input::bytes(&f.kek))])
        } else {
            test
        }
    };
    vec![
        case("an epoch file", &["KeyWrap"], "Ok", &f.vault, &good),
        case(
            "opened for another vault",
            &["WrapMoved"],
            "Decrypt",
            &other_vault,
            &good,
        ),
        case(
            "the epoch in the clear changed",
            &["WrapMoved"],
            "Decrypt",
            &f.vault,
            &epoch_file((3, 1, created), &wrap, None),
        ),
        case(
            "the keyring generation in the clear changed",
            &["WrapMoved"],
            "Decrypt",
            &f.vault,
            &epoch_file((2, 2, created), &wrap, None),
        ),
        case(
            "the creation time in the clear changed",
            &["WrapMoved"],
            "Decrypt",
            &f.vault,
            &epoch_file((2, 1, created + 1), &wrap, None),
        ),
        case(
            "a wrapped KEK of zeros",
            &["ZeroKey"],
            "ZeroValue",
            &f.vault,
            &zero,
        ),
        case("epoch 0", &["ZeroKey"], "ZeroValue", &f.vault, &zero_epoch),
        case(
            "key 1, device_wraps (reserved P4), rides along",
            &["ReservedKey"],
            "Ok",
            &f.vault,
            &epoch_file((2, 1, created), &wrap, Some(1)),
        ),
        case(
            "an unknown entry the AAD does not cover",
            &["UncoveredKey"],
            "Schema",
            &f.vault,
            &epoch_file((2, 1, created), &wrap, Some(1000)),
        ),
    ]
}

fn sign_aad(vault: &[u8; 16], master_pk: &[u8; 32]) -> Vec<u8> {
    cx::aad(full("aad", "vault-sign-key"), &[vault, master_pk])
}

fn sign_file(master_pk: &[u8; 32], wrap: &[u8], extra: bool) -> Vec<u8> {
    let mut entries = vec![bstr(-1, master_pk), bstr(-2, wrap)];
    if extra {
        entries.push((7, cbor::bstr(&[0xaa])));
    }
    file(0x05, &cbor::map(&entries))
}

fn vault_sign_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut f = Fixture::new(seed, "vault signing key");
    let key = cx::kdf(&f.root_key, None, full("kdf", "vault-sign-wrap"), &f.vault);
    let pk = public_key(&f.secret);
    let wrap = seal(&key, &sign_aad(&f.vault, &pk), &f.secret, &mut f.stream);
    let good = sign_file(&pk, &wrap, false);
    let other_vault: [u8; 16] = f.stream.bytes();
    let other_seed: [u8; 32] = f.stream.bytes();
    let other_pk = public_key(&other_seed);
    // A wrap of another seed under the AAD of `pk`: it opens and does not give `pk`.
    let mismatch = sign_file(
        &pk,
        &seal(&key, &sign_aad(&f.vault, &pk), &other_seed, &mut f.stream),
        false,
    );
    let weak = sign_file(
        &WEAK_KEY,
        &seal(
            &key,
            &sign_aad(&f.vault, &WEAK_KEY),
            &f.secret,
            &mut f.stream,
        ),
        false,
    );
    let case = |comment, flags: &[&'static str], expect, vault: &[u8; 16], file: &[u8]| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("rootKey", Input::bytes(&f.root_key)),
                ("vaultId", Input::bytes(vault)),
                ("file", Input::bytes(file)),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![("key", Input::bytes(&f.secret))])
        } else {
            test
        }
    };
    vec![
        case(
            "a vault signing key file",
            &["KeyWrap"],
            "Ok",
            &f.vault,
            &good,
        ),
        case(
            "opened for another vault",
            &["WrapMoved"],
            "Decrypt",
            &other_vault,
            &good,
        ),
        case(
            "the public key in the clear swapped",
            &["WrapMoved"],
            "Decrypt",
            &f.vault,
            &sign_file(&other_pk, &wrap, false),
        ),
        case(
            "a seed that does not give the stated public key",
            &["KeyBinding"],
            "Binding",
            &f.vault,
            &mismatch,
        ),
        case(
            "a public key of small order",
            &["WeakKey"],
            "WeakKey",
            &f.vault,
            &weak,
        ),
        case(
            "an unknown entry the AAD does not cover",
            &["UncoveredKey"],
            "Schema",
            &f.vault,
            &sign_file(&pk, &wrap, true),
        ),
    ]
}

fn log_key_aad(vault: &[u8; 16]) -> Vec<u8> {
    cx::aad(full("aad", "log-key"), &[vault])
}

fn log_key_file(wrap: &[u8], extra: bool) -> Vec<u8> {
    let mut entries = vec![bstr(-1, wrap)];
    if extra {
        entries.push((7, cbor::bstr(&[0xaa])));
    }
    file(0x0E, &cbor::map(&entries))
}

/// The log key file (type 0x0E, format spec 15 and FS-38): `{-1: wrap}` under
/// `K_logkey = KDF(RK, -, kdf/log-key-wrap, vault_id)` with `aad/log-key ‖ fmt ‖ suite ‖ vault_id`.
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn log_key_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut f = Fixture::new(seed, "log key");
    let key = cx::kdf(&f.root_key, None, full("kdf", "log-key-wrap"), &f.vault);
    let wrap = seal(&key, &log_key_aad(&f.vault), &f.secret, &mut f.stream);
    let good = log_key_file(&wrap, false);
    let other_vault: [u8; 16] = f.stream.bytes();
    let other_root: [u8; 32] = f.stream.bytes();
    // The same key under the wrap key of the vault signing key (a key never has two purposes,
    // FS-25), and under the AAD label of a DEK wrap and of the keyring.
    let sign_key = cx::kdf(&f.root_key, None, full("kdf", "vault-sign-wrap"), &f.vault);
    let wrong_key = log_key_file(
        &seal(&sign_key, &log_key_aad(&f.vault), &f.secret, &mut f.stream),
        false,
    );
    let wrong_label = log_key_file(
        &seal(
            &key,
            &cx::aad(full("aad", "keyring"), &[&f.vault, &u32be(1)]),
            &f.secret,
            &mut f.stream,
        ),
        false,
    );
    let zero = log_key_file(
        &seal(&key, &log_key_aad(&f.vault), &[0; 32], &mut f.stream),
        false,
    );
    let mut flipped = good.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    let case = |comment,
                flags: &[&'static str],
                expect,
                root: &[u8; 32],
                vault: &[u8; 16],
                file: &[u8]| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("rootKey", Input::bytes(root)),
                ("vaultId", Input::bytes(vault)),
                ("file", Input::bytes(file)),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![("key", Input::bytes(&f.secret))])
        } else {
            test
        }
    };
    vec![
        case(
            "a log key file",
            &["KeyWrap"],
            "Ok",
            &f.root_key,
            &f.vault,
            &good,
        ),
        case(
            "opened for another vault",
            &["WrapMoved"],
            "Decrypt",
            &f.root_key,
            &other_vault,
            &good,
        ),
        case(
            "opened under another root key",
            &["WrapMoved"],
            "Decrypt",
            &other_root,
            &f.vault,
            &good,
        ),
        case(
            "one bit of the wrap changed",
            &["WrapMoved"],
            "Decrypt",
            &f.root_key,
            &f.vault,
            &flipped,
        ),
        case(
            "wrapped under the key of the vault signing key",
            &["WrongLabel"],
            "Decrypt",
            &f.root_key,
            &f.vault,
            &wrong_key,
        ),
        case(
            "wrapped under the AAD label of the keyring",
            &["WrongLabel"],
            "Decrypt",
            &f.root_key,
            &f.vault,
            &wrong_label,
        ),
        case(
            "a wrapped key of zeros",
            &["ZeroKey"],
            "ZeroValue",
            &f.root_key,
            &f.vault,
            &zero,
        ),
        case(
            "an unknown entry the AAD does not cover",
            &["UncoveredKey"],
            "Schema",
            &f.root_key,
            &f.vault,
            &log_key_file(&wrap, true),
        ),
        case(
            "a keyring file's type",
            &["WrongLabel"],
            "NameMismatch",
            &f.root_key,
            &f.vault,
            &file(0x03, &cbor::map(&[bstr(-1, &wrap)])),
        ),
    ]
}

fn device_aad(vault: &[u8; 16], device: &[u8; 16], kind: u8) -> Vec<u8> {
    cx::aad(full("aad", "device-key"), &[vault, device, &[kind]])
}

fn device_file(
    device: &[u8; 16],
    pk: &[u8; 32],
    protectors: &[(u8, &[u8])],
    extra: bool,
) -> Vec<u8> {
    let list: Vec<Vec<u8>> = protectors
        .iter()
        .map(|(kind, wrap)| cbor::map(&[uint(-1, u64::from(*kind)), bstr(-2, wrap)]))
        .collect();
    let mut entries = vec![bstr(-1, device), bstr(-2, pk), (-3, cbor::array(&list))];
    if extra {
        entries.push((5, cbor::bstr(&[0xaa])));
    }
    file(0x07, &cbor::map(&entries))
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn device_key_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut f = Fixture::new(seed, "device key");
    let device: [u8; 16] = f.stream.bytes();
    let key_for = |device: &[u8; 16], f: &Fixture| {
        cx::kdf(
            &f.root_key,
            None,
            full("kdf", "device-key-wrap"),
            &[&f.vault[..], &device[..]].concat(),
        )
    };
    let key = key_for(&device, &f);
    let pk = public_key(&f.secret);
    let wrap = seal(
        &key,
        &device_aad(&f.vault, &device, 1),
        &f.secret,
        &mut f.stream,
    );
    let good = device_file(&device, &pk, &[(1, &wrap)], false);
    let other_vault: [u8; 16] = f.stream.bytes();
    let other_device: [u8; 16] = f.stream.bytes();
    let other_seed: [u8; 32] = f.stream.bytes();
    let mismatch_wrap = seal(
        &key,
        &device_aad(&f.vault, &device, 1),
        &other_seed,
        &mut f.stream,
    );
    let weak_wrap = seal(
        &key,
        &device_aad(&f.vault, &device, 1),
        &f.secret,
        &mut f.stream,
    );
    let case = |comment, flags: &[&'static str], expect, vault: &[u8; 16], file: &[u8]| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("rootKey", Input::bytes(&f.root_key)),
                ("vaultId", Input::bytes(vault)),
                ("file", Input::bytes(file)),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![
                ("key", Input::bytes(&f.secret)),
                ("deviceId", Input::bytes(&device)),
            ])
        } else {
            test
        }
    };
    vec![
        case("a device key file", &["KeyWrap"], "Ok", &f.vault, &good),
        case(
            "opened for another vault",
            &["WrapMoved"],
            "Decrypt",
            &other_vault,
            &good,
        ),
        case(
            "the device ID in the clear changed",
            &["WrapMoved"],
            "Decrypt",
            &f.vault,
            &device_file(&other_device, &pk, &[(1, &wrap)], false),
        ),
        case(
            "only a TPM protector (reserved P3) is listed",
            &["Protector"],
            "MissingKey",
            &f.vault,
            &device_file(&device, &pk, &[(2, &wrap)], false),
        ),
        case(
            "two protectors of kind 1",
            &["Protector"],
            "Schema",
            &f.vault,
            &device_file(&device, &pk, &[(1, &wrap), (1, &wrap)], false),
        ),
        case(
            "a seed that does not give the stated public key",
            &["KeyBinding"],
            "Binding",
            &f.vault,
            &device_file(&device, &pk, &[(1, &mismatch_wrap)], false),
        ),
        case(
            "a public key of small order",
            &["WeakKey"],
            "WeakKey",
            &f.vault,
            &device_file(&device, &WEAK_KEY, &[(1, &weak_wrap)], false),
        ),
        case(
            "an unknown entry the AAD does not cover",
            &["UncoveredKey"],
            "Schema",
            &f.vault,
            &device_file(&device, &pk, &[(1, &wrap)], true),
        ),
    ]
}

/// Vault, epoch, object, DEK ID and salt a DEK wrap is opened for.
type Args = ([u8; 16], u32, [u8; 16], [u8; 16], [u8; 32]);

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn dek_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut f = Fixture::new(seed, "dek wrap");
    let object: [u8; 16] = f.stream.bytes();
    let dek_id: [u8; 16] = f.stream.bytes();
    let salt: [u8; 32] = f.stream.bytes();
    let epoch = 3u32;
    let wrap_key = |vault: &[u8; 16], epoch: u32, label: &str, kek: &[u8; 32]| {
        cx::kdf(
            kek,
            None,
            full("kdf", label),
            &[&vault[..], &u32be(epoch)].concat(),
        )
    };
    let dek_aad =
        |vault: &[u8; 16], object: &[u8; 16], dek_id: &[u8; 16], salt: &[u8; 32], epoch: u32| {
            cx::aad(
                full("aad", "dek-wrap"),
                &[vault, object, dek_id, salt, &u32be(epoch)],
            )
        };
    let key = wrap_key(&f.vault, epoch, "dek-wrap", &f.kek);
    let wrap = seal(
        &key,
        &dek_aad(&f.vault, &object, &dek_id, &salt, epoch),
        &f.secret,
        &mut f.stream,
    );
    let zero = seal(
        &key,
        &dek_aad(&f.vault, &object, &dek_id, &salt, epoch),
        &[0; 32],
        &mut f.stream,
    );
    // A pack-key wrap of the same epoch, offered as a DEK wrap.
    let pack: [u8; 16] = f.stream.bytes();
    let pack_key = wrap_key(&f.vault, epoch, "pack-key-wrap", &f.kek);
    let pack_aad = cx::aad(
        full("aad", "pack-key-wrap"),
        &[&f.vault, &pack, &u32be(epoch)],
    );
    let pack_wrap = seal(&pack_key, &pack_aad, &f.secret, &mut f.stream);
    let other_vault: [u8; 16] = f.stream.bytes();
    let other_object: [u8; 16] = f.stream.bytes();
    let other_dek: [u8; 16] = f.stream.bytes();
    let other_salt: [u8; 32] = f.stream.bytes();
    let mut flipped = wrap.clone();
    *flipped.last_mut().expect("byte") ^= 1;
    let base: Args = (f.vault, epoch, object, dek_id, salt);
    let case = |comment, flags: &[&'static str], expect, args: Args, wrap: &[u8]| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("kek", Input::bytes(&f.kek)),
                ("vaultId", Input::bytes(&args.0)),
                ("epoch", Input::Int(i64::from(args.1))),
                ("objectId", Input::bytes(&args.2)),
                ("dekId", Input::bytes(&args.3)),
                ("dekSalt", Input::bytes(&args.4)),
                ("wrap", Input::bytes(wrap)),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![("key", Input::bytes(&f.secret))])
        } else {
            test
        }
    };
    vec![
        case("a DEK wrap", &["KeyWrap"], "Ok", base, &wrap),
        case(
            "opened for another object",
            &["WrapMoved"],
            "Decrypt",
            (f.vault, epoch, other_object, dek_id, salt),
            &wrap,
        ),
        case(
            "opened for another DEK ID",
            &["WrapMoved"],
            "Decrypt",
            (f.vault, epoch, object, other_dek, salt),
            &wrap,
        ),
        case(
            "opened with another salt",
            &["WrapMoved"],
            "Decrypt",
            (f.vault, epoch, object, dek_id, other_salt),
            &wrap,
        ),
        case(
            "opened for another epoch",
            &["WrapMoved"],
            "Decrypt",
            (f.vault, epoch + 1, object, dek_id, salt),
            &wrap,
        ),
        case(
            "opened for another vault",
            &["WrapMoved"],
            "Decrypt",
            (other_vault, epoch, object, dek_id, salt),
            &wrap,
        ),
        case(
            "the last byte flipped",
            &["WrapMoved"],
            "Decrypt",
            base,
            &flipped,
        ),
        case(
            "a pack-key wrap offered as a DEK wrap",
            &["WrongLabel"],
            "Decrypt",
            base,
            &pack_wrap,
        ),
        case(
            "a wrapped DEK of zeros",
            &["ZeroKey"],
            "ZeroValue",
            base,
            &zero,
        ),
    ]
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn pack_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut f = Fixture::new(seed, "pack-key wrap");
    let pack: [u8; 16] = f.stream.bytes();
    let epoch = 5u32;
    let wrap_key = |vault: &[u8; 16], epoch: u32, label: &str, kek: &[u8; 32]| {
        cx::kdf(
            kek,
            None,
            full("kdf", label),
            &[&vault[..], &u32be(epoch)].concat(),
        )
    };
    let aad = |vault: &[u8; 16], pack: &[u8; 16], epoch: u32| {
        cx::aad(full("aad", "pack-key-wrap"), &[vault, pack, &u32be(epoch)])
    };
    let key = wrap_key(&f.vault, epoch, "pack-key-wrap", &f.kek);
    let wrap = seal(&key, &aad(&f.vault, &pack, epoch), &f.secret, &mut f.stream);
    let zero = seal(&key, &aad(&f.vault, &pack, epoch), &[0; 32], &mut f.stream);
    // A DEK wrap with the same epoch, offered as a pack-key wrap.
    let object: [u8; 16] = f.stream.bytes();
    let dek_id: [u8; 16] = f.stream.bytes();
    let salt: [u8; 32] = f.stream.bytes();
    let dek_key = wrap_key(&f.vault, epoch, "dek-wrap", &f.kek);
    let dek_aad = cx::aad(
        full("aad", "dek-wrap"),
        &[&f.vault[..], &object, &dek_id, &salt, &u32be(epoch)],
    );
    let dek_wrap = seal(&dek_key, &dek_aad, &f.secret, &mut f.stream);
    let other_pack: [u8; 16] = f.stream.bytes();
    let other_vault: [u8; 16] = f.stream.bytes();
    let case = |comment,
                flags: &[&'static str],
                expect,
                vault: &[u8; 16],
                epoch: u32,
                pack: &[u8; 16],
                wrap: &[u8]| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("kek", Input::bytes(&f.kek)),
                ("vaultId", Input::bytes(vault)),
                ("epoch", Input::Int(i64::from(epoch))),
                ("packId", Input::bytes(pack)),
                ("wrap", Input::bytes(wrap)),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![("key", Input::bytes(&f.secret))])
        } else {
            test
        }
    };
    vec![
        case(
            "a pack-key wrap",
            &["KeyWrap"],
            "Ok",
            &f.vault,
            epoch,
            &pack,
            &wrap,
        ),
        case(
            "opened for another pack",
            &["WrapMoved"],
            "Decrypt",
            &f.vault,
            epoch,
            &other_pack,
            &wrap,
        ),
        case(
            "opened for another epoch",
            &["WrapMoved"],
            "Decrypt",
            &f.vault,
            epoch + 1,
            &pack,
            &wrap,
        ),
        case(
            "opened for another vault",
            &["WrapMoved"],
            "Decrypt",
            &other_vault,
            epoch,
            &pack,
            &wrap,
        ),
        case(
            "a DEK wrap offered as a pack-key wrap",
            &["WrongLabel"],
            "Decrypt",
            &f.vault,
            epoch,
            &pack,
            &dek_wrap,
        ),
        case(
            "a wrapped pack key of zeros",
            &["ZeroKey"],
            "ZeroValue",
            &f.vault,
            epoch,
            &pack,
            &zero,
        ),
    ]
}

pub(crate) fn set() -> VectorSet {
    let seed = seed();
    VectorSet {
        file: "tv-06-key-wraps.json",
        set: "TV-06",
        structure: "key-wrap",
        seed: Some(seed),
        extra: vec![],
        notes: vec![
            (
                "KeyWrap",
                &["FS-32", "FS-33", "FS-36", "FS-37", "FS-50", "M-9"],
                "A wrap opens to its key under the key and AAD of section 9.",
            ),
            (
                "WrapMoved",
                &["FS-50", "M-8", "T-35"],
                "A wrap does not open for another object, DEK, salt, pack, epoch, generation, device or vault, nor with a changed byte.",
            ),
            (
                "WrongLabel",
                &["FS-25", "FS-28", "FS-50", "M-37"],
                "A wrap of one purpose is never opened as another.",
            ),
            (
                "ZeroKey",
                &["FS-03", "FS-04", "T-39"],
                "A wrapped key of zeros, or a counter of 0, is refused.",
            ),
            (
                "UncoveredKey",
                &["FS-20", "FS-40", "T-83"],
                "The AAD of these files covers none of the clear map, so an extra key is refused rather than left unauthenticated (format spec v0.32).",
            ),
            (
                "ReservedKey",
                &["FS-20", "FS-46", "M-38"],
                "The reserved device wraps of an epoch file are signed on their own and ride along.",
            ),
            (
                "KeyBinding",
                &["FS-36", "FS-37", "M-14"],
                "The seed must give the public key the file states.",
            ),
            (
                "WeakKey",
                &["FS-14", "M-37"],
                "A public key of small order is never accepted.",
            ),
            (
                "Protector",
                &["FS-37", "M-14"],
                "A device key file needs exactly one protector of kind 1 in Phase 1.",
            ),
        ],
        groups: vec![
            ("KeyringFile", keyring_tests(&seed)),
            ("EpochFile", epoch_tests(&seed)),
            ("VaultSignFile", vault_sign_tests(&seed)),
            ("DeviceKeyFile", device_key_tests(&seed)),
            ("DekWrap", dek_tests(&seed)),
            ("PackKeyWrap", pack_tests(&seed)),
            ("LogKeyFile", log_key_tests(&seed)),
        ],
    }
}
