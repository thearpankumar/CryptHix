//! TV-09: epoch files as a reader finds them by name, and a retired epoch's file that reappears
//! (FS-33, FS-47, FS-92).

use crypthix_crypto::test_rng::Stream;

use crate::keyfiles::seal;
use crate::test_case::{Input, TestCase};
use crate::tv06::{epoch_aad, epoch_file};
use crate::vector_set::VectorSet;

fn seed() -> [u8; 32] {
    *blake3::hash(b"crypthix-vector-gen TV-09").as_bytes()
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "epoch read");
    let keyring_key: [u8; 32] = stream.bytes();
    let kek: [u8; 32] = stream.bytes();
    let vault: [u8; 16] = stream.bytes();
    let created = 1_700_000_000u64;
    let wrap = {
        let aad = epoch_aad(&vault, 2, 1, created);
        seal(&keyring_key, &aad, &kek, &mut stream)
    };
    let good = epoch_file((2, 1, created), &wrap, None);
    let zero_wrap = {
        let aad = epoch_aad(&vault, 0, 1, created);
        seal(&keyring_key, &aad, &kek, &mut stream)
    };
    let zero_epoch = epoch_file((0, 1, created), &zero_wrap, None);
    // A file whose wrap is garbage: a retired epoch is refused before its wrap is looked at.
    let garbage = epoch_file((2, 1, created), &[0x55; 104], None);
    let case = |comment,
                flags: &[&'static str],
                expect,
                name: i64,
                retired: &[i64],
                held_gen: i64,
                file: &[u8]| {
        let test = TestCase::new(
            comment,
            flags,
            expect,
            vec![
                ("keyringKey", Input::bytes(&keyring_key)),
                ("keyringGen", Input::Int(held_gen)),
                ("vaultId", Input::bytes(&vault)),
                ("name", Input::Int(name)),
                ("retired", Input::Ints(retired.to_vec())),
                ("file", Input::bytes(file)),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![("key", Input::bytes(&kek))])
        } else {
            test
        }
    };
    vec![
        case(
            "epoch 2 under the name epoch-2",
            &["EpochRead"],
            "Ok",
            2,
            &[],
            1,
            &good,
        ),
        case(
            "another epoch is retired",
            &["EpochRead", "Retired"],
            "Ok",
            2,
            &[1, 3],
            1,
            &good,
        ),
        case(
            "the epoch's own state is retired",
            &["Retired"],
            "Retired",
            2,
            &[1, 2],
            1,
            &good,
        ),
        case(
            "retired, and its wrap is garbage: refused before the wrap is opened",
            &["Retired"],
            "Retired",
            2,
            &[2],
            1,
            &garbage,
        ),
        case(
            "the file under the name of another epoch",
            &["NameMismatch"],
            "NameMismatch",
            3,
            &[],
            1,
            &good,
        ),
        case(
            "a name mismatch and a retired epoch: the name is checked first",
            &["NameMismatch", "Retired"],
            "NameMismatch",
            3,
            &[3],
            1,
            &good,
        ),
        case(
            "the keyring generation of the file is not held",
            &["EpochRead"],
            "MissingKey",
            2,
            &[],
            2,
            &good,
        ),
        case(
            "epoch 0 in the file",
            &["ZeroValue"],
            "ZeroValue",
            2,
            &[],
            1,
            &zero_epoch,
        ),
        case(
            "a garbage wrap, not retired",
            &["EpochRead"],
            "Decrypt",
            2,
            &[],
            1,
            &garbage,
        ),
    ]
}

pub(crate) fn set() -> VectorSet {
    let seed = seed();
    VectorSet {
        file: "tv-09-epoch-files.json",
        set: "TV-09",
        structure: "epoch-file",
        seed: Some(seed),
        extra: vec![],
        notes: vec![
            (
                "EpochRead",
                &["FS-33", "FS-92", "M-34"],
                "An epoch file is read as the file epoch-<n>, whose KEK is random and wrapped under the keyring key of its generation.",
            ),
            (
                "Retired",
                &["FS-47", "M-34", "T-79"],
                "A key file of an epoch that the verified root lists as retired is refused before its wrap is opened, so a retired KEK is never recovered.",
            ),
            (
                "NameMismatch",
                &["FS-06", "FS-92", "T-86"],
                "The epoch in the file must equal the epoch in its name.",
            ),
            (
                "ZeroValue",
                &["FS-03", "FS-04", "T-39"],
                "An epoch of 0 is refused.",
            ),
        ],
        groups: vec![("EpochRead", tests(&seed))],
    }
}
