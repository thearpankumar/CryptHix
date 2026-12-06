//! TV-20: store names (FS-92), root retention and the sweep of garbage collection (FS-91).
//!
//! Also the value in a name against the value in the file (FS-92).
//!
//! Not in this set yet: the golden tiny vault (a whole `store/` directory) and the crash
//! vectors; the crash points are exercised by `crates/engine/store/tests` instead.

use std::fmt::Write;

use crate::test_case::{Input, TestCase};
use crate::vector_set::VectorSet;

fn hex_of(byte: u8, len: usize) -> String {
    format!("{byte:02x}").repeat(len)
}

fn name_case(
    comment: &'static str,
    flags: &[&'static str],
    expect: &'static str,
    name: &str,
    kind: &'static str,
) -> TestCase {
    TestCase::new(comment, flags, expect, vec![("name", Input::text(name))])
        .with_extra_output("kind", Input::text(kind))
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn name_tests() -> Vec<TestCase> {
    let ok = ["Names"];
    let bad = ["NameMismatch"];
    let shard = |fan: &str, stem: &str| format!("shards/{fan}/{stem}.chx");
    let lower = hex_of(0xab, 32);
    let upper = lower.to_uppercase();
    vec![
        name_case(
            "a root, 20 digits",
            &ok,
            "Ok",
            "roots/00000000000000000001.chx",
            "root",
        ),
        name_case(
            "a root of 19 digits",
            &bad,
            "NameMismatch",
            "roots/0000000000000000001.chx",
            "",
        ),
        name_case(
            "a root of 21 digits",
            &bad,
            "NameMismatch",
            "roots/000000000000000000001.chx",
            "",
        ),
        name_case(
            "root 0",
            &bad,
            "NameMismatch",
            "roots/00000000000000000000.chx",
            "",
        ),
        name_case(
            "a root without padding",
            &bad,
            "NameMismatch",
            "roots/1.chx",
            "",
        ),
        name_case(
            "a name that fits no pattern is ignored",
            &ok,
            "Ok",
            "roots/notes.txt",
            "ignored",
        ),
        name_case(
            "a root with a letter among the digits is ignored",
            &ok,
            "Ok",
            "roots/0000000000000000000a.chx",
            "ignored",
        ),
        name_case("a config", &ok, "Ok", "configs/1.chx", "config"),
        name_case(
            "a config with a leading zero",
            &bad,
            "NameMismatch",
            "configs/01.chx",
            "",
        ),
        name_case("an epoch file", &ok, "Ok", "keys/epoch-2.chx", "epoch"),
        name_case(
            "an epoch with a leading zero",
            &bad,
            "NameMismatch",
            "keys/epoch-02.chx",
            "",
        ),
        name_case("a keyring", &ok, "Ok", "keys/keyring-1.chx", "keyring"),
        name_case(
            "the vault signing key",
            &ok,
            "Ok",
            "keys/vault-sign.chx",
            "vault-sign",
        ),
        name_case(
            "an unknown key file is ignored",
            &ok,
            "Ok",
            "keys/other.chx",
            "ignored",
        ),
        name_case(
            "a slot in lowercase hex",
            &ok,
            "Ok",
            &format!("keys/slot-{}.chx", hex_of(0x5a, 16)),
            "slot",
        ),
        name_case(
            "a slot in uppercase hex",
            &bad,
            "NameMismatch",
            &format!(
                "keys/slot-{}.chx",
                hex_of(0x5a, 16).to_uppercase().replace("5A", "AA")
            ),
            "",
        ),
        name_case("a device set", &ok, "Ok", "devices/set-3.chx", "device-set"),
        name_case(
            "a device set with a leading zero",
            &bad,
            "NameMismatch",
            "devices/set-03.chx",
            "",
        ),
        name_case(
            "a device certificate",
            &ok,
            "Ok",
            &format!("devices/{}.chx", hex_of(0x01, 16)),
            "certificate",
        ),
        name_case(
            "a shard in lowercase hex",
            &ok,
            "Ok",
            &shard("ab", &lower),
            "shard",
        ),
        name_case(
            "a shard in uppercase hex",
            &bad,
            "NameMismatch",
            &shard("AB", &upper),
            "",
        ),
        name_case(
            "a shard in a folder that is not its first two characters",
            &bad,
            "NameMismatch",
            &shard("cd", &lower),
            "",
        ),
        name_case(
            "a shard in a folder of one character",
            &bad,
            "NameMismatch",
            &shard("a", &lower),
            "",
        ),
        name_case(
            "a shard of zeros",
            &bad,
            "NameMismatch",
            &shard("00", &hex_of(0, 32)),
            "",
        ),
    ]
}

/// The names under `log/` and the log key file (FS-92, format spec 15): a segment is named by the
/// number of its last entry in 20 digits and that entry's hash in lowercase hex.
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn log_name_tests() -> Vec<TestCase> {
    let ok = ["LogName"];
    let hash = hex_of(0xcd, 32);
    let segment = |number: &str, hash: &str| format!("log/{number}-{hash}.chx");
    vec![
        name_case(
            "a segment",
            &ok,
            "Ok",
            &segment("00000000000000000007", &hash),
            "log-segment",
        ),
        name_case(
            "the largest sequence number, 2^64 - 1, in 20 digits",
            &ok,
            "Ok",
            &segment("18446744073709551615", &hash),
            "log-segment",
        ),
        name_case("the log key file", &ok, "Ok", "keys/log-key.chx", "log-key"),
        name_case(
            "a segment of 19 digits",
            &ok,
            "NameMismatch",
            &segment("0000000000000000007", &hash),
            "",
        ),
        name_case(
            "a segment of 21 digits",
            &ok,
            "NameMismatch",
            &segment("000000000000000000007", &hash),
            "",
        ),
        name_case(
            "a segment of sequence number 0",
            &ok,
            "NameMismatch",
            &segment("00000000000000000000", &hash),
            "",
        ),
        name_case(
            "a sequence number above 2^64 - 1",
            &ok,
            "NameMismatch",
            &segment("99999999999999999999", &hash),
            "",
        ),
        name_case(
            "a segment with its hash in uppercase hex",
            &ok,
            "NameMismatch",
            &segment("00000000000000000007", &hex_of(0xcd, 32).to_uppercase()),
            "",
        ),
        name_case(
            "a segment with a hash of 31 bytes",
            &ok,
            "NameMismatch",
            &segment("00000000000000000007", &hex_of(0xcd, 31)),
            "",
        ),
        name_case(
            "a segment with a hash of zeros",
            &ok,
            "NameMismatch",
            &segment("00000000000000000007", &hex_of(0, 32)),
            "",
        ),
        name_case(
            "a segment with no hash is ignored",
            &ok,
            "Ok",
            "log/00000000000000000007.chx",
            "ignored",
        ),
        name_case(
            "a segment with a letter among the digits is ignored",
            &ok,
            "Ok",
            &segment("0000000000000000000a", &hash),
            "ignored",
        ),
        name_case(
            "a name under log/ that fits no pattern is ignored",
            &ok,
            "Ok",
            "log/notes.txt",
            "ignored",
        ),
        name_case(
            "a second log key file name is ignored",
            &ok,
            "Ok",
            "keys/log-key-2.chx",
            "ignored",
        ),
    ]
}

/// The names under `snapshots/` (FS-92, v0.53): a snapshot record is named by its number in 20
/// digits, from 1; a name of that shape that is not canonical is a mismatch, another is ignored.
fn snapshot_name_tests() -> Vec<TestCase> {
    let ok = ["SnapshotName"];
    let name = |number: &str| format!("snapshots/{number}.chx");
    vec![
        name_case(
            "a snapshot",
            &ok,
            "Ok",
            &name("00000000000000000007"),
            "snapshot",
        ),
        name_case(
            "the largest number, 2^64 - 1, in 20 digits",
            &ok,
            "Ok",
            &name("18446744073709551615"),
            "snapshot",
        ),
        name_case(
            "number 1, the first",
            &ok,
            "Ok",
            &name("00000000000000000001"),
            "snapshot",
        ),
        name_case(
            "a snapshot of 19 digits",
            &ok,
            "NameMismatch",
            &name("0000000000000000007"),
            "",
        ),
        name_case(
            "a snapshot of 21 digits",
            &ok,
            "NameMismatch",
            &name("000000000000000000007"),
            "",
        ),
        name_case(
            "a snapshot of number 0",
            &ok,
            "NameMismatch",
            &name("00000000000000000000"),
            "",
        ),
        name_case(
            "a number above 2^64 - 1",
            &ok,
            "NameMismatch",
            &name("99999999999999999999"),
            "",
        ),
        name_case(
            "a snapshot with a hash after the number, the shape of a log segment",
            &ok,
            "Ok",
            &format!("snapshots/00000000000000000007-{}.chx", hex_of(0xcd, 32)),
            "ignored",
        ),
        name_case(
            "a snapshot with a letter among the digits is ignored",
            &ok,
            "Ok",
            &name("0000000000000000000a"),
            "ignored",
        ),
        name_case(
            "a snapshot with another extension is ignored",
            &ok,
            "Ok",
            "snapshots/00000000000000000007.tmp",
            "ignored",
        ),
        name_case(
            "a snapshot in another directory under snapshots/ is ignored",
            &ok,
            "Ok",
            "snapshots/extra/00000000000000000007.chx",
            "ignored",
        ),
        name_case(
            "a snapshot name outside snapshots/ is no snapshot",
            &ok,
            "Ok",
            "keys/00000000000000000007.chx",
            "ignored",
        ),
        name_case(
            "a name under snapshots/ that fits no pattern is ignored",
            &ok,
            "Ok",
            "snapshots/notes.txt",
            "ignored",
        ),
    ]
}

/// A reference reading of FS-91: which of `roots` (seq, `issued_at`) are kept at `now`.
fn kept(roots: &[(u64, u64)], now: u64, min_age: u64, min_count: usize, max_age: u64) -> Vec<u64> {
    let mut order: Vec<(u64, u64)> = roots.to_vec();
    order.sort_by_key(|root| std::cmp::Reverse(root.0));
    let mut out: Vec<u64> = Vec::new();
    for (rank, (seq, issued)) in order.iter().enumerate() {
        let age = now.saturating_sub(*issued);
        let newest = rank == 0;
        if newest || (age <= max_age && (age <= min_age || rank < min_count)) {
            out.push(*seq);
        }
    }
    out.sort_unstable();
    out
}

const DAY: u64 = 86_400;
const NOW: u64 = 100 * DAY;

fn retention_case(comment: &'static str, ages_days: &[u64]) -> TestCase {
    let roots: Vec<(u64, u64)> = ages_days
        .iter()
        .enumerate()
        .map(|(i, days)| (i as u64 + 1, NOW - days * DAY))
        .collect();
    let seqs: Vec<i64> = roots.iter().map(|r| r.0.cast_signed()).collect();
    let issued: Vec<i64> = roots.iter().map(|r| r.1.cast_signed()).collect();
    let keep: Vec<i64> = kept(&roots, NOW, 7 * DAY, 16, 30 * DAY)
        .into_iter()
        .map(u64::cast_signed)
        .collect();
    TestCase::new(
        comment,
        &["Retention"],
        "Ok",
        vec![
            ("now", Input::Int(NOW.cast_signed())),
            ("seqs", Input::Ints(seqs)),
            ("issued", Input::Ints(issued)),
        ],
    )
    .with_extra_output("kept", Input::Ints(keep))
}

fn retention_tests() -> Vec<TestCase> {
    let sixteen_old: Vec<u64> = vec![10; 20];
    vec![
        retention_case("twenty roots under a week old: all kept", &[0; 20]),
        retention_case("twenty roots of ten days: the last sixteen", &sixteen_old),
        retention_case("older than thirty days: only the newest", &[40; 20]),
        retention_case("exactly a week old: kept", &[7, 7, 7]),
        retention_case("thirty days old is kept, thirty-one is not", &[31, 30, 9]),
        retention_case("one root of any age is kept", &[50]),
        retention_case("one root, brand new", &[0]),
        retention_case("seventeen roots a second past a week: the last sixteen", &{
            let mut v = vec![7; 17];
            v[0] = 8;
            v
        }),
        retention_case("a fresh root after old ones", &[45, 44, 43, 0]),
    ]
}

/// The decision of a sweep, by the rules of FS-91, from a plain description.
struct Scenario {
    /// (seq, issued days ago, shards the root references, whether its walk fails)
    roots: Vec<(u64, u64, Vec<u32>, bool)>,
    /// (shard, marked at seq, marked this many days ago)
    candidates: Vec<(u32, u64, u64)>,
    grace_days: u64,
}

impl Scenario {
    fn text(&self) -> (String, String) {
        let roots = self
            .roots
            .iter()
            .map(|(seq, days, shards, broken)| {
                let list: Vec<String> = shards.iter().map(u32::to_string).collect();
                format!(
                    "{seq}@{days}{}={}",
                    if *broken { "!" } else { "" },
                    list.join(",")
                )
            })
            .collect::<Vec<_>>()
            .join(";");
        let candidates = self
            .candidates
            .iter()
            .map(|(shard, seq, days)| format!("{shard}@{seq}@{days}"))
            .collect::<Vec<_>>()
            .join(",");
        (roots, candidates)
    }

    /// (result, deleted, referenced, remaining) by the rules of FS-91.
    fn decide(&self) -> (&'static str, Vec<u32>, Vec<u32>, Vec<u32>) {
        let grace = self.grace_days * DAY;
        let due = |marked_days: u64| marked_days * DAY >= grace;
        let due_marks: Vec<u64> = self
            .candidates
            .iter()
            .filter(|c| due(c.2))
            .map(|c| c.1)
            .collect();
        let all: Vec<u32> = self.candidates.iter().map(|c| c.0).collect();
        let Some(oldest) = due_marks.iter().min().copied() else {
            return ("ok", vec![], vec![], all);
        };
        let issued: Vec<(u64, u64)> = self.roots.iter().map(|r| (r.0, NOW - r.1 * DAY)).collect();
        let mut walk = kept(&issued, NOW, 7 * DAY, 16, 30 * DAY);
        walk.extend(self.roots.iter().map(|r| r.0).filter(|seq| *seq >= oldest));
        walk.sort_unstable();
        walk.dedup();
        let mut referenced: Vec<u32> = Vec::new();
        for root in self.roots.iter().filter(|r| walk.contains(&r.0)) {
            if root.3 {
                return ("refused", vec![], vec![], all);
            }
            referenced.extend(root.2.iter().copied());
        }
        let mut deleted = Vec::new();
        let mut kept_referenced = Vec::new();
        let mut remaining = Vec::new();
        for (shard, _, days) in &self.candidates {
            if !due(*days) {
                remaining.push(*shard);
            } else if referenced.contains(shard) {
                kept_referenced.push(*shard);
            } else {
                deleted.push(*shard);
            }
        }
        ("ok", deleted, kept_referenced, remaining)
    }
}

fn join(list: &[u32]) -> String {
    list.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn sweep_case(comment: &'static str, flags: &[&'static str], scenario: &Scenario) -> TestCase {
    let (roots, candidates) = scenario.text();
    let (result, deleted, referenced, remaining) = scenario.decide();
    TestCase::new(
        comment,
        flags,
        "Ok",
        vec![
            ("roots", Input::text(&roots)),
            ("candidates", Input::text(&candidates)),
            ("graceDays", Input::Int(scenario.grace_days.cast_signed())),
        ],
    )
    .with_outputs(vec![
        ("result", Input::text(result)),
        ("deleted", Input::text(&join(&deleted))),
        ("referenced", Input::text(&join(&referenced))),
        ("remaining", Input::text(&join(&remaining))),
    ])
}

fn sweep_tests() -> Vec<TestCase> {
    let sweep = ["Sweep"];
    let s = |roots: Vec<(u64, u64, Vec<u32>, bool)>, candidates: Vec<(u32, u64, u64)>| Scenario {
        roots,
        candidates,
        grace_days: 1,
    };
    vec![
        sweep_case(
            "a due candidate that no root references is deleted",
            &sweep,
            &s(vec![(2, 0, vec![1], false)], vec![(5, 2, 2)]),
        ),
        sweep_case(
            "a candidate whose grace has not passed stays, whatever the roots say",
            &["Sweep", "Grace"],
            &s(vec![(2, 0, vec![1], false)], vec![(5, 2, 0)]),
        ),
        sweep_case(
            "exactly one day after the mark it is due",
            &["Sweep", "Grace"],
            &s(vec![(2, 0, vec![1], false)], vec![(5, 2, 1)]),
        ),
        sweep_case(
            "a due candidate that the newest root references is kept and unmarked",
            &["Sweep", "Referenced"],
            &s(vec![(2, 0, vec![1, 5], false)], vec![(5, 2, 3)]),
        ),
        sweep_case(
            "a retained older root that references it keeps it",
            &["Sweep", "Referenced"],
            &s(
                vec![(1, 5, vec![5], false), (2, 0, vec![1], false)],
                vec![(5, 2, 3)],
            ),
        ),
        sweep_case(
            "a root older than the retention is not consulted when it was before the mark",
            &["Sweep"],
            &s(
                vec![(1, 60, vec![5], false), (3, 0, vec![1], false)],
                vec![(5, 3, 3)],
            ),
        ),
        sweep_case(
            "a root committed since the mark is consulted even when it is out of the retention",
            &["Sweep", "Since"],
            &s(
                vec![
                    (1, 60, vec![1], false),
                    (2, 59, vec![5], false),
                    (3, 58, vec![1], false),
                ],
                vec![(5, 1, 50)],
            ),
        ),
        sweep_case(
            "a walk that fails stops the sweep with nothing deleted",
            &["Sweep", "Failed"],
            &s(
                vec![(1, 0, vec![1], true), (2, 0, vec![1], false)],
                vec![(5, 2, 3), (6, 2, 3)],
            ),
        ),
        sweep_case(
            "a failed walk of a root that is neither retained nor since the mark does not matter",
            &["Sweep"],
            &s(
                vec![(1, 60, vec![1], true), (3, 0, vec![1], false)],
                vec![(5, 3, 3)],
            ),
        ),
        sweep_case(
            "several candidates: some deleted, some referenced, some waiting",
            &["Sweep", "Referenced", "Grace"],
            &s(
                vec![(4, 0, vec![1, 7], false)],
                vec![(5, 4, 3), (6, 4, 3), (7, 4, 3), (8, 4, 0)],
            ),
        ),
    ]
}

fn name_value_case(
    comment: &'static str,
    flags: &[&'static str],
    expect: &'static str,
    kind: &'static str,
    name: &str,
    args: Vec<(&'static str, Input)>,
    file: &[u8],
) -> TestCase {
    let mut inputs = vec![
        ("kind", Input::text(kind)),
        ("name", Input::text(name)),
        ("file", Input::bytes(file)),
    ];
    inputs.extend(args);
    TestCase::new(comment, flags, expect, inputs)
}

/// A file that opens, read from a name whose number or ID is not the one inside it (FS-92).
fn name_value_tests() -> Vec<TestCase> {
    let files = crate::tv14::named_files();
    let flags = ["NameValue"];
    let mismatch = ["NameMismatch"];
    let (config, vault, seq) = files.config.clone();
    let config_args = || vec![("vaultId", Input::bytes(&vault))];
    let (set, master, set_vault, set_seq) = files.set.clone();
    let set_args = || {
        vec![
            ("masterPk", Input::bytes(&master)),
            ("vaultId", Input::bytes(&set_vault)),
        ]
    };
    let (cert, cert_master, cert_vault, device) = files.certificate.clone();
    let cert_args = || {
        vec![
            ("masterPk", Input::bytes(&cert_master)),
            ("vaultId", Input::bytes(&cert_vault)),
        ]
    };
    let hex = |bytes: &[u8]| {
        bytes.iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
    };
    let mut other_device = device;
    other_device[0] ^= 1;
    vec![
        name_value_case(
            "a config under the name of its own sequence",
            &flags,
            "Ok",
            "config",
            &format!("configs/{seq}.chx"),
            config_args(),
            &config,
        ),
        name_value_case(
            "a config under the name of the next sequence",
            &mismatch,
            "NameMismatch",
            "config",
            &format!("configs/{}.chx", seq + 1),
            config_args(),
            &config,
        ),
        name_value_case(
            "a config under the name of sequence 1",
            &mismatch,
            "NameMismatch",
            "config",
            "configs/1.chx",
            config_args(),
            &config,
        ),
        name_value_case(
            "a device set under the name of its own sequence",
            &flags,
            "Ok",
            "device-set",
            &format!("devices/set-{set_seq}.chx"),
            set_args(),
            &set,
        ),
        name_value_case(
            "a device set under the name of another sequence",
            &mismatch,
            "NameMismatch",
            "device-set",
            &format!("devices/set-{}.chx", set_seq + 1),
            set_args(),
            &set,
        ),
        name_value_case(
            "a certificate under the name of its own device",
            &flags,
            "Ok",
            "certificate",
            &format!("devices/{}.chx", hex(&device)),
            cert_args(),
            &cert,
        ),
        name_value_case(
            "a certificate under the name of another device",
            &mismatch,
            "NameMismatch",
            "certificate",
            &format!("devices/{}.chx", hex(&other_device)),
            cert_args(),
            &cert,
        ),
    ]
}

#[allow(clippy::too_many_lines, reason = "the notes of the set are one table")]
pub(crate) fn set() -> VectorSet {
    VectorSet {
        file: "tv-20-store-and-collection.json",
        set: "TV-20",
        structure: "store",
        seed: None,
        extra: vec![(
            "world",
            "now is day 100; retention 7 days, 16 roots, 30 days; candidates are shard numbers; a root is `seq@days ago=shards`, `!` marks a root whose walk fails",
        )],
        notes: vec![
            (
                "Names",
                &["FS-92", "M-44", "T-90"],
                "A name of a known pattern in canonical form, or one that fits no pattern and is ignored.",
            ),
            (
                "NameMismatch",
                &["FS-92", "FS-06", "T-90"],
                "A name of a known shape that is not canonical: uppercase hex, a leading zero, a root that is not 20 digits, a zero value or a folder that is not the first two characters.",
            ),
            (
                "LogName",
                &["FS-92", "FS-85", "M-63", "T-86"],
                "A log segment is named by its last entry's number (20 digits) and hash (lowercase hex); a name of that shape that is not canonical is a mismatch, another name is ignored.",
            ),
            (
                "SnapshotName",
                &["FS-92", "FS-06", "M-80", "T-130"],
                "A snapshot record is named by its number in 20 digits, from 1; a name of that shape that is not canonical is a mismatch, another name is ignored.",
            ),
            (
                "Golden",
                &["FS-92", "FS-87", "FS-79", "M-44"],
                "A whole store directory that a reader opens end to end: every name canonical and every file the one its name says.",
            ),
            (
                "GoldenFile",
                &[
                    "FS-55", "FS-65", "FS-66", "FS-69", "FS-73", "FS-93", "M-8", "M-45",
                ],
                "The golden vault with a file: a read of it passes every check in the order of FS-93 (index entry, DEK, manifest, signature, Merkle root, each data blob, the plaintext MAC) and gives the plaintext written.",
            ),
            (
                "Layout",
                &["FS-92", "M-44", "T-90"],
                "The names and folders of a vault's store, as the spec's tree shows them.",
            ),
            (
                "Crash",
                &["FS-87", "M-44", "T-90"],
                "A crash between any two steps of a commit leaves the previous root valid, and the new root absent or whole.",
            ),
            (
                "Commit",
                &["FS-87", "FS-88", "M-44", "M-45"],
                "A root put on top of a store, with its shards and key files already there.",
            ),
            (
                "NameValue",
                &["FS-92", "FS-06", "T-90"],
                "A file that opens, under the name that carries its own number or ID.",
            ),
            (
                "Retention",
                &["FS-91", "M-44", "T-22"],
                "At least 7 days and at least the last 16 roots, at most 30 days, the newest always.",
            ),
            (
                "Sweep",
                &["FS-91", "M-44", "T-22"],
                "A candidate is deleted only after the grace, and only if no root that could need it references it by a complete walk.",
            ),
            (
                "Grace",
                &["FS-91", "M-44", "T-22"],
                "A candidate is due once the grace has passed since it was marked.",
            ),
            (
                "Referenced",
                &["FS-91", "M-44", "T-22"],
                "A due candidate that a root references is not deleted and leaves the list.",
            ),
            (
                "Since",
                &["FS-91", "M-44", "T-22"],
                "Every root committed since the mark is walked, whatever the retention says.",
            ),
            (
                "Failed",
                &["FS-91", "M-44", "T-22"],
                "Any walk that fails means nothing is deleted.",
            ),
        ],
        groups: vec![
            ("Names", name_tests()),
            ("NameValue", name_value_tests()),
            ("Vault", crate::tv20_vault::vault_tests()),
            ("Crash", crate::tv20_vault::crash_tests()),
            ("Retention", retention_tests()),
            ("Sweep", sweep_tests()),
            // Last, so that no earlier case changes its number.
            ("VaultFile", crate::tv20_file::file_tests()),
            ("LogNames", log_name_tests()),
            ("SnapshotNames", snapshot_name_tests()),
        ],
    }
}
