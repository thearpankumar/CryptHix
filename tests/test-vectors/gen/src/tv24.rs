//! TV-24: the snapshot lock state of a signed root (format spec 14.1 and 20, v0.56, E17): the
//! map under key 6 of the root's sealed part, with its pending changes, holds and tick counter.
//!
//! Written from the spec with this crate's own CBOR writer, never the code of `crypthix-types`.
//! A `SnapshotLock` test is the map's CBOR and what a read answers: `Ok` with the counts it
//! holds, or the first error of the rules in the order of FS-93.

use crate::cbor::{array, bstr, map, map_in_order, uint};
use crate::seed::{Seed, SeedTarget};
use crate::test_case::{Input, TestCase};
use crate::vector_set::VectorSet;

const REF: [u8; 32] = [0x41; 32];

/// The windows `[hourly, daily, weekly]` as an array.
fn windows(h: u64, d: u64, w: u64) -> Vec<u8> {
    array(&[uint(h), uint(d), uint(w)])
}

/// A pending change as its entries say: id, kind, optional target and windows, the request's
/// time and tick, the delay and the presence code.
#[derive(Clone)]
struct Pending {
    id: u64,
    kind: u64,
    target: Option<u64>,
    windows: Option<Vec<u8>>,
    at: u64,
    ticks: u64,
    delay: u64,
    presence: u64,
}

impl Pending {
    fn delete(id: u64, target: u64) -> Self {
        Self {
            id,
            kind: 1,
            target: Some(target),
            windows: None,
            at: 1_700_000_000,
            ticks: 5,
            delay: 604_800,
            presence: 1,
        }
    }

    fn retention(id: u64) -> Self {
        Self {
            kind: 3,
            target: None,
            windows: Some(windows(1, 0, 4)),
            ..Self::delete(id, 0)
        }
    }

    fn entries(&self) -> Vec<(i64, Vec<u8>)> {
        let mut out = vec![
            (-1, uint(self.id)),
            (-2, uint(self.kind)),
            (-5, uint(self.at)),
            (-6, uint(self.ticks)),
            (-7, uint(self.delay)),
            (-8, uint(self.presence)),
        ];
        if let Some(target) = self.target {
            out.push((-3, uint(target)));
        }
        if let Some(w) = &self.windows {
            out.push((-4, w.clone()));
        }
        out
    }

    fn cbor(&self) -> Vec<u8> {
        map(&self.entries())
    }
}

/// A lock: the tick counter, the next number, the encoded pending entries, the encoded holds
/// and the retention in force.
struct Lock {
    ticks: Vec<u8>,
    next: Vec<u8>,
    pending: Vec<Vec<u8>>,
    holds: Vec<Vec<u8>>,
    retention: Option<Vec<u8>>,
    extra: Vec<(i64, Vec<u8>)>,
    drop_key: Option<i64>,
}

impl Lock {
    fn new(next: u64) -> Self {
        Self {
            ticks: uint(5),
            next: uint(next),
            pending: Vec::new(),
            holds: Vec::new(),
            retention: None,
            extra: Vec::new(),
            drop_key: None,
        }
    }

    fn with(mut self, pending: &[Pending]) -> Self {
        self.pending = pending.iter().map(Pending::cbor).collect();
        self
    }

    fn held(mut self, holds: &[(u64, &[u8])]) -> Self {
        self.holds = holds.iter().map(|(s, r)| hold(*s, r)).collect();
        self
    }

    fn entries(&self) -> Vec<(i64, Vec<u8>)> {
        let mut out = vec![
            (-1, self.ticks.clone()),
            (-2, self.next.clone()),
            (-3, array(&self.pending)),
            (-4, array(&self.holds)),
        ];
        if let Some(r) = &self.retention {
            out.push((-5, r.clone()));
        }
        out.extend(self.extra.clone());
        out.retain(|(k, _)| Some(*k) != self.drop_key);
        out
    }

    fn cbor(&self) -> Vec<u8> {
        map(&self.entries())
    }
}

fn hold(seq: u64, reference: &[u8]) -> Vec<u8> {
    array(&[uint(seq), bstr(reference)])
}

fn case(
    comment: &'static str,
    expect: &'static str,
    cbor: Vec<u8>,
    counts: Option<(u64, u64)>,
) -> TestCase {
    let flag = match expect {
        "Ok" => "Valid",
        "Limit" => "Cap",
        "Merkle" => "Order",
        "ZeroValue" => "Zero",
        "Schema" => "Shape",
        _ => "Canonical",
    };
    let mut test = TestCase::new(comment, &[flag], expect, vec![("cbor", Input::Bytes(cbor))]);
    if let Some((pending, holds)) = counts {
        test = test
            .with_extra_output("pending", Input::Int(i64::try_from(pending).unwrap_or(0)))
            .with_extra_output("holds", Input::Int(i64::try_from(holds).unwrap_or(0)));
    }
    test
}

fn many_pending(count: u64) -> Lock {
    let all: Vec<Pending> = (1..=count).map(|id| Pending::delete(id, id)).collect();
    Lock::new(count + 1).with(&all)
}

fn many_holds(count: u64) -> Lock {
    let all: Vec<(u64, &[u8])> = (1..=count).map(|s| (s, &REF[..])).collect();
    Lock::new(1).held(&all)
}

#[allow(clippy::too_many_lines, reason = "one table of vectors")]
fn lock_tests() -> Vec<TestCase> {
    let bad = |edit: &dyn Fn(&mut Pending)| {
        let mut p = Pending::delete(1, 3);
        edit(&mut p);
        Lock::new(2).with(&[p]).cbor()
    };
    let retention_bad = |edit: &dyn Fn(&mut Pending)| {
        let mut p = Pending::retention(1);
        edit(&mut p);
        Lock::new(2).with(&[p]).cbor()
    };
    let mut in_force = Lock::new(1);
    in_force.retention = Some(windows(72, 30, 12));
    let mut zero_force = Lock::new(1);
    zero_force.retention = Some(windows(0, 0, 0));
    let mut critical = Lock::new(1);
    critical.extra = vec![(-9, uint(1))];
    let mut ordinary = Lock::new(1);
    ordinary.extra = vec![(9, uint(1))];
    let mut missing = Lock::new(1);
    missing.drop_key = Some(-2);
    let mut wide = Lock::new(1);
    wide.ticks = vec![0x18, 0x05];
    let mut unsorted = Lock::new(1).entries();
    unsorted.reverse();
    let mut four = Lock::new(1);
    four.retention = Some(array(&[uint(1), uint(2), uint(3), uint(4)]));
    let mut two = Lock::new(1);
    two.retention = Some(array(&[uint(1), uint(2)]));
    let mut text = Lock::new(1);
    text.ticks = bstr(&[5]);
    vec![
        case("an empty lock", "Ok", Lock::new(1).cbor(), Some((0, 0))),
        case(
            "one delete waiting",
            "Ok",
            Lock::new(2).with(&[Pending::delete(1, 3)]).cbor(),
            Some((1, 0)),
        ),
        case(
            "an unpin and a retention change waiting, numbers 4 and 9",
            "Ok",
            Lock::new(10)
                .with(&[
                    Pending {
                        kind: 2,
                        ..Pending::delete(4, 7)
                    },
                    Pending {
                        presence: 2,
                        ..Pending::retention(9)
                    },
                ])
                .cbor(),
            Some((2, 0)),
        ),
        case(
            "two holds, retention in force and a large tick counter",
            "Ok",
            {
                let mut lock = Lock::new(3).held(&[(2, &REF), (9, &REF)]);
                lock.retention = Some(windows(72, 30, 12));
                lock.ticks = uint(u64::MAX);
                lock.cbor()
            },
            Some((0, 2)),
        ),
        case(
            "retention in force alone",
            "Ok",
            in_force.cbor(),
            Some((0, 0)),
        ),
        case(
            "a number below the next, the largest ones",
            "Ok",
            Lock::new(u64::MAX)
                .with(&[Pending::delete(u64::MAX - 1, u64::MAX)])
                .cbor(),
            Some((1, 0)),
        ),
        case(
            "an unknown ordinary key is ignored",
            "Ok",
            ordinary.cbor(),
            Some((0, 0)),
        ),
        case(
            "64 pending changes",
            "Ok",
            many_pending(64).cbor(),
            Some((64, 0)),
        ),
        case("65 pending changes", "Limit", many_pending(65).cbor(), None),
        case("64 holds", "Ok", many_holds(64).cbor(), Some((0, 64))),
        case("65 holds", "Limit", many_holds(65).cbor(), None),
        case(
            "65 pending changes, the first of kind 99: the count first",
            "Limit",
            {
                let mut all: Vec<Pending> = (1..=65).map(|id| Pending::delete(id, id)).collect();
                all[0].kind = 99;
                Lock::new(66).with(&all).cbor()
            },
            None,
        ),
        case(
            "65 holds, the first with a reference of 31 bytes: the count first",
            "Limit",
            {
                let mut all: Vec<Vec<u8>> = (1..=65).map(|s| hold(s, &REF)).collect();
                all[0] = hold(1, &REF[..31]);
                let mut lock = Lock::new(1);
                lock.holds = all;
                lock.cbor()
            },
            None,
        ),
        case(
            "pending numbers that do not increase",
            "Merkle",
            Lock::new(5)
                .with(&[Pending::delete(3, 1), Pending::delete(2, 2)])
                .cbor(),
            None,
        ),
        case(
            "the same pending number twice",
            "Merkle",
            Lock::new(5)
                .with(&[Pending::delete(2, 1), Pending::delete(2, 2)])
                .cbor(),
            None,
        ),
        case(
            "holds that do not increase",
            "Merkle",
            Lock::new(1).held(&[(5, &REF), (3, &REF)]).cbor(),
            None,
        ),
        case(
            "the same snapshot held twice",
            "Merkle",
            Lock::new(1).held(&[(5, &REF), (5, &REF)]).cbor(),
            None,
        ),
        case(
            "a pending number of zero",
            "ZeroValue",
            bad(&|p| p.id = 0),
            None,
        ),
        case("a delay of zero", "ZeroValue", bad(&|p| p.delay = 0), None),
        case(
            "windows that keep nothing in a pending change",
            "ZeroValue",
            retention_bad(&|p| p.windows = Some(windows(0, 0, 0))),
            None,
        ),
        case(
            "retention in force that keeps nothing",
            "ZeroValue",
            zero_force.cbor(),
            None,
        ),
        case(
            "a hold whose reference is all zero",
            "ZeroValue",
            Lock::new(1).held(&[(1, &[0; 32])]).cbor(),
            None,
        ),
        case(
            "a hold of snapshot zero",
            "ZeroValue",
            Lock::new(1).held(&[(0, &REF)]).cbor(),
            None,
        ),
        case(
            "a pending number that is not below the next",
            "Schema",
            Lock::new(3).with(&[Pending::delete(3, 1)]).cbor(),
            None,
        ),
        case("presence code 0", "Schema", bad(&|p| p.presence = 0), None),
        case("presence code 3", "Schema", bad(&|p| p.presence = 3), None),
        case(
            "presence code 256",
            "Schema",
            bad(&|p| p.presence = 256),
            None,
        ),
        case("kind 0", "Schema", bad(&|p| p.kind = 0), None),
        case("kind 4", "Schema", bad(&|p| p.kind = 4), None),
        case(
            "a delete with no target",
            "Schema",
            bad(&|p| p.target = None),
            None,
        ),
        case(
            "a delete with windows",
            "Schema",
            bad(&|p| p.windows = Some(windows(1, 1, 1))),
            None,
        ),
        case(
            "a retention change with no windows",
            "Schema",
            retention_bad(&|p| p.windows = None),
            None,
        ),
        case(
            "a retention change with a target",
            "Schema",
            retention_bad(&|p| p.target = Some(2)),
            None,
        ),
        case(
            "retention windows of two numbers",
            "Schema",
            two.cbor(),
            None,
        ),
        case(
            "retention windows of four numbers",
            "Schema",
            four.cbor(),
            None,
        ),
        case(
            "a hold reference of 31 bytes",
            "Schema",
            Lock::new(1).held(&[(1, &REF[..31])]).cbor(),
            None,
        ),
        case("a missing key -2", "Schema", missing.cbor(), None),
        case(
            "a tick counter that is a byte string",
            "Schema",
            text.cbor(),
            None,
        ),
        case(
            "a tick counter with a longer head than needed",
            "NonCanonical",
            wide.cbor(),
            None,
        ),
        case(
            "keys written in the wrong order",
            "NonCanonical",
            map_in_order(&unsorted),
            None,
        ),
        case(
            "an unknown critical key",
            "UnknownCritical",
            critical.cbor(),
            None,
        ),
        // Two faults at once: the first by the order of the rules decides (FS-93), which is the
        // array order, then the faults of one change in the order the rules list, then the holds.
        case(
            "a number of zero after a number that is lower: zero decides, not the order",
            "ZeroValue",
            Lock::new(5)
                .with(&[Pending::delete(2, 1), Pending::delete(0, 2)])
                .cbor(),
            None,
        ),
        case(
            "a number not below the next and a delay of zero in one change: zero decides",
            "ZeroValue",
            Lock::new(2)
                .with(&[Pending {
                    delay: 0,
                    ..Pending::delete(3, 1)
                }])
                .cbor(),
            None,
        ),
        case(
            "presence 3 in the first change and a delay of zero in the second: the first decides",
            "Schema",
            Lock::new(5)
                .with(&[
                    Pending {
                        presence: 3,
                        ..Pending::delete(1, 1)
                    },
                    Pending {
                        delay: 0,
                        ..Pending::delete(2, 2)
                    },
                ])
                .cbor(),
            None,
        ),
        case(
            "numbers that do not increase and a hold of zeros: the pending changes decide",
            "Merkle",
            Lock::new(5)
                .with(&[Pending::delete(3, 1), Pending::delete(2, 2)])
                .held(&[(1, &[0; 32])])
                .cbor(),
            None,
        ),
        case(
            "presence 3 and a hold of zeros: the pending changes decide",
            "Schema",
            Lock::new(5)
                .with(&[Pending {
                    presence: 3,
                    ..Pending::delete(1, 1)
                }])
                .held(&[(1, &[0; 32])])
                .cbor(),
            None,
        ),
    ]
}

pub(crate) fn set() -> VectorSet {
    VectorSet {
        file: "tv-24-snapshot-lock.json",
        set: "TV-24",
        structure: "snapshot-lock",
        seed: None,
        extra: vec![(
            "limits",
            "at most 64 pending changes and at most 64 holds; the map is the value of key 6 of a root's sealed part",
        )],
        notes: vec![
            (
                "Valid",
                &["FS-93", "M-32", "T-77"],
                "A lock that reads, with the numbers of pending changes and holds it names.",
            ),
            (
                "Cap",
                &["FS-11", "T-77"],
                "64 pending changes and 64 holds read; one more of either is refused from the head of its array.",
            ),
            (
                "Order",
                &["FS-93", "T-77"],
                "Pending numbers and held snapshots are strictly increasing, so a change or a hold is listed once.",
            ),
            (
                "Zero",
                &["FS-03", "FS-04", "T-77"],
                "A number, a delay, a hold's reference or a window set of zero is refused.",
            ),
            (
                "Shape",
                &["FS-08", "FS-09", "FS-93", "T-77"],
                "Kinds 1 and 2 name a snapshot and no windows, kind 3 names windows and no snapshot; presence is 1 (passphrase) or 2 (polkit); the numbers handed out are below the next.",
            ),
            (
                "Canonical",
                &["FS-08", "FS-20", "T-77"],
                "Shortest integer heads, sorted keys, an unknown negative key refused and an unknown positive one ignored.",
            ),
        ],
        groups: vec![("SnapshotLock", lock_tests())],
    }
}

/// The fuzz seeds of the lock parser: the CBOR of every test.
pub(crate) fn seeds() -> Vec<Seed> {
    let set = set();
    set.tests()
        .enumerate()
        .filter_map(|(index, (_, test))| {
            test.inputs.iter().find_map(|(key, input)| match input {
                Input::Bytes(bytes) if *key == "cbor" => Some(Seed {
                    target: SeedTarget::SnapshotLock,
                    name: format!("tv-24-{:04}", index + 1),
                    bytes: bytes.clone(),
                }),
                _ => None,
            })
        })
        .collect()
}
