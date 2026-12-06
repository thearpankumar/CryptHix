//! The rules of garbage collection that decide what is deleted (FS-91, FS-92): retention, what a
//! marking commit lists, and a sweep that deletes only after a walk of every root that could
//! need the shard finished without an error.
#![cfg(target_os = "linux")]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use common::scratch;
use crypthix_store::{
    Candidate, GcError, GcPolicy, Retention, RootSource, VaultDir, WriterLock, plan_mark,
    plan_mark_dropping_list, retained_roots, sweep,
};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{Backend, BackendError, ByteRange, Capabilities, DeleteOutcome};
use crypthix_types::backend::{ListEntry, ObjectMeta, PutMode, PutOutcome, ReadMode};
use crypthix_types::id::{RootSeq, ShardId};
use crypthix_types::store_key::{StoreKey, StorePrefix};

const DAY: u64 = 86_400;
const NOW: u64 = 100 * DAY;

fn seq(n: u64) -> RootSeq {
    RootSeq::try_new(n).expect("non-zero")
}

fn id(n: u8) -> ShardId {
    ShardId::try_from_bytes([n; 32]).expect("non-zero")
}

fn ids(list: &[u8]) -> BTreeSet<ShardId> {
    list.iter().map(|n| id(*n)).collect()
}

fn mark(n: u8, at_seq: u64, at_time: u64) -> Candidate {
    Candidate {
        shard_id: id(n),
        marked_at_seq: at_seq,
        marked_at_time: at_time,
    }
}

#[derive(Default)]
struct Roots {
    issued: BTreeMap<u64, u64>,
    referenced: BTreeMap<u64, BTreeSet<ShardId>>,
    candidates: BTreeMap<u64, Vec<Candidate>>,
    broken: BTreeSet<u64>,
    pins: BTreeMap<u64, Vec<u64>>,
    walked: Mutex<Vec<u64>>,
}

impl Roots {
    fn root(mut self, n: u64, issued: u64, referenced: &[u8]) -> Self {
        self.issued.insert(n, issued);
        self.referenced.insert(n, ids(referenced));
        self
    }
    fn list(mut self, n: u64, list: Vec<Candidate>) -> Self {
        self.candidates.insert(n, list);
        self
    }
    fn pin(mut self, current: u64, pinned: &[u64]) -> Self {
        self.pins.insert(current, pinned.to_vec());
        self
    }
    fn broken(mut self, n: u64) -> Self {
        self.broken.insert(n);
        self
    }
    fn walked(&self) -> Vec<u64> {
        self.walked.lock().expect("lock").clone()
    }
}

impl RootSource for Roots {
    fn issued_at(&self, s: RootSeq) -> Result<u64, GcError> {
        self.issued
            .get(&s.get())
            .copied()
            .ok_or_else(|| GcError::Source("no such root".into()))
    }
    fn referenced(&self, s: RootSeq) -> Result<BTreeSet<ShardId>, GcError> {
        self.walked.lock().expect("lock").push(s.get());
        if self.broken.contains(&s.get()) {
            return Err(GcError::Source("a node does not verify".into()));
        }
        self.referenced
            .get(&s.get())
            .cloned()
            .ok_or_else(|| GcError::Source("no such root".into()))
    }
    fn candidates(&self, s: RootSeq) -> Result<Vec<Candidate>, GcError> {
        Ok(self.candidates.get(&s.get()).cloned().unwrap_or_default())
    }
    fn pinned(&self, s: RootSeq) -> Result<Vec<RootSeq>, GcError> {
        Ok(self
            .pins
            .get(&s.get())
            .map_or_else(Vec::new, |list| list.iter().map(|n| seq(*n)).collect()))
    }
}

fn store(shards: &[u8], roots: &[u64]) -> MemoryBackend {
    let backend = MemoryBackend::new();
    for n in shards {
        let _ = backend
            .put(&StoreKey::Shard(id(*n)), b"shard", PutMode::IfAbsent)
            .expect("puts");
    }
    for n in roots {
        let _ = backend
            .put(&StoreKey::Root(seq(*n)), b"root", PutMode::IfAbsent)
            .expect("puts");
    }
    backend
}

fn lock() -> (VaultDir, WriterLock) {
    let vault = VaultDir::create(&scratch("gc").join("v")).expect("creates");
    let lock = vault.lock_writer().expect("locks");
    (vault, lock)
}

fn shards_of(backend: &MemoryBackend) -> BTreeSet<ShardId> {
    backend
        .files()
        .keys()
        .filter_map(|key| match key {
            StoreKey::Shard(shard) => Some(*shard),
            _ => None,
        })
        .collect()
}

#[test]
fn retention_keeps_the_newest_week_and_sixteen_and_never_past_thirty_days() {
    let r = Retention::DEFAULT;
    let all = |ages_days: &[u64]| -> Vec<(RootSeq, u64)> {
        ages_days
            .iter()
            .enumerate()
            .map(|(i, age)| (seq(i as u64 + 1), NOW - age * DAY))
            .collect()
    };
    let kept = |roots: &[(RootSeq, u64)]| -> Vec<u64> {
        let mut kept: Vec<u64> = retained_roots(roots, NOW, r)
            .iter()
            .map(|s| s.get())
            .collect();
        kept.sort_unstable();
        kept
    };
    // Twenty fresh roots: each is under a week old, so all are kept.
    assert_eq!(kept(&all(&[0; 20])), (1..=20).collect::<Vec<_>>());
    // Twenty roots of ten days: the last sixteen.
    assert_eq!(kept(&all(&[10; 20])), (5..=20).collect::<Vec<_>>());
    // Older than thirty days: only the newest.
    assert_eq!(kept(&all(&[40; 20])), vec![20]);
    // The edges: a week and a fortnight, thirty and thirty-one days.
    assert_eq!(kept(&all(&[7, 7, 7])), vec![1, 2, 3]);
    assert_eq!(kept(&all(&[31, 30, 9])), vec![2, 3]);
    // The newest root is kept whatever its age.
    assert_eq!(kept(&all(&[50])), vec![1]);
    // A week old by one second is kept only if among the last sixteen.
    let mut old: Vec<(RootSeq, u64)> = (1..=17).map(|n| (seq(n), NOW - 7 * DAY - 1)).collect();
    assert_eq!(kept(&old), (2..=17).collect::<Vec<_>>());
    old.reverse();
    assert_eq!(
        kept(&old),
        (2..=17).collect::<Vec<_>>(),
        "order of the input does not matter"
    );
    assert_eq!(retained_roots(&[], NOW, r), Vec::<RootSeq>::new());
}

#[test]
fn a_mark_lists_what_no_retained_root_references_and_takes_referenced_ones_off() {
    let (vault, lock) = lock();
    let backend = store(&[1, 2, 3, 4, 5, 6], &[1, 2, 3]);
    let source = Roots::default()
        .root(1, NOW - 40 * DAY, &[4])
        .root(2, NOW, &[3])
        .root(3, NOW, &[1, 2])
        .list(
            3,
            vec![
                mark(2, 2, NOW - 2 * DAY),
                mark(5, 2, NOW - 2 * DAY),
                mark(9, 2, 0),
            ],
        );
    let plan = plan_mark(
        &backend,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(3),
    )
    .expect("plans");
    assert_eq!(
        plan.list,
        vec![mark(4, 4, NOW), mark(5, 2, NOW - 2 * DAY), mark(6, 4, NOW)],
        "4 and 6 are new, 5 keeps its mark, 2 is referenced and 9 is no longer stored"
    );
    assert_eq!((plan.newly_marked, plan.unmarked, plan.deferred), (2, 1, 0));
    assert_eq!(
        source.walked(),
        vec![2, 3],
        "the root older than the retention is not walked"
    );
}

#[test]
fn a_mark_never_lists_more_than_the_limit_and_defers_the_rest() {
    let (vault, lock) = lock();
    let backend = store(&[1, 2, 3, 4, 5], &[1]);
    let source = Roots::default()
        .root(1, NOW, &[])
        .list(1, vec![mark(5, 1, 7)]);
    let policy = GcPolicy {
        max_candidates: 3,
        ..GcPolicy::DEFAULT
    };
    let plan = plan_mark(&backend, &source, &vault, &lock, policy, NOW, seq(1)).expect("plans");
    assert_eq!(
        plan.list,
        vec![mark(1, 2, NOW), mark(2, 2, NOW), mark(5, 1, 7)]
    );
    assert_eq!(plan.list.len(), 3);
    assert_eq!((plan.newly_marked, plan.deferred), (2, 2));
    // The ones already listed come first, so a full list never loses one to a newcomer.
    assert!(plan.list.iter().any(|c| c.shard_id == id(5)));
    let zero = GcPolicy {
        max_candidates: 0,
        ..GcPolicy::DEFAULT
    };
    let none = plan_mark(&backend, &source, &vault, &lock, zero, NOW, seq(1)).expect("plans");
    assert_eq!(none.list, Vec::<Candidate>::new());
    assert_eq!(none.deferred, 5, "nothing fits, so everything waits");
}

#[test]
fn a_mark_that_cannot_walk_a_retained_root_marks_nothing() {
    let (vault, lock) = lock();
    let backend = store(&[1, 2], &[1, 2]);
    let source = Roots::default()
        .root(1, NOW, &[1])
        .root(2, NOW, &[1])
        .broken(1);
    let plan = plan_mark(
        &backend,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(2),
    );
    assert!(matches!(plan, Err(GcError::Source(_))), "{plan:?}");
}

fn due_fixture() -> (Roots, MemoryBackend) {
    let backend = store(&[1, 2, 3, 4], &[1, 2, 3]);
    let source = Roots::default()
        .root(1, NOW - 3 * DAY, &[1])
        .root(2, NOW - 2 * DAY, &[1, 4])
        .root(3, NOW - DAY, &[1])
        .list(
            3,
            vec![
                mark(2, 2, NOW - 2 * DAY),
                mark(3, 2, NOW - 2 * DAY),
                mark(4, 2, NOW - 2 * DAY),
            ],
        );
    (source, backend)
}

#[test]
fn a_sweep_deletes_what_is_due_and_unreferenced_and_keeps_what_a_root_still_needs() {
    let (vault, lock) = lock();
    let (source, backend) = due_fixture();
    let out = sweep(
        &backend,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(3),
    )
    .expect("sweeps");
    assert_eq!(out.deleted, vec![id(2), id(3)]);
    assert_eq!(
        out.referenced,
        vec![id(4)],
        "root 2 still references 4: kept and off the list"
    );
    assert_eq!(out.remaining, Vec::<Candidate>::new());
    assert_eq!(shards_of(&backend), ids(&[1, 4]));
}

#[test]
fn nothing_is_deleted_before_the_grace_has_passed() {
    let (vault, lock) = lock();
    let backend = store(&[1, 2], &[1]);
    let source = Roots::default()
        .root(1, NOW, &[1])
        .list(1, vec![mark(2, 1, NOW - DAY + 1)]);
    let out = sweep(
        &backend,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(1),
    )
    .expect("sweeps");
    assert_eq!((out.deleted.len(), out.not_due), (0, 1));
    assert_eq!(out.remaining, vec![mark(2, 1, NOW - DAY + 1)]);
    assert_eq!(shards_of(&backend), ids(&[1, 2]));
    assert!(
        source.walked().is_empty(),
        "no walk is made when nothing is due"
    );
    let due = sweep(
        &backend,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW + 1,
        seq(1),
    )
    .expect("sweeps");
    assert_eq!(due.deleted, vec![id(2)], "exactly at the grace it is due");
}

#[test]
fn any_failed_walk_means_nothing_is_deleted() {
    let (vault, lock) = lock();
    for broken in [1u64, 2, 3] {
        let (source, backend) = due_fixture();
        let source = source.broken(broken);
        let out = sweep(
            &backend,
            &source,
            &vault,
            &lock,
            GcPolicy::DEFAULT,
            NOW,
            seq(3),
        );
        assert!(
            matches!(out, Err(GcError::Source(_))),
            "root {broken}: {out:?}"
        );
        assert_eq!(shards_of(&backend), ids(&[1, 2, 3, 4]), "root {broken}");
    }
}

#[test]
fn every_root_since_the_mark_is_walked_even_when_retention_would_drop_it() {
    let (vault, lock) = lock();
    let backend = store(&[1, 2], &[1, 2, 3]);
    // Retention keeps only the newest (every root is old), but root 2 was committed after the
    // mark (at seq 1) and references the candidate.
    let source = Roots::default()
        .root(1, NOW - 60 * DAY, &[1])
        .root(2, NOW - 59 * DAY, &[1, 2])
        .root(3, NOW - 58 * DAY, &[1])
        .list(3, vec![mark(2, 1, NOW - 50 * DAY)]);
    let out = sweep(
        &backend,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(3),
    )
    .expect("sweeps");
    assert_eq!(out.deleted, Vec::<ShardId>::new());
    assert_eq!(out.referenced, vec![id(2)]);
    assert_eq!(
        source.walked(),
        vec![1, 2, 3]
            .into_iter()
            .filter(|n| source.walked().contains(n))
            .collect::<Vec<_>>()
    );
    assert!(
        source.walked().contains(&2),
        "a root since the mark is walked"
    );
    assert_eq!(shards_of(&backend), ids(&[1, 2]));
}

#[test]
fn a_sweep_on_a_stale_root_does_nothing() {
    let (vault, lock) = lock();
    let (source, backend) = due_fixture();
    let _ = backend
        .put(&StoreKey::Root(seq(4)), b"newer", PutMode::IfAbsent)
        .expect("puts");
    let out = sweep(
        &backend,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(3),
    );
    assert_eq!(out, Err(GcError::Stale));
    assert_eq!(shards_of(&backend), ids(&[1, 2, 3, 4]));
}

struct Refusing<'a> {
    inner: &'a MemoryBackend,
    locked: ShardId,
    fail: Option<ShardId>,
}

impl Backend for Refusing<'_> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn get(&self, k: &StoreKey, r: ByteRange, m: ReadMode) -> Result<Vec<u8>, BackendError> {
        self.inner.get(k, r, m)
    }
    fn stat(&self, k: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        self.inner.stat(k)
    }
    fn put(&self, k: &StoreKey, b: &[u8], m: PutMode) -> Result<PutOutcome, BackendError> {
        self.inner.put(k, b, m)
    }
    fn list(
        &self,
        p: StorePrefix,
        v: &mut dyn FnMut(ListEntry) -> std::ops::ControlFlow<()>,
    ) -> Result<(), BackendError> {
        self.inner.list(p, v)
    }
    fn delete(&self, k: &StoreKey) -> Result<DeleteOutcome, BackendError> {
        match k {
            StoreKey::Shard(s) if *s == self.locked => Ok(DeleteOutcome::Locked),
            StoreKey::Shard(s) if Some(*s) == self.fail => Err(BackendError::Unavailable),
            _ => self.inner.delete(k),
        }
    }
}

#[test]
fn a_retention_lock_is_not_an_error_and_a_missing_shard_is_counted() {
    let (vault, lock) = lock();
    let backend = store(&[1, 2, 3], &[1]);
    let source = Roots::default().root(1, NOW, &[1]).list(
        1,
        vec![
            mark(2, 1, NOW - 2 * DAY),
            mark(3, 1, NOW - 2 * DAY),
            mark(9, 1, NOW - 2 * DAY),
        ],
    );
    let refusing = Refusing {
        inner: &backend,
        locked: id(2),
        fail: None,
    };
    let out = sweep(
        &refusing,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(1),
    )
    .expect("sweeps");
    assert_eq!(
        (out.deleted.clone(), out.locked, out.missing),
        (vec![id(3)], 1, 1)
    );
    assert_eq!(
        out.remaining,
        vec![mark(2, 1, NOW - 2 * DAY)],
        "the locked one stays listed"
    );
}

#[test]
fn a_failed_delete_stops_the_sweep_with_the_error() {
    let (vault, lock) = lock();
    let backend = store(&[1, 2, 3], &[1]);
    let source = Roots::default().root(1, NOW, &[1]).list(
        1,
        vec![mark(2, 1, NOW - 2 * DAY), mark(3, 1, NOW - 2 * DAY)],
    );
    let failing = Refusing {
        inner: &backend,
        locked: id(200),
        fail: Some(id(3)),
    };
    let out = sweep(
        &failing,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(1),
    );
    assert_eq!(out, Err(GcError::Backend(BackendError::Unavailable)));
}

/// A source that commits a root while the sweep walks: another writer got in.
struct Racing<'a> {
    inner: Roots,
    backend: &'a MemoryBackend,
}

impl RootSource for Racing<'_> {
    fn issued_at(&self, s: RootSeq) -> Result<u64, GcError> {
        self.inner.issued_at(s)
    }
    fn referenced(&self, s: RootSeq) -> Result<BTreeSet<ShardId>, GcError> {
        let _ = self
            .backend
            .put(&StoreKey::Root(seq(9)), b"newer", PutMode::IfAbsent)
            .expect("puts");
        self.inner.referenced(s)
    }
    fn candidates(&self, s: RootSeq) -> Result<Vec<Candidate>, GcError> {
        self.inner.candidates(s)
    }
    fn pinned(&self, s: RootSeq) -> Result<Vec<RootSeq>, GcError> {
        self.inner.pinned(s)
    }
}

#[test]
fn a_root_that_appears_while_the_walks_run_stops_the_sweep_before_a_delete() {
    let (vault, lock) = lock();
    let (inner, backend) = due_fixture();
    let racing = Racing {
        inner,
        backend: &backend,
    };
    let out = sweep(
        &backend,
        &racing,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(3),
    );
    assert_eq!(out, Err(GcError::Stale));
    assert_eq!(shards_of(&backend), ids(&[1, 2, 3, 4]));
}

#[test]
fn an_old_list_over_the_limit_keeps_the_oldest_marks_and_counts_the_rest_as_deferred() {
    let (vault, lock) = lock();
    let backend = store(&[1, 2, 3, 4, 5], &[1]);
    // Five listed, the limit is three: the marks of the lowest sequences stay (closest to their
    // grace), whatever the shard IDs are, and the two newest wait.
    let list = vec![
        mark(1, 9, 90),
        mark(2, 3, 30),
        mark(3, 7, 70),
        mark(4, 2, 20),
        mark(5, 5, 50),
    ];
    let source = Roots::default().root(1, NOW, &[]).list(1, list);
    let policy = GcPolicy {
        max_candidates: 3,
        ..GcPolicy::DEFAULT
    };
    let plan = plan_mark(&backend, &source, &vault, &lock, policy, NOW, seq(1)).expect("plans");
    assert_eq!(
        plan.list,
        vec![mark(2, 3, 30), mark(4, 2, 20), mark(5, 5, 50)]
    );
    assert_eq!((plan.deferred, plan.newly_marked, plan.unmarked), (2, 0, 0));
}

#[test]
fn a_lock_of_another_vault_is_refused_by_the_mark_and_the_sweep() {
    let (vault, _lock) = lock();
    let (_other_vault, other_lock) = lock();
    assert!(!other_lock.guards(&vault));
    let (source, backend) = due_fixture();
    let policy = GcPolicy::DEFAULT;
    assert_eq!(
        plan_mark(&backend, &source, &vault, &other_lock, policy, NOW, seq(3)).err(),
        Some(GcError::WrongLock)
    );
    assert_eq!(
        sweep(&backend, &source, &vault, &other_lock, policy, NOW, seq(3)).err(),
        Some(GcError::WrongLock)
    );
    assert_eq!(
        shards_of(&backend),
        ids(&[1, 2, 3, 4]),
        "nothing was deleted"
    );
    assert!(source.walked().is_empty(), "and nothing was walked");
    assert!(vault.writer_backend(&other_lock).is_err());
}

#[test]
fn a_signed_sequence_or_date_cannot_take_a_root_out_of_the_sweep_walk() {
    // A signer who writes a high `marked_at_seq` on the candidate and a date from long ago on
    // root 3 would leave root 3 neither marked-since nor retained: every root from the oldest
    // retained one to the newest is walked whatever either says.
    let (vault, lock) = lock();
    let backend = store(&[1, 9], &[1, 2, 3, 4, 5]);
    let source = Roots::default()
        .root(1, NOW - DAY, &[1])
        .root(2, NOW - DAY, &[1])
        .root(3, NOW - 100 * DAY, &[1, 9])
        .root(4, NOW - DAY, &[1])
        .root(5, NOW, &[1])
        .list(5, vec![mark(9, 5, NOW - 2 * DAY)]);
    let out = sweep(
        &backend,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(5),
    )
    .expect("sweeps");
    assert_eq!(out.deleted, Vec::<ShardId>::new());
    assert_eq!(out.referenced, vec![id(9)], "root 3 references it");
    assert!(source.walked().contains(&3));
    assert_eq!(shards_of(&backend), ids(&[1, 9]));
}

#[test]
fn a_clock_that_went_back_deletes_nothing_early() {
    // `now` is older than the newest root: roots count as new and grace has not passed.
    let (vault, lock) = lock();
    let (source, backend) = due_fixture();
    let out = sweep(
        &backend,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW - 10 * DAY,
        seq(3),
    )
    .expect("sweeps");
    assert_eq!((out.deleted.len(), out.not_due), (0, 3));
    assert_eq!(shards_of(&backend), ids(&[1, 2, 3, 4]));
}

#[test]
fn a_root_that_lists_more_than_a_reader_accepts_recovers_by_a_plan_that_drops_the_list() {
    struct TooLong(Roots);
    impl RootSource for TooLong {
        fn issued_at(&self, s: RootSeq) -> Result<u64, GcError> {
            self.0.issued_at(s)
        }
        fn referenced(&self, s: RootSeq) -> Result<BTreeSet<ShardId>, GcError> {
            self.0.referenced(s)
        }
        fn candidates(&self, _: RootSeq) -> Result<Vec<Candidate>, GcError> {
            Err(GcError::Source("the list is over the limit".into()))
        }
        fn pinned(&self, s: RootSeq) -> Result<Vec<RootSeq>, GcError> {
            self.0.pinned(s)
        }
    }
    let (vault, lock) = lock();
    let backend = store(&[1, 2, 3], &[1]);
    let source = TooLong(Roots::default().root(1, NOW, &[1]));
    let policy = GcPolicy::DEFAULT;
    assert!(plan_mark(&backend, &source, &vault, &lock, policy, NOW, seq(1)).is_err());
    let plan = plan_mark_dropping_list(&backend, &source, &vault, &lock, policy, NOW, seq(1))
        .expect("plans");
    assert_eq!(plan.list, vec![mark(2, 2, NOW), mark(3, 2, NOW)]);
    assert_eq!((plan.unmarked, plan.deferred), (0, 0));
    let tight = GcPolicy {
        max_candidates: 1,
        ..policy
    };
    let plan = plan_mark_dropping_list(&backend, &source, &vault, &lock, tight, NOW, seq(1))
        .expect("plans");
    assert_eq!((plan.list.len(), plan.deferred), (1, 1), "within the limit");
}

/// Root 1 is 40 days old, past `max_age`, and only a snapshot of root 3 keeps it (shard 5).
fn pinned_fixture(pinned: &[u64]) -> (Roots, MemoryBackend) {
    let backend = store(&[1, 4, 5], &[1, 2, 3]);
    let source = Roots::default()
        .root(1, NOW - 40 * DAY, &[1, 5])
        .root(2, NOW - 2 * DAY, &[1])
        .root(3, NOW - DAY, &[1])
        .list(
            3,
            vec![mark(5, 2, NOW - 2 * DAY), mark(4, 2, NOW - 2 * DAY)],
        )
        .pin(3, pinned);
    (source, backend)
}

#[test]
fn a_shard_that_only_a_pinned_old_root_needs_is_not_deleted() {
    let (vault, lock) = lock();
    let (source, backend) = pinned_fixture(&[1]);
    let out = sweep(
        &backend,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(3),
    )
    .expect("sweeps");
    assert_eq!(out.referenced, vec![id(5)]);
    assert_eq!(
        shards_of(&backend),
        ids(&[1, 5]),
        "shard 4 is the only one that went"
    );
    // The same fixture with no snapshot: shard 5 goes with the old root.
    let (source, backend) = pinned_fixture(&[]);
    let out = sweep(
        &backend,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(3),
    )
    .expect("sweeps");
    assert_eq!(out.referenced, Vec::<ShardId>::new());
    assert_eq!(shards_of(&backend), ids(&[1]));
}

#[test]
fn the_mark_never_lists_a_shard_a_pinned_root_references() {
    let (vault, lock) = lock();
    let (source, backend) = pinned_fixture(&[1]);
    let plan = plan_mark(
        &backend,
        &source,
        &vault,
        &lock,
        GcPolicy::DEFAULT,
        NOW,
        seq(3),
    )
    .expect("plans");
    assert!(plan.list.iter().all(|c| c.shard_id != id(5)), "{plan:?}");
    assert_eq!(plan.unmarked, 1, "the listed shard 5 was taken off");
}

#[test]
fn a_snapshot_that_names_a_missing_root_stops_the_collector_with_nothing_deleted() {
    let (vault, lock) = lock();
    let (source, backend) = pinned_fixture(&[7]);
    let before = shards_of(&backend);
    assert!(
        sweep(
            &backend,
            &source,
            &vault,
            &lock,
            GcPolicy::DEFAULT,
            NOW,
            seq(3)
        )
        .is_err()
    );
    assert!(
        plan_mark(
            &backend,
            &source,
            &vault,
            &lock,
            GcPolicy::DEFAULT,
            NOW,
            seq(3)
        )
        .is_err()
    );
    assert_eq!(shards_of(&backend), before);
}

#[test]
fn an_old_pinned_root_is_walked_alone_and_the_roots_between_it_and_the_retained_ones_are_not() {
    // Root 1 is pinned by a snapshot; roots 2 to 4 are past `max_age` and unpinned; roots 5 and 6
    // are retained and 5 is where the candidate was marked. A freeze kept for months must not
    // make every sweep walk every root since it (a walk opens every manifest).
    let (vault, lock) = lock();
    let backend = store(&[1, 7, 8], &[1, 2, 3, 4, 5, 6]);
    let source = Roots::default()
        .root(1, NOW - 90 * DAY, &[1, 7])
        .root(2, NOW - 80 * DAY, &[1])
        .root(3, NOW - 70 * DAY, &[1])
        .root(4, NOW - 60 * DAY, &[1])
        .root(5, NOW - 2 * DAY, &[1])
        .root(6, NOW - DAY, &[1])
        .list(
            6,
            vec![mark(7, 5, NOW - 2 * DAY), mark(8, 5, NOW - 2 * DAY)],
        )
        .pin(6, &[1]);
    let policy = GcPolicy {
        retention: Retention {
            min_age: DAY,
            min_count: 1,
            max_age: 30 * DAY,
        },
        ..GcPolicy::DEFAULT
    };
    let out = sweep(&backend, &source, &vault, &lock, policy, NOW, seq(6)).expect("sweeps");
    assert_eq!(out.referenced, vec![id(7)], "the pinned root keeps shard 7");
    assert_eq!(out.deleted, vec![id(8)]);
    let mut walked = source.walked();
    walked.sort_unstable();
    walked.dedup();
    assert_eq!(walked, vec![1, 5, 6], "roots 2 to 4 are in no one's way");
}
