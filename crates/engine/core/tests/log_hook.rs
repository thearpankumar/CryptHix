//! The genome log hook of a commit (format spec 15, FS-85, FS-87): called once, after every
//! shard is written and checked and before the root is put; the root commits to the head it
//! returns.

mod vault;

use std::cell::RefCell;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::WriteError;
use crypthix_core::root::OpenedRoot;
use crypthix_core::write::{Base, CommitFacts, CommitLog, CommitOutcome, MadeObject, Rotation};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{Backend, ByteRange, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, LogEntryId, LogHead, LogSeq, RootSeq};
use crypthix_types::registry::Features;
use crypthix_types::store_key::{StoreKey, StorePrefix};

use vault::{TestVault, noise, put};

const LOG: Features = Features::new(0, 1 << Features::RO_COMPAT_LOG, 0);

/// What the hook saw, and what it answers.
struct Recorder<'a> {
    backend: &'a MemoryBackend,
    next: RefCell<u64>,
    /// The head to answer for each call, if not simply the next sequence number.
    answer: Option<Result<LogHead, WriteError>>,
    seen: RefCell<Vec<Seen>>,
}

struct Seen {
    root_seq: u64,
    objects: Vec<MadeObject>,
    changes: u64,
    rotation: Option<Rotation>,
    shards: usize,
    root_exists: bool,
}

impl<'a> Recorder<'a> {
    fn new(backend: &'a MemoryBackend) -> Self {
        Self {
            backend,
            next: RefCell::new(1),
            answer: None,
            seen: RefCell::new(Vec::new()),
        }
    }
}

fn head(seq: u64) -> LogHead {
    LogHead {
        seq: LogSeq::try_new(seq).expect("non-zero"),
        hash: LogEntryId::try_from_bytes([u8::try_from(seq % 250).expect("small") + 1; 32])
            .expect("non-zero"),
    }
}

fn count(backend: &MemoryBackend, prefix: StorePrefix) -> usize {
    let mut n = 0;
    backend
        .list(prefix, &mut |_| {
            n += 1;
            std::ops::ControlFlow::Continue(())
        })
        .expect("lists");
    n
}

impl CommitLog for Recorder<'_> {
    fn append(&self, facts: &CommitFacts<'_>) -> Result<LogHead, WriteError> {
        self.seen.borrow_mut().push(Seen {
            root_seq: facts.root_seq.get(),
            objects: facts.objects.to_vec(),
            changes: facts.changes,
            rotation: facts.rotation,
            shards: count(self.backend, StorePrefix::Shards),
            root_exists: self
                .backend
                .stat(&StoreKey::Root(facts.root_seq))
                .expect("stats")
                .is_some(),
        });
        if let Some(answer) = &self.answer {
            return *answer;
        }
        let mut next = self.next.borrow_mut();
        let answer = head(*next);
        *next += 1;
        Ok(answer)
    }
}

fn committed(
    outcome: Result<CommitOutcome, WriteError>,
    vault: &TestVault,
    backend: &MemoryBackend,
) -> OpenedRoot {
    let CommitOutcome::Committed(sealed) = outcome.expect("commits") else {
        panic!("a lost race");
    };
    let _ = sealed;
    vault.current(backend).expect("a root")
}

fn first(vault: &TestVault, backend: &MemoryBackend, log: &Recorder<'_>) -> OpenedRoot {
    let data = noise(5000, 1);
    let outcome = vault.commit_logged(
        backend,
        Base::Empty,
        vec![put("a.txt", ObjectClass::Ordinary, &data)],
        LOG,
        Some(log),
    );
    committed(outcome, vault, backend)
}

#[test]
fn the_root_commits_to_the_head_the_log_returns_and_the_log_saw_what_the_commit_made() {
    let (vault, backend) = (TestVault::new(), MemoryBackend::new());
    let log = Recorder::new(&backend);
    let root = first(&vault, &backend, &log);
    assert_eq!(root.log_head(), Some(head(1)));
    let seen = log.seen.borrow();
    assert_eq!(seen.len(), 1, "called once");
    assert_eq!(seen[0].root_seq, 1);
    assert_eq!(seen[0].changes, 1);
    assert_eq!(seen[0].rotation, None);
    assert_eq!(seen[0].objects.len(), 1);
    assert_eq!(seen[0].objects[0].object_version, 1);
    drop(seen);
    // The next commit continues the log and the object's next version is named.
    let data = noise(6000, 2);
    let outcome = vault.commit_logged(
        &backend,
        Base::After(&root),
        vec![
            put("a.txt", ObjectClass::Ordinary, &data),
            put("b.txt", ObjectClass::Ordinary, &data),
        ],
        LOG,
        Some(&log),
    );
    let second = committed(outcome, &vault, &backend);
    assert_eq!(second.log_head(), Some(head(2)));
    let seen = log.seen.borrow();
    assert_eq!(seen[1].root_seq, 2);
    assert_eq!(seen[1].changes, 2);
    let versions: Vec<u64> = seen[1].objects.iter().map(|o| o.object_version).collect();
    assert_eq!(
        versions,
        vec![2, 1],
        "the next version of a.txt, then a new object"
    );
    assert_eq!(seen[1].objects[0].object_id, seen[0].objects[0].object_id);
}

#[test]
fn the_log_is_called_after_every_shard_and_before_the_root_is_put() {
    // FS-87: a crash after the log and before the root leaves a segment no root names, never a
    // root that names a head the store does not hold.
    let (vault, backend) = (TestVault::new(), MemoryBackend::new());
    let log = Recorder::new(&backend);
    let root = first(&vault, &backend, &log);
    let seen = log.seen.borrow();
    assert!(
        !seen[0].root_exists,
        "the root of the commit is not there yet"
    );
    assert!(
        seen[0].shards >= 3,
        "the data pack, the meta pack and the table pack are stored"
    );
    assert_eq!(
        count(&backend, StorePrefix::Shards),
        seen[0].shards,
        "and no shard after"
    );
    drop(seen);
    let _ = root;
}

#[test]
fn a_log_that_fails_leaves_no_root() {
    let (vault, backend) = (TestVault::new(), MemoryBackend::new());
    let mut log = Recorder::new(&backend);
    log.answer = Some(Err(WriteError::Log));
    let data = noise(2000, 1);
    let result = vault.commit_logged(
        &backend,
        Base::Empty,
        vec![put("a.txt", ObjectClass::Ordinary, &data)],
        LOG,
        Some(&log),
    );
    assert_eq!(result.err(), Some(WriteError::Log));
    assert_eq!(
        count(&backend, StorePrefix::Roots),
        0,
        "no root names anything"
    );
}

#[test]
fn a_head_that_is_not_beyond_the_base_roots_is_refused() {
    // FS-85: a head that goes backwards is Rollback, and a commit always appends.
    let (vault, backend) = (TestVault::new(), MemoryBackend::new());
    let log = Recorder::new(&backend);
    let root = first(&vault, &backend, &log);
    let data = noise(2000, 3);
    for bad in [
        head(1),
        LogHead {
            seq: LogSeq::FIRST,
            hash: LogEntryId::try_from_bytes([9; 32]).expect("hash"),
        },
    ] {
        let mut stale = Recorder::new(&backend);
        stale.answer = Some(Ok(bad));
        let result = vault.commit_logged(
            &backend,
            Base::After(&root),
            vec![put("c.txt", ObjectClass::Ordinary, &data)],
            LOG,
            Some(&stale),
        );
        assert_eq!(
            result.err(),
            Some(WriteError::Format(FormatError::Rollback))
        );
        assert_eq!(count(&backend, StorePrefix::Roots), 1);
    }
    // The first commit of a vault names a head of 1 or more, and one of 0 cannot be made.
    let fresh = MemoryBackend::new();
    let mut zero_gap = Recorder::new(&fresh);
    zero_gap.answer = Some(Ok(head(5)));
    let result = vault.commit_logged(
        &fresh,
        Base::Empty,
        vec![put("a.txt", ObjectClass::Ordinary, &data)],
        LOG,
        Some(&zero_gap),
    );
    assert!(
        result.is_ok(),
        "a first root may start from a log that already has entries"
    );
}

#[test]
fn a_config_with_the_log_bit_and_no_log_to_append_to_writes_nothing() {
    // The bit needs a head; a base root without one cannot carry one over.
    let (vault, backend) = (TestVault::new(), MemoryBackend::new());
    let data = noise(2000, 1);
    let result = vault.commit_logged(
        &backend,
        Base::Empty,
        vec![put("a.txt", ObjectClass::Ordinary, &data)],
        LOG,
        None,
    );
    assert_eq!(result.err(), Some(WriteError::Format(FormatError::Schema)));
    assert_eq!(count(&backend, StorePrefix::Roots), 0);
}

#[test]
fn a_vault_without_the_bit_has_no_head_and_calls_no_log() {
    let (vault, backend) = (TestVault::new(), MemoryBackend::new());
    let data = noise(2000, 1);
    let outcome = vault.commit_logged(
        &backend,
        Base::Empty,
        vec![put("a.txt", ObjectClass::Ordinary, &data)],
        Features::EMPTY,
        None,
    );
    let root = committed(outcome, &vault, &backend);
    assert_eq!(root.log_head(), None);
}

#[test]
fn a_rotation_tells_the_log_the_epochs_and_commits_to_the_head() {
    let (mut vault, backend) = (TestVault::new(), MemoryBackend::new());
    let log = Recorder::new(&backend);
    let root = first(&vault, &backend, &log);
    let _ = vault.learn_epoch(3, 6);
    let outcome = vault.rotate_logged(&backend, &root, 3, 6, LOG, Some(&log));
    vault.switch_to(3, 6);
    let rotated = committed(outcome, &vault, &backend);
    assert_eq!(rotated.log_head(), Some(head(2)));
    let seen = log.seen.borrow();
    let two = seen.last().expect("called");
    assert_eq!(
        two.rotation,
        Some(Rotation {
            from: Epoch::try_new(2).expect("e"),
            to: Epoch::try_new(3).expect("e")
        })
    );
    assert_eq!((two.root_seq, two.changes, two.objects.len()), (2, 0, 0));
    let _ = (RootSeq::FIRST, ByteRange::prefix(1), ReadMode::Cached);
}
