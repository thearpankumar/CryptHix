//! Garbage collection of a real vault on disk: the marking commit and the sweep through the
//! complete verified walk of `crypthix-core` (FS-91, FS-92, M-44).
#![cfg(target_os = "linux")]

mod common;
#[path = "../../core/tests/vault/mod.rs"]
mod vault;

use std::collections::BTreeSet;

use common::scratch;
use crypthix_core::blob::ObjectClass;
use crypthix_core::error::WriteError;
use crypthix_core::manifest::ManifestSigner;
use crypthix_core::read::{TreeRoots, VaultReader, WalkLimits, referenced_shards};
use crypthix_core::root::{
    ActiveEpoch, LastAccepted, OpenedRoot, ParsedRoot, RootInputs, VerifiedConfig,
    VerifiedDeviceSet,
};
use crypthix_core::table::CandidateEntry;
use crypthix_core::write::{Base, Change, CommitOutcome, WriterLimits};
use crypthix_store::{
    Candidate, GcError, GcPolicy, Retention, RootSource, VaultDir, WriterLock, plan_mark, sweep,
};
use crypthix_types::backend::{Backend, ByteRange, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{RootSeq, ShardId};
use crypthix_types::store_key::{StoreKey, StorePrefix};
use vault::{TestVault, noise, path, put_owned};

/// Every root of these tests is issued at this time.
const ISSUED: u64 = 1_700_000_000;
const DAY: u64 = 86_400;
/// Forty days on: every root but the newest is out of retention.
const LATER: u64 = ISSUED + 40 * DAY;

struct Source<'a> {
    vault: &'a TestVault,
    backend: &'a dyn Backend,
    limits: WalkLimits,
}

impl Source<'_> {
    fn opened(&self, seq: RootSeq) -> Result<OpenedRoot, GcError> {
        let fail = |what: &str, e: &dyn std::fmt::Debug| GcError::Source(format!("{what}: {e:?}"));
        let file = self
            .backend
            .get(
                &StoreKey::Root(seq),
                ByteRange::prefix(2 << 20),
                ReadMode::Uncached,
            )
            .map_err(|e| fail("read", &e))?;
        let vault = self.vault;
        let config = VerifiedConfig::from_verified(vault.config);
        let set = VerifiedDeviceSet::from_verified(vault.set.clone());
        let active = ActiveEpoch::from_verified(vault.epoch, vault::hash(12), &vault.kek);
        let inputs = RootInputs {
            config: &config,
            device_set: &set,
            certificates: &vault.certificates,
            active_epoch: &active,
        };
        let verified = ParsedRoot::parse(&file, &config)
            .map_err(|e| fail("parse", &e))?
            .verify(&inputs, &LastAccepted::Nothing)
            .map_err(|e| fail("verify", &e))?;
        verified.check_name(seq).map_err(|e| fail("name", &e))?;
        verified.open(&active).map_err(|e| fail("open", &e))
    }
}

impl RootSource for Source<'_> {
    fn issued_at(&self, seq: RootSeq) -> Result<u64, GcError> {
        Ok(self.opened(seq)?.verified().issued_at())
    }

    fn referenced(&self, seq: RootSeq) -> Result<BTreeSet<ShardId>, GcError> {
        let root = self.opened(seq)?;
        let verifying = self.vault.signer.verifying_key();
        let signers = [ManifestSigner::from_verified(
            &verifying,
            self.vault.device_id,
        )];
        referenced_shards(self.backend, &self.vault.ring, &root, &signers, self.limits)
            .map_err(|e| GcError::Source(format!("{e:?}")))
    }

    fn candidates(&self, seq: RootSeq) -> Result<Vec<Candidate>, GcError> {
        let root = self.opened(seq)?;
        let reader = VaultReader::open(
            self.backend,
            &self.vault.ring,
            TreeRoots::from(&root),
            ReadMode::Cached,
            None,
        )
        .map_err(|e| GcError::Source(format!("{e:?}")))?;
        let entries = reader
            .candidate_entries(root.gc_candidates(), 1 << 20)
            .map_err(|e| GcError::Source(format!("{e:?}")))?;
        Ok(entries
            .into_iter()
            .map(|e| Candidate {
                shard_id: e.shard_id,
                marked_at_seq: e.marked_at_seq,
                marked_at_time: e.marked_at_time,
            })
            .collect())
    }
}

struct Fixture {
    vault: TestVault,
    dir: VaultDir,
    lock: WriterLock,
}

impl Fixture {
    fn new() -> Self {
        Self::with_vault(TestVault::new())
    }

    fn with_vault(vault: TestVault) -> Self {
        let dir = VaultDir::create(&scratch("gc-vault").join("v")).expect("creates");
        let lock = dir.lock_writer().expect("locks");
        Self { vault, dir, lock }
    }

    fn backend(&self) -> impl Backend {
        self.dir.backend()
    }

    fn source<'a>(&'a self, backend: &'a dyn Backend) -> Source<'a> {
        Source {
            vault: &self.vault,
            backend,
            limits: WalkLimits::DEFAULT,
        }
    }

    fn commit(&self, base: Option<&OpenedRoot>, changes: Vec<Change<'static>>) -> OpenedRoot {
        let backend = self.backend();
        let file = vault::committed(
            self.vault
                .commit_to(&backend, base.map_or(Base::Empty, Base::After), changes)
                .expect("commits"),
        );
        self.vault.open_root(&file, &LastAccepted::Nothing)
    }

    fn mark(&self, base: &OpenedRoot, list: &[Candidate]) -> OpenedRoot {
        let backend = self.backend();
        let entries: Vec<CandidateEntry> = list
            .iter()
            .map(|c| CandidateEntry {
                shard_id: c.shard_id,
                marked_at_seq: c.marked_at_seq,
                marked_at_time: c.marked_at_time,
            })
            .collect();
        let file = vault::committed(
            self.vault
                .commit_marked(&backend, Base::After(base), Vec::new(), &entries)
                .expect("marks"),
        );
        self.vault.open_root(&file, &LastAccepted::Nothing)
    }
}

fn stored(backend: &dyn Backend) -> BTreeSet<ShardId> {
    let mut shards = BTreeSet::new();
    backend
        .list(StorePrefix::Shards, &mut |entry| {
            if let crypthix_types::backend::ListEntry::File {
                key: StoreKey::Shard(id),
                ..
            } = entry
            {
                shards.insert(id);
            }
            std::ops::ControlFlow::Continue(())
        })
        .expect("lists");
    shards
}

fn reads_whole(fx: &Fixture, root: &OpenedRoot, name: &str, bytes: &[u8]) {
    let backend = fx.backend();
    let reader = VaultReader::open(
        &backend,
        &fx.vault.ring,
        TreeRoots::from(root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    reader.verify_trees().expect("every node reads");
    let read = fx
        .vault
        .read_file(&backend, root, name, ReadMode::Uncached, None)
        .expect("reads");
    assert_eq!(read, bytes);
}

#[test]
fn an_end_to_end_collection_deletes_the_garbage_and_nothing_a_root_needs() {
    let fx = Fixture::new();
    let (a, b) = (noise(700_000, 1), noise(80_000, 2));
    let r1 = fx.commit(None, vec![put_owned("a", ObjectClass::Ordinary, a)]);
    let r2 = fx.commit(
        Some(&r1),
        vec![
            Change::Remove(path("a")),
            put_owned("b", ObjectClass::Ordinary, b.clone()),
        ],
    );
    let backend = fx.backend();
    let source = fx.source(&backend);
    let policy = GcPolicy::DEFAULT;
    // Mark: what root 2 does not reference, which is what only root 1 needed.
    let plan = plan_mark(
        &backend,
        &source,
        &fx.dir,
        &fx.lock,
        policy,
        LATER,
        r2.root_seq(),
    )
    .expect("plans");
    assert!(
        plan.newly_marked > 0,
        "root 1's data pack and nodes are garbage"
    );
    let r3 = fx.mark(&r2, &plan.list);
    let before = stored(&backend);
    assert_eq!(
        source
            .candidates(r3.root_seq())
            .expect("reads the list")
            .len(),
        plan.list.len()
    );
    // The grace has not passed: nothing is deleted.
    let early = sweep(
        &backend,
        &source,
        &fx.dir,
        &fx.lock,
        policy,
        LATER + DAY - 1,
        r3.root_seq(),
    )
    .expect("sweeps");
    assert_eq!((early.deleted.len(), early.not_due), (0, plan.list.len()));
    assert_eq!(
        stored(&backend),
        before,
        "nothing is deleted before the grace"
    );
    // Past it: the garbage goes, and the newest root reads whole.
    let out = sweep(
        &backend,
        &source,
        &fx.dir,
        &fx.lock,
        policy,
        LATER + DAY,
        r3.root_seq(),
    )
    .expect("sweeps");
    assert_eq!(out.deleted.len(), plan.list.len());
    assert_eq!(out.referenced, Vec::<ShardId>::new());
    let after = stored(&backend);
    assert_eq!(after.len(), before.len() - plan.list.len());
    for gone in &out.deleted {
        assert!(!after.contains(gone));
    }
    reads_whole(&fx, &r3, "b", &b);
}

#[test]
fn a_marker_that_lists_live_shards_deletes_none_of_them() {
    // A faulty or hostile marker lists every stored shard. The sweep walks the roots in full
    // and finds the live ones referenced, in nodes below kept references and in files the
    // marking commit never touched.
    let fx = Fixture::new();
    let (a, b) = (noise(400_000, 3), noise(50_000, 4));
    let r1 = fx.commit(
        None,
        vec![
            put_owned("a", ObjectClass::Ordinary, a.clone()),
            put_owned("d/b", ObjectClass::Ordinary, b.clone()),
        ],
    );
    let r2 = fx.commit(
        Some(&r1),
        vec![put_owned("c", ObjectClass::Ordinary, noise(3_000, 5))],
    );
    let backend = fx.backend();
    let every: Vec<Candidate> = stored(&backend)
        .into_iter()
        .map(|shard_id| Candidate {
            shard_id,
            marked_at_seq: 3,
            marked_at_time: ISSUED,
        })
        .collect();
    let r3 = fx.mark(&r2, &every);
    let source = fx.source(&backend);
    let out = sweep(
        &backend,
        &source,
        &fx.dir,
        &fx.lock,
        GcPolicy::DEFAULT,
        LATER,
        r3.root_seq(),
    )
    .expect("sweeps");
    let live = source.referenced(r3.root_seq()).expect("walks");
    assert!(!live.is_empty());
    let listed: BTreeSet<ShardId> = every.iter().map(|c| c.shard_id).collect();
    let live_and_listed: Vec<&ShardId> = live.intersection(&listed).collect();
    assert!(!live_and_listed.is_empty(), "the marker listed live shards");
    for shard in live {
        assert!(
            stored(&backend).contains(&shard),
            "a live shard was deleted"
        );
        assert_eq!(
            out.referenced.contains(&shard),
            listed.contains(&shard),
            "a live listed shard is taken off the list"
        );
    }
    assert!(!out.deleted.is_empty(), "superseded shards still go");
    reads_whole(&fx, &r3, "a", &a);
    reads_whole(&fx, &r3, "d/b", &b);
}

#[test]
fn a_marker_that_lists_every_pack_deletes_no_pack_of_a_retained_roots_stale_leaves() {
    // Root 1 holds many files and root 2 removes all but one, so the location entries and key
    // entries of the removed files stay in leaves that no lookup of the one file reaches (only
    // a full read of the location tree and the key table does). A marker lists every shard;
    // roots 2 and 3 are retained and root 1 is not. Whatever root 2 reads, through any leaf,
    // must survive the sweep.
    let fx = Fixture::with_vault(
        TestVault::new().with_limits(
            WriterLimits::DEFAULT
                .with_meta_pack_class(18)
                .with_data_pack_class(18),
        ),
    );
    let files = 24_000u64;
    let r1 = fx.commit(
        None,
        (0..files)
            .map(|n| put_owned(&format!("f{n:05}"), ObjectClass::Ordinary, noise(200, n)))
            .collect(),
    );
    let kept = noise(200, 0);
    let r2 = fx.commit(
        Some(&r1),
        (1..files)
            .map(|n| Change::Remove(path(&format!("f{n:05}"))))
            .collect(),
    );
    let backend = fx.backend();
    let every: Vec<Candidate> = stored(&backend)
        .into_iter()
        .map(|shard_id| Candidate {
            shard_id,
            marked_at_seq: 3,
            marked_at_time: ISSUED,
        })
        .collect();
    let r3 = fx.mark(&r2, &every);
    let source = fx.source(&backend);
    // Ten days on, the two newest roots are retained and root 1 is not.
    let policy = GcPolicy {
        retention: Retention {
            min_count: 2,
            ..Retention::DEFAULT
        },
        ..GcPolicy::DEFAULT
    };
    let out = sweep(
        &backend,
        &source,
        &fx.dir,
        &fx.lock,
        policy,
        ISSUED + 10 * DAY,
        r3.root_seq(),
    )
    .expect("sweeps");
    assert!(
        !out.deleted.is_empty(),
        "what only root 1 needed is garbage and goes"
    );
    let after = stored(&backend);
    let walked = source.referenced(r2.root_seq()).expect("walks root 2");
    for shard in &walked {
        assert!(
            after.contains(shard),
            "a pack that root 2 references was deleted"
        );
    }
    reads_whole(&fx, &r2, "f00000", &kept);
    reads_whole(&fx, &r3, "f00000", &kept);
}

#[test]
fn a_damaged_vault_deletes_nothing() {
    let fx = Fixture::new();
    let r1 = fx.commit(
        None,
        vec![put_owned("a", ObjectClass::Ordinary, noise(300_000, 6))],
    );
    let r2 = fx.commit(
        Some(&r1),
        vec![put_owned("b", ObjectClass::Ordinary, noise(30_000, 7))],
    );
    let backend = fx.backend();
    let every: Vec<Candidate> = stored(&backend)
        .into_iter()
        .map(|shard_id| Candidate {
            shard_id,
            marked_at_seq: 3,
            marked_at_time: ISSUED,
        })
        .collect();
    let r3 = fx.mark(&r2, &every);
    let before = stored(&backend);
    let victim = *before.iter().next().expect("a shard");
    // One shard of the vault is lost: some walk cannot finish, so the sweep does nothing.
    let source = fx.source(&backend);
    let live = source.referenced(r3.root_seq()).expect("walks");
    let lost = *live.iter().next().expect("a live shard");
    std::fs::remove_file(
        fx.dir
            .path()
            .join("store")
            .join(StoreKey::Shard(lost).to_string()),
    )
    .expect("removes");
    let out = sweep(
        &backend,
        &source,
        &fx.dir,
        &fx.lock,
        GcPolicy::DEFAULT,
        LATER,
        r3.root_seq(),
    );
    assert!(matches!(out, Err(GcError::Source(_))), "{out:?}");
    assert_eq!(stored(&backend).len(), before.len() - 1);
    assert!(stored(&backend).contains(&victim) || victim == lost);
}

fn put_candidates(n: u8) -> Vec<Candidate> {
    (1..=n)
        .map(|k| Candidate {
            shard_id: ShardId::try_from_bytes([k; 32]).expect("non-zero"),
            marked_at_seq: 2,
            marked_at_time: ISSUED,
        })
        .collect()
}

#[test]
fn a_root_that_lists_more_than_a_reader_accepts_is_recovered_by_a_marking_commit() {
    let limit = |entries: u64| {
        let mut limits = WriterLimits::DEFAULT;
        limits.candidate_entries = entries;
        limits
    };
    let (wide, narrow) = (limit(10), limit(5));
    let fx = Fixture {
        vault: TestVault::new().with_limits(wide),
        ..Fixture::new()
    };
    let r1 = fx.commit(
        None,
        vec![put_owned("a", ObjectClass::Ordinary, noise(20_000, 8))],
    );
    // A faulty or hostile device signed a root that lists eight shards.
    let r2 = fx.mark(&r1, &put_candidates(8));
    let backend = fx.backend();
    let narrow_vault = TestVault::new().with_limits(narrow);
    let before = stored(&backend);
    // Every ordinary commit refuses the list, and stores nothing.
    let refused = narrow_vault.commit_to(
        &backend,
        Base::After(&r2),
        vec![put_owned("b", ObjectClass::Ordinary, noise(1_000, 9))],
    );
    assert!(
        matches!(refused, Err(WriteError::Format(FormatError::Limit))),
        "{:?}",
        refused.as_ref().err()
    );
    assert_eq!(
        stored(&backend),
        before,
        "nothing is stored by a refused commit"
    );
    // A marking commit that drops the list recovers, without reading the old one.
    let file = vault::committed(
        narrow_vault
            .commit_marked(&backend, Base::After(&r2), Vec::new(), &[])
            .expect("the recovery commit"),
    );
    let r3 = narrow_vault.open_root(&file, &LastAccepted::Nothing);
    assert!(r3.gc_candidates().is_none_or(|t| t.count == 0));
    let next = narrow_vault
        .commit_to(
            &backend,
            Base::After(&r3),
            vec![put_owned("b", ObjectClass::Ordinary, noise(1_000, 9))],
        )
        .expect("an ordinary commit works again");
    assert!(matches!(next, CommitOutcome::Committed(_)));
    // The writer that made the list never writes one the narrow limit refuses.
    let too_long = narrow_vault.commit_marked(&backend, Base::After(&r3), Vec::new(), &marks(6));
    assert!(matches!(
        too_long,
        Err(WriteError::Format(FormatError::Limit))
    ));
}

fn marks(n: u8) -> Vec<CandidateEntry> {
    put_candidates(n)
        .into_iter()
        .map(|c| CandidateEntry {
            shard_id: c.shard_id,
            marked_at_seq: c.marked_at_seq,
            marked_at_time: c.marked_at_time,
        })
        .collect()
}

#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, set up and crashed")]
fn a_sweep_crashed_at_every_step_leaves_the_vault_whole() {
    use common::sim_fs::{IMAGES, Image, SimFs};
    use crypthix_store::LocalBackend;
    use crypthix_testkit::for_each_case;
    let fx = Fixture::new();
    let (a, b) = (noise(500_000, 11), noise(40_000, 12));
    let backend = LocalBackend::new(SimFs::with_layout());
    let commit = |base: Option<&OpenedRoot>, changes: Vec<Change<'static>>| {
        let file = vault::committed(
            fx.vault
                .commit_to(&backend, base.map_or(Base::Empty, Base::After), changes)
                .expect("commits"),
        );
        fx.vault.open_root(&file, &LastAccepted::Nothing)
    };
    let r1 = commit(None, vec![put_owned("a", ObjectClass::Ordinary, a)]);
    let r2 = commit(
        Some(&r1),
        vec![
            Change::Remove(path("a")),
            put_owned("b", ObjectClass::Ordinary, b.clone()),
        ],
    );
    let plan = plan_mark(
        &backend,
        &source_of(&fx.vault, &backend),
        &fx.dir,
        &fx.lock,
        GcPolicy::DEFAULT,
        LATER,
        r2.root_seq(),
    )
    .expect("plans");
    assert!(plan.newly_marked > 0);
    let entries: Vec<CandidateEntry> = plan
        .list
        .iter()
        .map(|c| CandidateEntry {
            shard_id: c.shard_id,
            marked_at_seq: c.marked_at_seq,
            marked_at_time: c.marked_at_time,
        })
        .collect();
    let file = vault::committed(
        fx.vault
            .commit_marked(&backend, Base::After(&r2), Vec::new(), &entries)
            .expect("marks"),
    );
    let r3 = fx.vault.open_root(&file, &LastAccepted::Nothing);
    let due = LATER + DAY;
    let disk = |crash: Option<u64>| {
        let b = LocalBackend::new(backend.fs().image(Image::Lost));
        if let Some(n) = crash {
            b.fs().crash_after(n);
        }
        b
    };
    let dry = disk(None);
    let out = sweep(
        &dry,
        &source_of(&fx.vault, &dry),
        &fx.dir,
        &fx.lock,
        GcPolicy::DEFAULT,
        due,
        r3.root_seq(),
    )
    .expect("the dry run");
    assert_eq!(out.deleted.len(), plan.list.len());
    let steps = dry.fs().ops();
    for_each_case(steps + 1, |crash| {
        let crashed = disk(Some(crash));
        let _ = sweep(
            &crashed,
            &source_of(&fx.vault, &crashed),
            &fx.dir,
            &fx.lock,
            GcPolicy::DEFAULT,
            due,
            r3.root_seq(),
        );
        for image in IMAGES {
            let restarted = LocalBackend::new(crashed.fs().image(image));
            let root = fx
                .vault
                .current(&restarted)
                .ok_or_else(|| format!("crash {crash}, {image:?}: no root"))?;
            let reader = VaultReader::open(
                &restarted,
                &fx.vault.ring,
                TreeRoots::from(&root),
                ReadMode::Uncached,
                None,
            )
            .map_err(|e| format!("crash {crash}, {image:?}: {e:?}"))?;
            reader
                .verify_trees()
                .map_err(|e| format!("crash {crash}, {image:?}: {e:?}"))?;
            let read = fx
                .vault
                .read_file(&restarted, &root, "b", ReadMode::Uncached, None)
                .map_err(|e| format!("crash {crash}, {image:?}: b: {e:?}"))?;
            if read != b {
                return Err(format!("crash {crash}, {image:?}: b differs"));
            }
            source_of(&fx.vault, &restarted)
                .referenced(root.root_seq())
                .map_err(|e| format!("crash {crash}, {image:?}: the walk: {e}"))?;
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}

fn source_of<'a>(
    vault: &'a TestVault,
    backend: &'a crypthix_store::LocalBackend<common::sim_fs::SimFs>,
) -> Source<'a> {
    Source {
        vault,
        backend,
        limits: WalkLimits::DEFAULT,
    }
}

#[test]
fn a_root_stored_under_another_name_is_not_walked() {
    let fx = Fixture::new();
    let r1 = fx.commit(
        None,
        vec![put_owned("a", ObjectClass::Ordinary, noise(2_000, 3))],
    );
    let backend = fx.backend();
    let file = backend
        .get(
            &StoreKey::Root(r1.root_seq()),
            ByteRange::prefix(2 << 20),
            ReadMode::Uncached,
        )
        .expect("reads");
    let renamed = RootSeq::try_new(5).expect("non-zero");
    let _ = backend
        .put(
            &StoreKey::Root(renamed),
            &file,
            crypthix_types::backend::PutMode::IfAbsent,
        )
        .expect("puts");
    let source = fx.source(&backend);
    assert!(
        matches!(source.referenced(renamed), Err(GcError::Source(text)) if text.contains("NameMismatch")),
        "the file of root 1 under the name of root 5"
    );
    assert!(source.referenced(r1.root_seq()).is_ok());
}
