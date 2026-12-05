//! The vault on disk, the root source and the helpers of the garbage-collection tests, shared by
//! `tests/gc_vault.rs` and `benches/gc_stale_leaves.rs`.
#![allow(dead_code, reason = "each user takes some of the helpers")]

use std::collections::BTreeSet;

use crypthix_core::manifest::ManifestSigner;
use crypthix_core::read::{TreeRoots, VaultReader, WalkLimits, referenced_shards};
use crypthix_core::root::{
    ActiveEpoch, LastAccepted, OpenedRoot, ParsedRoot, RootInputs, VerifiedConfig,
    VerifiedDeviceSet,
};
use crypthix_core::table::CandidateEntry;
use crypthix_core::write::{Base, Change};
use crypthix_store::{Candidate, GcError, RootSource, VaultDir, WriterLock};
use crypthix_types::backend::{Backend, ByteRange, ReadMode};
use crypthix_types::id::{RootSeq, ShardId};
use crypthix_types::store_key::{StoreKey, StorePrefix};

use crate::common::scratch;
use crate::vault::TestVault;

/// Every root of these tests is issued at this time.
pub(crate) const ISSUED: u64 = 1_700_000_000;
pub(crate) const DAY: u64 = 86_400;
/// Forty days on: every root but the newest is out of retention.
pub(crate) const LATER: u64 = ISSUED + 40 * DAY;

pub(crate) struct Source<'a> {
    pub(crate) vault: &'a TestVault,
    pub(crate) backend: &'a dyn Backend,
    pub(crate) limits: WalkLimits,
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
        let active = ActiveEpoch::from_verified(vault.epoch, crate::vault::hash(12), &vault.kek);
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

    fn pinned(&self, _: RootSeq) -> Result<Vec<RootSeq>, GcError> {
        // The snapshot records live in `crypthix-snapshot`, above this crate; the vault's
        // own source reads them, and its tests cover the real answer.
        Ok(Vec::new())
    }
}

pub(crate) struct Fixture {
    pub(crate) vault: TestVault,
    pub(crate) dir: VaultDir,
    pub(crate) lock: WriterLock,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Self::with_vault(TestVault::new())
    }

    pub(crate) fn with_vault(vault: TestVault) -> Self {
        let dir = VaultDir::create(&scratch("gc-vault").join("v")).expect("creates");
        let lock = dir.lock_writer().expect("locks");
        Self { vault, dir, lock }
    }

    pub(crate) fn backend(&self) -> impl Backend {
        self.dir.backend()
    }

    pub(crate) fn source<'a>(&'a self, backend: &'a dyn Backend) -> Source<'a> {
        Source {
            vault: &self.vault,
            backend,
            limits: WalkLimits::DEFAULT,
        }
    }

    pub(crate) fn commit(
        &self,
        base: Option<&OpenedRoot>,
        changes: Vec<Change<'static>>,
    ) -> OpenedRoot {
        let backend = self.backend();
        let file = crate::vault::committed(
            self.vault
                .commit_to(&backend, base.map_or(Base::Empty, Base::After), changes)
                .expect("commits"),
        );
        self.vault.open_root(&file, &LastAccepted::Nothing)
    }

    pub(crate) fn mark(&self, base: &OpenedRoot, list: &[Candidate]) -> OpenedRoot {
        let backend = self.backend();
        let entries: Vec<CandidateEntry> = list
            .iter()
            .map(|c| CandidateEntry {
                shard_id: c.shard_id,
                marked_at_seq: c.marked_at_seq,
                marked_at_time: c.marked_at_time,
            })
            .collect();
        let file = crate::vault::committed(
            self.vault
                .commit_marked(&backend, Base::After(base), Vec::new(), &entries)
                .expect("marks"),
        );
        self.vault.open_root(&file, &LastAccepted::Nothing)
    }
}

pub(crate) fn stored(backend: &dyn Backend) -> BTreeSet<ShardId> {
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

pub(crate) fn reads_whole(fx: &Fixture, root: &OpenedRoot, name: &str, bytes: &[u8]) {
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
