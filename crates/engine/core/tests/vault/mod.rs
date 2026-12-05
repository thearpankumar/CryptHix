//! A small vault for the end-to-end tests: one device, one epoch, fixed test keys, any backend.
#![allow(dead_code, reason = "each test file uses some of the helpers")]

use std::io::Cursor;

pub(crate) mod tampered;

use crypthix_core::blob::ObjectClass;
use crypthix_core::chunk::GearTable;
use crypthix_core::error::{ReadError, WriteError};
use crypthix_core::index::{EntryKind, IndexEntry, IndexPath};
use crypthix_core::manifest::ManifestSigner;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{
    ActiveEpoch, ConfigFacts, DeviceSetEntry, DeviceSetFacts, DeviceStatus, EpochEntry, EpochState,
    LastAccepted, OpenedRoot, ParsedRoot, RootInputs, VerifiedCertificate, VerifiedConfig,
    VerifiedDeviceSet,
};
use crypthix_core::table::{EpochKeyring, EpochKeys, PackCache};
use crypthix_core::write::{
    Base, Change, CommitOutcome, CommitParams, RootExtras, RotateParams, RotateStats, Writer,
    WriterLimits,
};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::sign::SigningKey;
use crypthix_types::backend::{Backend, ReadMode};
use crypthix_types::id::{DeviceId, DeviceSetSeq, Epoch, KeyringGen, VaultId};
use crypthix_types::registry::{Features, FormatVersion, SuiteId};
use crypthix_types::store_key::StoreKey;

pub(crate) fn hash(n: u8) -> Hash32 {
    Hash32::try_from_bytes([n; 32]).expect("non-zero")
}

/// Bytes that do not compress, the same every run for one `seed`.
pub(crate) fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ seed.wrapping_mul(0xff51_afd7_ed55_8ccd);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_be_bytes()[0]
        })
        .collect()
}

pub(crate) fn path(text: &str) -> IndexPath {
    IndexPath::try_new(text.as_bytes()).expect("valid path")
}

pub(crate) fn put<'a>(text: &str, class: ObjectClass, bytes: &'a [u8]) -> Change<'a> {
    Change::PutFile {
        fs_attrs: None,
        path: path(text),
        class,
        source: Box::new(Cursor::new(bytes)),
    }
}

pub(crate) fn put_owned(text: &str, class: ObjectClass, bytes: Vec<u8>) -> Change<'static> {
    Change::PutFile {
        fs_attrs: None,
        path: path(text),
        class,
        source: Box::new(Cursor::new(bytes)),
    }
}

pub(crate) struct TestVault {
    pub(crate) vault_id: VaultId,
    pub(crate) device_id: DeviceId,
    pub(crate) signer: SigningKey,
    pub(crate) kek: KdfKey,
    pub(crate) epoch: Epoch,
    /// The hash of the active epoch's key file that the root names.
    pub(crate) epoch_hash: Hash32,
    pub(crate) config: ConfigFacts,
    pub(crate) set: DeviceSetFacts,
    pub(crate) certificates: Vec<VerifiedCertificate>,
    pub(crate) ring: EpochKeyring,
    pub(crate) gear: GearTable,
    pub(crate) limits: WriterLimits,
}

impl TestVault {
    /// Makes `epoch` known to the ring with a KEK of `byte`s (the old epochs stay), without
    /// making it active.
    pub(crate) fn learn_epoch(&mut self, epoch: u32, byte: u8) -> KdfKey {
        let epoch = Epoch::try_new(epoch).expect("non-zero");
        let kek = KdfKey::from_bytes([byte; 32]).expect("non-zero");
        self.ring
            .insert(EpochKeys::derive(&kek, self.vault_id, epoch).expect("derives"))
            .expect("inserts");
        kek
    }

    /// Rotates `base` to `epoch` (learned with [`learn_epoch`](Self::learn_epoch), KEK byte
    /// `byte`, key file hash `hash(byte)`). The vault itself stays on its epoch until
    /// [`switch_to`](Self::switch_to).
    pub(crate) fn rotate_to(
        &self,
        backend: &dyn Backend,
        base: &OpenedRoot,
        epoch: u32,
        byte: u8,
    ) -> Result<CommitOutcome, WriteError> {
        self.rotate_with(backend, base, epoch, byte, &[], &[], 1_700_000_100)
    }

    /// [`rotate_to`](Self::rotate_to) with the retirement inputs and the clock.
    #[expect(clippy::too_many_arguments, reason = "a test helper")]
    pub(crate) fn rotate_with(
        &self,
        backend: &dyn Backend,
        base: &OpenedRoot,
        epoch: u32,
        byte: u8,
        replaced_at: &[(Epoch, u64)],
        needed: &[Epoch],
        now: u64,
    ) -> Result<CommitOutcome, WriteError> {
        self.rotate_stats(backend, base, epoch, byte, replaced_at, needed, now)
            .map(|(outcome, _)| outcome)
    }

    /// [`rotate_with`](Self::rotate_with) and what the rotation wrote.
    #[expect(clippy::too_many_arguments, reason = "a test helper")]
    pub(crate) fn rotate_stats(
        &self,
        backend: &dyn Backend,
        base: &OpenedRoot,
        epoch: u32,
        byte: u8,
        replaced_at: &[(Epoch, u64)],
        needed: &[Epoch],
        now: u64,
    ) -> Result<(CommitOutcome, RotateStats), WriteError> {
        let kek = KdfKey::from_bytes([byte; 32]).expect("non-zero");
        self.rotate_keyed(
            backend,
            base,
            &ActiveEpoch::from_verified(Epoch::try_new(epoch).expect("non-zero"), hash(byte), &kek),
            replaced_at,
            needed,
            now,
        )
    }

    /// A rotation to the epoch `active` names, with its real KEK and key file hash.
    pub(crate) fn rotate_keyed(
        &self,
        backend: &dyn Backend,
        base: &OpenedRoot,
        active: &ActiveEpoch<'_>,
        replaced_at: &[(Epoch, u64)],
        needed: &[Epoch],
        now: u64,
    ) -> Result<(CommitOutcome, RotateStats), WriteError> {
        let config = VerifiedConfig::from_verified(self.config);
        let set = VerifiedDeviceSet::from_verified(self.set.clone());
        let commit = CommitParams {
            inputs: RootInputs {
                config: &config,
                device_set: &set,
                certificates: &self.certificates,
                active_epoch: active,
            },
            signer: &self.signer,
            device_id: self.device_id,
            other_signers: &[],
            extras: RootExtras::of(base),
            min_format_version: 0,
            features: Features::EMPTY,
            now,
            log: None,
        };
        let params = RotateParams {
            commit: &commit,
            replaced_at,
            needed,
            policy: crypthix_core::root::RotationPolicy::default(),
        };
        Writer::new(backend, &self.ring, &self.gear, self.limits).rotate_with_stats(base, &params)
    }

    /// A first root over a synthetic vault of `objects` objects (see
    /// `Writer::synthetic_first_root`).
    #[cfg(feature = "vectors")]
    pub(crate) fn synthetic_to(
        &self,
        backend: &dyn Backend,
        objects: u64,
        per_pack: u64,
    ) -> Result<CommitOutcome, WriteError> {
        let config = VerifiedConfig::from_verified(self.config);
        let set = VerifiedDeviceSet::from_verified(self.set.clone());
        let active = ActiveEpoch::from_verified(self.epoch, self.epoch_hash, &self.kek);
        let mut extras = Self::extras();
        extras.epochs[0].file_hash = self.epoch_hash;
        let params = CommitParams {
            inputs: RootInputs {
                config: &config,
                device_set: &set,
                certificates: &self.certificates,
                active_epoch: &active,
            },
            signer: &self.signer,
            device_id: self.device_id,
            other_signers: &[],
            extras,
            min_format_version: 0,
            features: Features::EMPTY,
            now: 1_700_000_000,
            log: None,
        };
        Writer::new(backend, &self.ring, &self.gear, self.limits)
            .synthetic_first_root(&params, objects, per_pack)
    }

    /// Opens a root file whose active epoch is `active`, without changing the vault.
    pub(crate) fn open_root_keyed(&self, file: &[u8], active: &ActiveEpoch<'_>) -> OpenedRoot {
        let config = VerifiedConfig::from_verified(self.config);
        let set = VerifiedDeviceSet::from_verified(self.set.clone());
        let inputs = RootInputs {
            config: &config,
            device_set: &set,
            certificates: &self.certificates,
            active_epoch: active,
        };
        ParsedRoot::parse(file, &config)
            .expect("parses")
            .verify(&inputs, &LastAccepted::Nothing)
            .expect("verifies")
            .open(active)
            .expect("opens")
    }

    /// Opens a root file written under `epoch` (KEK byte `byte`) without changing the vault.
    pub(crate) fn open_root_as(&self, file: &[u8], epoch: u32, byte: u8) -> OpenedRoot {
        let kek = KdfKey::from_bytes([byte; 32]).expect("non-zero");
        let config = VerifiedConfig::from_verified(self.config);
        let set = VerifiedDeviceSet::from_verified(self.set.clone());
        let active =
            ActiveEpoch::from_verified(Epoch::try_new(epoch).expect("non-zero"), hash(byte), &kek);
        let inputs = RootInputs {
            config: &config,
            device_set: &set,
            certificates: &self.certificates,
            active_epoch: &active,
        };
        ParsedRoot::parse(file, &config)
            .expect("parses")
            .verify(&inputs, &LastAccepted::Nothing)
            .expect("verifies")
            .open(&active)
            .expect("opens")
    }

    /// Makes `epoch` (learned, KEK byte `byte`, file hash `hash(byte)`) the vault's active one.
    pub(crate) fn switch_to(&mut self, epoch: u32, byte: u8) {
        self.epoch = Epoch::try_new(epoch).expect("non-zero");
        self.kek = KdfKey::from_bytes([byte; 32]).expect("non-zero");
        self.epoch_hash = hash(byte);
    }

    pub(crate) fn new() -> Self {
        let vault_id = VaultId::try_from_bytes([1; 16]).expect("non-zero");
        let device_id = DeviceId::try_from_bytes([8; 16]).expect("non-zero");
        let signer = SigningKey::from_seed(&[8; 32]).expect("seed");
        let epoch = Epoch::try_new(2).expect("non-zero");
        let kek = || KdfKey::from_bytes([5; 32]).expect("non-zero");
        let mut ring = EpochKeyring::new(vault_id);
        ring.insert(EpochKeys::derive(&kek(), vault_id, epoch).expect("derives"))
            .expect("inserts");
        Self {
            certificates: vec![VerifiedCertificate::from_verified(
                signer.verifying_key(),
                vault_id,
                device_id,
                hash(9),
                0b11,
            )],
            config: ConfigFacts {
                vault_id,
                config_hash: hash(5),
                format_version: FormatVersion::V0,
                min_format_version: 0,
                suite_id: SuiteId::SUITE_0001,
                features: Features::EMPTY,
                min_device_set_seq: DeviceSetSeq::try_new(1).expect("non-zero"),
                min_device_set_hash: hash(0x31),
            },
            set: DeviceSetFacts {
                vault_id,
                seq: DeviceSetSeq::try_new(6).expect("non-zero"),
                hash: hash(7),
                devices: vec![DeviceSetEntry {
                    device_id,
                    cert_hash: hash(9),
                    status: DeviceStatus::Active,
                    revoked_at: None,
                }],
            },
            gear: GearTable::derive(&KdfKey::from_bytes([7; 32]).expect("non-zero"), &vault_id)
                .expect("gear"),
            vault_id,
            device_id,
            signer,
            kek: kek(),
            epoch,
            epoch_hash: hash(12),
            ring,
            limits: WriterLimits::DEFAULT,
        }
    }

    pub(crate) fn with_limits(mut self, limits: WriterLimits) -> Self {
        self.limits = limits;
        self
    }

    pub(crate) fn extras() -> RootExtras {
        let vault = TestVault::new();
        RootExtras {
            epochs: vec![EpochEntry {
                epoch: vault.epoch,
                file_hash: hash(12),
                state: EpochState::Active,
            }],
            keyring_gen: KeyringGen::try_new(1).expect("non-zero"),
            gc_candidates: None,
            device_names: Vec::new(),
            superseded_share_sets: Vec::new(),
            log_head: None,
            snapshot_set: None,
            snapshot_lock: crypthix_types::snapshot_lock::SnapshotLock::default(),
        }
    }

    pub(crate) fn commit_to(
        &self,
        backend: &dyn Backend,
        base: Base<'_>,
        changes: Vec<Change<'_>>,
    ) -> Result<CommitOutcome, WriteError> {
        self.commit_with(backend, base, changes, |_| {})
    }

    /// Like [`commit_to`](Self::commit_to), and the root names a candidate tree of `entries`.
    #[cfg(feature = "vectors")]
    pub(crate) fn commit_marked(
        &self,
        backend: &dyn Backend,
        base: Base<'_>,
        changes: Vec<Change<'_>>,
        entries: &[crypthix_core::table::CandidateEntry],
    ) -> Result<CommitOutcome, WriteError> {
        self.commit_marked_with(backend, base, changes, entries, |_| {})
    }

    /// [`commit_marked`](Self::commit_marked) with the root's extras edited first.
    #[cfg(feature = "vectors")]
    pub(crate) fn commit_marked_with(
        &self,
        backend: &dyn Backend,
        base: Base<'_>,
        changes: Vec<Change<'_>>,
        entries: &[crypthix_core::table::CandidateEntry],
        edit: impl FnOnce(&mut RootExtras),
    ) -> Result<CommitOutcome, WriteError> {
        let (config, set, active) = (
            VerifiedConfig::from_verified(self.config),
            VerifiedDeviceSet::from_verified(self.set.clone()),
            ActiveEpoch::from_verified(self.epoch, self.epoch_hash, &self.kek),
        );
        let mut extras = match base {
            Base::After(root) => RootExtras::of(root),
            Base::Empty => Self::extras(),
        };
        edit(&mut extras);
        let params = CommitParams {
            inputs: RootInputs {
                config: &config,
                device_set: &set,
                certificates: &self.certificates,
                active_epoch: &active,
            },
            signer: &self.signer,
            device_id: self.device_id,
            other_signers: &[],
            extras,
            min_format_version: 0,
            features: Features::EMPTY,
            now: 1_700_000_000,
            log: None,
        };
        Writer::new(backend, &self.ring, &self.gear, self.limits)
            .commit_with_candidates(base, changes, &params, entries)
    }

    /// Like [`commit_to`](Self::commit_to), with the root's extras edited first.
    pub(crate) fn commit_with(
        &self,
        backend: &dyn Backend,
        base: Base<'_>,
        changes: Vec<Change<'_>>,
        edit: impl FnOnce(&mut RootExtras),
    ) -> Result<CommitOutcome, WriteError> {
        let config = VerifiedConfig::from_verified(self.config);
        let set = VerifiedDeviceSet::from_verified(self.set.clone());
        let active = ActiveEpoch::from_verified(self.epoch, self.epoch_hash, &self.kek);
        let mut extras = match base {
            Base::After(root) => RootExtras::of(root),
            Base::Empty => Self::extras(),
        };
        edit(&mut extras);
        let params = CommitParams {
            inputs: RootInputs {
                config: &config,
                device_set: &set,
                certificates: &self.certificates,
                active_epoch: &active,
            },
            signer: &self.signer,
            device_id: self.device_id,
            other_signers: &[],
            extras,
            min_format_version: 0,
            features: Features::EMPTY,
            now: 1_700_000_000,
            log: None,
        };
        Writer::new(backend, &self.ring, &self.gear, self.limits).commit(base, changes, &params)
    }

    /// A commit of a vault whose config sets `features`, with `log` to append to.
    pub(crate) fn commit_logged(
        &self,
        backend: &dyn Backend,
        base: Base<'_>,
        changes: Vec<Change<'_>>,
        features: Features,
        log: Option<&dyn crypthix_core::write::CommitLog>,
    ) -> Result<CommitOutcome, WriteError> {
        let mut config = self.config;
        config.features = features;
        let config = VerifiedConfig::from_verified(config);
        let set = VerifiedDeviceSet::from_verified(self.set.clone());
        let active = ActiveEpoch::from_verified(self.epoch, self.epoch_hash, &self.kek);
        let extras = match base {
            Base::After(root) => RootExtras::of(root),
            Base::Empty => Self::extras(),
        };
        let params = CommitParams {
            inputs: RootInputs {
                config: &config,
                device_set: &set,
                certificates: &self.certificates,
                active_epoch: &active,
            },
            signer: &self.signer,
            device_id: self.device_id,
            other_signers: &[],
            extras,
            min_format_version: 0,
            features,
            now: 1_700_000_000,
            log,
        };
        Writer::new(backend, &self.ring, &self.gear, self.limits).commit(base, changes, &params)
    }

    /// A commit of a vault whose config sets `features` that names `snapshots` as the live
    /// snapshots (`None`: leave the base root's set as it is).
    pub(crate) fn commit_snapshots(
        &self,
        backend: &dyn Backend,
        base: Base<'_>,
        changes: Vec<Change<'_>>,
        features: Features,
        snapshots: Option<&[crypthix_core::table::SnapshotEntry]>,
    ) -> Result<CommitOutcome, WriteError> {
        let mut config = self.config;
        config.features = features;
        let config = VerifiedConfig::from_verified(config);
        let set = VerifiedDeviceSet::from_verified(self.set.clone());
        let active = ActiveEpoch::from_verified(self.epoch, self.epoch_hash, &self.kek);
        let extras = match base {
            Base::After(root) => RootExtras::of(root),
            Base::Empty => Self::extras(),
        };
        let params = CommitParams {
            inputs: RootInputs {
                config: &config,
                device_set: &set,
                certificates: &self.certificates,
                active_epoch: &active,
            },
            signer: &self.signer,
            device_id: self.device_id,
            other_signers: &[],
            extras,
            min_format_version: 0,
            features,
            now: 1_700_000_000,
            log: None,
        };
        let writer = Writer::new(backend, &self.ring, &self.gear, self.limits);
        match snapshots {
            Some(list) => writer.commit_with_snapshots(base, changes, &params, list),
            None => writer.commit(base, changes, &params),
        }
    }

    /// A rotation of a vault whose config sets `features`, with `log` to append to.
    pub(crate) fn rotate_logged(
        &self,
        backend: &dyn Backend,
        base: &OpenedRoot,
        epoch: u32,
        byte: u8,
        features: Features,
        log: Option<&dyn crypthix_core::write::CommitLog>,
    ) -> Result<CommitOutcome, WriteError> {
        let kek = KdfKey::from_bytes([byte; 32]).expect("non-zero");
        let active =
            ActiveEpoch::from_verified(Epoch::try_new(epoch).expect("non-zero"), hash(byte), &kek);
        let mut config = self.config;
        config.features = features;
        let config = VerifiedConfig::from_verified(config);
        let set = VerifiedDeviceSet::from_verified(self.set.clone());
        let commit = CommitParams {
            inputs: RootInputs {
                config: &config,
                device_set: &set,
                certificates: &self.certificates,
                active_epoch: &active,
            },
            signer: &self.signer,
            device_id: self.device_id,
            other_signers: &[],
            extras: RootExtras::of(base),
            min_format_version: 0,
            features,
            now: 1_700_000_100,
            log,
        };
        let params = RotateParams {
            commit: &commit,
            replaced_at: &[],
            needed: &[],
            policy: crypthix_core::root::RotationPolicy::default(),
        };
        Writer::new(backend, &self.ring, &self.gear, self.limits).rotate(base, &params)
    }

    pub(crate) fn open_root(&self, file: &[u8], last: &LastAccepted) -> OpenedRoot {
        let config = VerifiedConfig::from_verified(self.config);
        let set = VerifiedDeviceSet::from_verified(self.set.clone());
        let active = ActiveEpoch::from_verified(self.epoch, self.epoch_hash, &self.kek);
        let inputs = RootInputs {
            config: &config,
            device_set: &set,
            certificates: &self.certificates,
            active_epoch: &active,
        };
        ParsedRoot::parse(file, &config)
            .expect("parses")
            .verify(&inputs, last)
            .expect("verifies")
            .open(&active)
            .expect("opens")
    }

    /// The current root of a backend: the newest root file, verified and opened.
    pub(crate) fn current(&self, backend: &dyn Backend) -> Option<OpenedRoot> {
        let file = Self::current_file(backend)?;
        Some(self.open_root(&file, &LastAccepted::Nothing))
    }

    /// The bytes of the newest root file of a backend.
    pub(crate) fn current_file(backend: &dyn Backend) -> Option<Vec<u8>> {
        let mut newest = None;
        backend
            .list(
                crypthix_types::store_key::StorePrefix::Roots,
                &mut |entry| {
                    if let crypthix_types::backend::ListEntry::File { key, .. } = entry {
                        newest = newest.max(Some(key));
                    }
                    std::ops::ControlFlow::Continue(())
                },
            )
            .expect("lists");
        let key = newest?;
        let file = backend
            .get(
                &key,
                crypthix_types::backend::ByteRange::prefix(2 << 20),
                ReadMode::Uncached,
            )
            .expect("reads");
        Some(file)
    }

    /// The whole content of a file, read through the public API and checked at the end.
    pub(crate) fn read_file(
        &self,
        backend: &dyn Backend,
        root: &OpenedRoot,
        file_path: &str,
        mode: ReadMode,
        cache: Option<&PackCache>,
    ) -> Result<Vec<u8>, ReadError> {
        let reader = VaultReader::open(backend, &self.ring, TreeRoots::from(root), mode, cache)?;
        let entry = reader
            .entry(file_path.as_bytes())?
            .ok_or(ReadError::NotFound)?;
        let EntryKind::File(file) = entry.kind() else {
            return Err(ReadError::NotFound);
        };
        let verifying = self.signer.verifying_key();
        let signers = [ManifestSigner::from_verified(&verifying, self.device_id)];
        let mut read = reader.open_file(file, &signers)?;
        let mut out = Vec::new();
        while let Some(chunk) = read.next_chunk()? {
            out.extend_from_slice(chunk.as_slice());
        }
        let complete = read.finish()?;
        assert_eq!(complete.plaintext_len, out.len() as u64);
        Ok(out)
    }

    pub(crate) fn entry_of(
        &self,
        backend: &dyn Backend,
        root: &OpenedRoot,
        p: &str,
    ) -> Option<IndexEntry> {
        VaultReader::open(
            backend,
            &self.ring,
            TreeRoots::from(root),
            ReadMode::Cached,
            None,
        )
        .expect("opens")
        .entry(p.as_bytes())
        .expect("reads")
    }
}

impl TestVault {
    /// The verified manifest of the file at `file_path`.
    pub(crate) fn manifest_of(
        &self,
        backend: &dyn Backend,
        root: &OpenedRoot,
        file_path: &str,
    ) -> crypthix_core::manifest::Manifest {
        let reader = VaultReader::open(
            backend,
            &self.ring,
            TreeRoots::from(root),
            ReadMode::Cached,
            None,
        )
        .expect("opens");
        let entry = reader
            .entry(file_path.as_bytes())
            .expect("reads")
            .expect("there");
        let EntryKind::File(file) = entry.kind() else {
            panic!("not a file");
        };
        let verifying = self.signer.verifying_key();
        let signers = [ManifestSigner::from_verified(&verifying, self.device_id)];
        reader
            .open_file(file, &signers)
            .expect("opens")
            .manifest()
            .clone()
    }

    /// The pack records of the root's pack table, in `pack_seq` order.
    pub(crate) fn pack_records(
        &self,
        backend: &dyn Backend,
        root: &OpenedRoot,
    ) -> Vec<crypthix_core::table::PackRecord> {
        let reader = VaultReader::open(
            backend,
            &self.ring,
            TreeRoots::from(root),
            ReadMode::Cached,
            None,
        )
        .expect("opens");
        reader
            .pack_records()
            .map(|record| record.expect("reads"))
            .collect()
    }

    pub(crate) fn paths(&self, backend: &dyn Backend, root: &OpenedRoot) -> Vec<String> {
        let reader = VaultReader::open(
            backend,
            &self.ring,
            TreeRoots::from(root),
            ReadMode::Cached,
            None,
        )
        .expect("opens");
        reader
            .below(b"")
            .expect("walks")
            .iter()
            .map(|entry| String::from_utf8_lossy(entry.path().as_bytes()).into_owned())
            .collect()
    }
}

pub(crate) fn committed(outcome: CommitOutcome) -> Vec<u8> {
    match outcome {
        CommitOutcome::Committed(root) => root.bytes().to_vec(),
        other => panic!("not committed: {other:?}"),
    }
}

pub(crate) fn shard_count(backend: &crypthix_testkit::MemoryBackend) -> usize {
    backend
        .files()
        .keys()
        .filter(|key| matches!(key, StoreKey::Shard(_)))
        .count()
}
