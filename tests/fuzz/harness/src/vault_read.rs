//! A whole vault read from a backend that changes what it stores (SP-C2, FS-93, T-39).
//!
//! A small vault is written once with the real write path (three files, two of them in several
//! chunks, one of the secret class). The input is a list of edits of four bytes (a pick of a
//! stored shard, two bytes of position, a value to xor), whose pick's top two bits choose what
//! the edit does: flip bits, cut the file at the position, empty the file or delete it. The
//! edited store is then read as a reader of the committed root reads it, uncached: every node of
//! the trees, then every file whole. Whatever the edits, each read is either an error or exactly
//! the bytes that were written, never other data and never a panic; with no edit, everything
//! reads.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::ops::ControlFlow;
use std::sync::{Mutex, OnceLock};

use crypthix_core::blob::ObjectClass;
use crypthix_core::chunk::GearTable;
use crypthix_core::index::{EntryKind, IndexPath};
use crypthix_core::manifest::ManifestSigner;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{
    ActiveEpoch, ConfigFacts, DeviceSetEntry, DeviceSetFacts, DeviceStatus, EpochEntry, EpochState,
    LastAccepted, OpenedRoot, ParsedRoot, RootInputs, VerifiedCertificate, VerifiedConfig,
    VerifiedDeviceSet,
};
use crypthix_core::table::{CandidateEntry, EpochKeyring, EpochKeys};
use crypthix_core::tree::NodeCache;
use crypthix_core::write::{
    Base, Change, CommitOutcome, CommitParams, RootExtras, Writer, WriterLimits,
};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::sign::SigningKey;
use crypthix_types::backend::{
    Backend, BackendError, ByteRange, Capabilities, DeleteOutcome, ListEntry, ObjectMeta, PutMode,
    PutOutcome, ReadMode,
};
use crypthix_types::id::{DeviceId, DeviceSetSeq, Epoch, KeyringGen, ShardId, VaultId};
use crypthix_types::registry::{Features, FormatVersion, SuiteId};
use crypthix_types::store_key::{StoreKey, StorePrefix};

/// Files by name, in memory: all a backend needs to be for this target.
pub(crate) struct Files(pub(crate) Mutex<BTreeMap<StoreKey, Vec<u8>>>);

impl Backend for Files {
    fn capabilities(&self) -> Capabilities {
        Capabilities::ATOMIC_CREATE
            .union(Capabilities::UNCACHED_READ)
            .union(Capabilities::RANGED_GET)
    }

    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        _read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        let files = self.0.lock().expect("not poisoned");
        let file = files.get(key).ok_or(BackendError::NotFound)?;
        let start = usize::try_from(range.start())
            .unwrap_or(usize::MAX)
            .min(file.len());
        let end = usize::try_from(range.start().saturating_add(range.len()))
            .unwrap_or(usize::MAX)
            .min(file.len());
        Ok(file[start..end].to_vec())
    }

    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        let files = self.0.lock().expect("not poisoned");
        Ok(files
            .get(key)
            .map(|file| ObjectMeta::new(file.len() as u64)))
    }

    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
        let mut files = self.0.lock().expect("not poisoned");
        if mode == PutMode::IfAbsent && files.contains_key(key) {
            return Ok(PutOutcome::AlreadyExists);
        }
        files.insert(*key, bytes.to_vec());
        Ok(PutOutcome::Created)
    }

    fn list(
        &self,
        _prefix: StorePrefix,
        _visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
    ) -> Result<(), BackendError> {
        Ok(())
    }

    fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
        let removed = self.0.lock().expect("not poisoned").remove(key);
        Ok(if removed.is_some() {
            DeleteOutcome::Deleted
        } else {
            DeleteOutcome::NotFound
        })
    }
}

fn hash_of(n: u8) -> Hash32 {
    Hash32::try_from_bytes([n; 32]).expect("non-zero")
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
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

const FILES: [(&str, bool, usize, u64); 3] = [
    ("d/big", false, 150_000, 1),
    ("d/small", false, 900, 2),
    ("secret", true, 90_000, 3),
];

pub(crate) struct World {
    pub(crate) stored: BTreeMap<StoreKey, Vec<u8>>,
    pub(crate) shards: Vec<StoreKey>,
    pub(crate) ring: EpochKeyring,
    pub(crate) root: OpenedRoot,
    signer: SigningKey,
    device_id: DeviceId,
}

fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| build(None))
}

/// The same vault, whose root names a candidate tree of `CANDIDATES` entries (written by the
/// test-only `commit_with_candidates`).
pub(crate) fn candidate_world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| build(Some(&candidates())))
}

/// How many candidates the root of [`candidate_world`] names.
pub(crate) const CANDIDATES: u8 = 40;

/// The candidates of [`candidate_world`]: the shards `[n; 32]`, from 1.
pub(crate) fn candidates() -> Vec<CandidateEntry> {
    (1..=CANDIDATES)
        .map(|n| CandidateEntry {
            shard_id: ShardId::try_from_bytes([n; 32]).expect("non-zero"),
            marked_at_seq: u64::from(n),
            marked_at_time: 1_700_000_000,
        })
        .collect()
}

/// What the vault trusts: one device, one epoch, a config and a device set.
struct Trust {
    vault_id: VaultId,
    device_id: DeviceId,
    signer: SigningKey,
    epoch: Epoch,
    kek: KdfKey,
    ring: EpochKeyring,
    config: VerifiedConfig,
    set: VerifiedDeviceSet,
    certificates: [VerifiedCertificate; 1],
}

fn trust() -> Trust {
    let vault_id = VaultId::try_from_bytes([1; 16]).expect("non-zero");
    let device_id = DeviceId::try_from_bytes([8; 16]).expect("non-zero");
    let signer = SigningKey::from_seed(&[8; 32]).expect("seed");
    let epoch = Epoch::try_new(2).expect("non-zero");
    let kek = KdfKey::from_bytes([5; 32]).expect("non-zero");
    let mut ring = EpochKeyring::new(vault_id);
    ring.insert(EpochKeys::derive(&kek, vault_id, epoch).expect("derives"))
        .expect("inserts");
    Trust {
        config: VerifiedConfig::from_verified(ConfigFacts {
            vault_id,
            config_hash: hash_of(5),
            format_version: FormatVersion::V0,
            min_format_version: 0,
            suite_id: SuiteId::SUITE_0001,
            features: Features::EMPTY,
            min_device_set_seq: DeviceSetSeq::try_new(1).expect("non-zero"),
            min_device_set_hash: hash_of(0x31),
        }),
        set: VerifiedDeviceSet::from_verified(DeviceSetFacts {
            vault_id,
            seq: DeviceSetSeq::try_new(6).expect("non-zero"),
            hash: hash_of(7),
            devices: vec![DeviceSetEntry {
                device_id,
                cert_hash: hash_of(9),
                status: DeviceStatus::Active,
                revoked_at: None,
            }],
        }),
        certificates: [VerifiedCertificate::from_verified(
            signer.verifying_key(),
            vault_id,
            device_id,
            hash_of(9),
            0b11,
        )],
        vault_id,
        device_id,
        signer,
        epoch,
        kek,
        ring,
    }
}

fn changes() -> Vec<Change<'static>> {
    FILES
        .iter()
        .map(|(name, secret, len, seed)| Change::PutFile {
            fs_attrs: None,
            path: IndexPath::try_new(name.as_bytes()).expect("path"),
            class: if *secret {
                ObjectClass::Secret
            } else {
                ObjectClass::Ordinary
            },
            source: Box::new(Cursor::new(noise(*len, *seed))),
        })
        .collect()
}

fn build(candidates: Option<&[CandidateEntry]>) -> World {
    let trust = trust();
    let active = ActiveEpoch::from_verified(trust.epoch, hash_of(12), &trust.kek);
    let inputs = RootInputs {
        config: &trust.config,
        device_set: &trust.set,
        certificates: &trust.certificates,
        active_epoch: &active,
    };
    let gear = GearTable::derive(
        &KdfKey::from_bytes([7; 32]).expect("non-zero"),
        &trust.vault_id,
    )
    .expect("gear");
    let backend = Files(Mutex::new(BTreeMap::new()));
    let params = CommitParams {
        inputs,
        signer: &trust.signer,
        device_id: trust.device_id,
        other_signers: &[],
        extras: RootExtras {
            epochs: vec![EpochEntry {
                epoch: trust.epoch,
                file_hash: hash_of(12),
                state: EpochState::Active,
            }],
            keyring_gen: KeyringGen::try_new(1).expect("non-zero"),
            gc_candidates: None,
            log_head: None,
            snapshot_set: None,
            snapshot_lock: crypthix_types::snapshot_lock::SnapshotLock::default(),
            device_names: Vec::new(),
            superseded_share_sets: Vec::new(),
        },
        min_format_version: 0,
        features: Features::EMPTY,
        now: 1_700_000_000,
        log: None,
    };
    let writer = Writer::new(&backend, &trust.ring, &gear, WriterLimits::DEFAULT);
    let outcome = match candidates {
        Some(entries) => writer.commit_with_candidates(Base::Empty, changes(), &params, entries),
        None => writer.commit(Base::Empty, changes(), &params),
    };
    let CommitOutcome::Committed(file) = outcome.expect("commits") else {
        panic!("a first commit commits");
    };
    let root = ParsedRoot::parse(file.bytes(), &trust.config)
        .expect("parses")
        .verify(&inputs, &LastAccepted::Nothing)
        .expect("verifies")
        .open(&active)
        .expect("opens");
    let stored = backend.0.lock().expect("not poisoned").clone();
    let shards = stored
        .keys()
        .filter(|key| matches!(key, StoreKey::Shard(_)))
        .copied()
        .collect();
    World {
        stored,
        shards,
        ring: trust.ring,
        root,
        signer: trust.signer,
        device_id: trust.device_id,
    }
}

/// Reads everything from `stored`, and returns what each file read as (`None` for an error).
fn read_all(
    world: &World,
    stored: BTreeMap<StoreKey, Vec<u8>>,
    nodes: Option<&NodeCache>,
) -> Vec<Option<Vec<u8>>> {
    let backend = Files(Mutex::new(stored));
    let mode = if nodes.is_some() {
        ReadMode::Cached
    } else {
        ReadMode::Uncached
    };
    let Ok(reader) = VaultReader::open(
        &backend,
        &world.ring,
        TreeRoots::from(&world.root),
        mode,
        None,
    ) else {
        return vec![None; FILES.len()];
    };
    let reader = match nodes {
        Some(nodes) => reader.with_node_cache(nodes),
        None => reader,
    };
    // The sweep reaches every node; a file's read does not depend on its outcome.
    let _swept = reader.verify_trees();
    let verifying = world.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, world.device_id)];
    FILES
        .iter()
        .map(|(name, ..)| {
            let entry = reader.entry(name.as_bytes()).ok().flatten()?;
            let EntryKind::File(file) = entry.kind() else {
                return None;
            };
            let mut read = reader.open_file(file, &signers).ok()?;
            let mut out = Vec::new();
            while let Ok(Some(chunk)) = read.next_chunk() {
                out.extend_from_slice(chunk.as_slice());
            }
            let complete = read.finish().ok()?;
            assert_eq!(
                complete.plaintext_len,
                out.len() as u64,
                "a complete read has every byte"
            );
            Some(out)
        })
        .collect()
}

/// Applies the edits of `data` to the stored shards and reads the vault.
///
/// # Panics
///
/// If a read returns data other than what was written, or a complete read is short.
pub fn vault_read(data: &[u8]) {
    let world = world();
    let (stored, edited) = edit_shards(world, data);
    let results = read_all(world, stored.clone(), None);
    // The same store read through a cache of verified nodes of a size the input picks (none, one
    // node, a few, many), twice: what a file reads as must not change.
    let cache = NodeCache::new([0, 20_000, 120_000, 4_000_000][data.len() % 4]);
    for pass in 0..2 {
        let with = read_all(world, stored.clone(), Some(&cache));
        assert_eq!(
            with, results,
            "a cache changed what a file reads as (pass {pass})"
        );
        assert!(cache.bytes() <= cache.limit());
    }
    for ((name, _, len, seed), result) in FILES.iter().zip(results) {
        match result {
            Some(bytes) => assert_eq!(bytes, noise(*len, *seed), "{name} read as other data"),
            None => assert!(edited, "{name} did not read from an untouched store"),
        }
    }
}

/// Applies the edits of `data` to the stored shards of `world`; whether any changed a shard.
pub(crate) fn edit_shards(world: &World, data: &[u8]) -> (BTreeMap<StoreKey, Vec<u8>>, bool) {
    let mut stored = world.stored.clone();
    let mut edited = false;
    for edit in data.as_chunks::<4>().0.iter().take(16) {
        let key = world.shards[usize::from(edit[0] & 0x3f) % world.shards.len()];
        let at = usize::from(u16::from_be_bytes([edit[1], edit[2]]));
        match edit[0] >> 6 {
            0 | 1 => {
                // A shard that an earlier edit emptied has no byte to flip.
                if let Some(file) = stored.get_mut(&key)
                    && !file.is_empty()
                {
                    let len = file.len();
                    file[at % len] ^= edit[3].max(1);
                    edited = true;
                }
            }
            2 => {
                if let Some(file) = stored.get_mut(&key) {
                    file.truncate(at % (file.len() + 1));
                    edited = true;
                }
            }
            _ => {
                if edit[3] & 1 == 0 {
                    stored.remove(&key);
                } else if let Some(file) = stored.get_mut(&key) {
                    file.clear();
                }
                edited = true;
            }
        }
    }
    (stored, edited)
}
