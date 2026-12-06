//! The sealed part of a vault root (format spec 14.1, FS-78): the typed roots of the four trees,
//! the epoch set, the keyring generation, the garbage-collection candidates, the device names
//! and the superseded share sets, padded with Padmé.

use std::fmt;

use crypthix_crypto::hash::Hash32;
use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, Epoch, KeyringGen, LogEntryId, LogHead, LogSeq, ShareSetId};
use crypthix_types::registry::Features;
use crypthix_types::snapshot_lock::SnapshotLock;

use crate::index::IndexRoot;
use crate::pad::padme;
use crate::table::{BlobRef, LocatedRef};
use crate::tree::{MAX_DEPTH, TreeRef, TreeRoot};

/// The state of an epoch in the epoch set (14.1).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EpochState {
    /// 1: the epoch that seals new nodes, wraps and the root.
    Active,
    /// 2: replaced as active, its nodes and wraps are being re-sealed (FS-90).
    Draining,
    /// 3: nothing in the current root uses it.
    Verified,
    /// 4: waiting out the grace period (Phase 4).
    Grace,
    /// 5: retired (Phase 4).
    Retired,
}

/// `{-1 epoch, -2 file_hash, -3 state}`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EpochEntry {
    /// The epoch.
    pub epoch: Epoch,
    /// `H(hash/file, epoch key file)`.
    pub file_hash: Hash32,
    /// Where the epoch is in its life.
    pub state: EpochState,
}

/// `{-1 device_id, -2 name}`: the name shown to the user. It never appears in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceName {
    /// The device.
    pub device_id: DeviceId,
    /// Its name: UTF-8 without control or bidirectional characters (FS-10).
    pub name: String,
}

impl fmt::Debug for DeviceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceName")
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

/// The most device names a root's sealed part holds. Format 0 has one device in Phase 1
/// (FS-75); a root with more is `Limit`, read or written, so the sealed part cannot grow with
/// anything a device set could make it list. The multi-device phase picks its own bound.
pub const MAX_DEVICE_NAMES: usize = 256;

/// The most epochs a root's epoch set lists, live and retired together; more is `Limit`, read or
/// written (FS-90). A daily rotation with a grace period of 7 days keeps about 8 live epochs, so
/// the rest of the 64 are retired ones, which stay listed so that a retired key file that
/// reappears is refused (FS-47) and are dropped oldest first by
/// [`rotated_set`](crate::root::rotated_set) when the set would pass the cap. Each costs about
/// 50 bytes of CBOR.
pub const MAX_EPOCHS: usize = 64;

/// The most superseded share sets a root holds (FS-45). A writer drops the oldest beyond it
/// ([`RootContent::push_superseded`]), so an old sheet beyond the newest 64 fails as one of
/// no set at all (`ShareMix`) and not with the message that names its date; a reader refuses
/// more (`Limit`). Each costs 36 bytes of CBOR.
pub const MAX_SUPERSEDED_SHARE_SETS: usize = 64;

/// The most snapshots a snapshot set lists (format spec 14.1, v0.53): a count above it is
/// `Limit`, read or written, so the tree a reader opens cannot grow with anything a signer could
/// make it list.
pub const MAX_SNAPSHOTS: usize = 4096;

/// `{-1 share_set_id, -2 superseded_at}` (FS-45).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SupersededShareSet {
    /// The share set that a newer one replaced.
    pub share_set_id: ShareSetId,
    /// When, in Unix seconds.
    pub superseded_at: u64,
}

/// Everything the sealed part holds. The trees' roots carry the level (FS-72 applied to every
/// tree, see the changelog of format spec v0.14).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RootContent {
    /// The path index.
    pub index: IndexRoot,
    /// The key table.
    pub key_table: TreeRoot<BlobRef>,
    /// The location tree.
    pub location: TreeRoot<LocatedRef>,
    /// The pack table.
    pub pack_table: TreeRoot<LocatedRef>,
    /// Every live epoch, by epoch, strictly increasing.
    pub epochs: Vec<EpochEntry>,
    /// The keyring generation.
    pub keyring_gen: KeyringGen,
    /// The garbage-collection candidates, a tree of meta blobs of kind 0x08, if any.
    pub gc_candidates: Option<TreeRoot<BlobRef>>,
    /// Device names, by device ID, strictly increasing.
    pub device_names: Vec<DeviceName>,
    /// Superseded share sets.
    pub superseded_share_sets: Vec<SupersededShareSet>,
    /// The newest entry of the genome log: present exactly when `ro_compat` bit 0 is set
    /// (key 2, format spec 14.1, FS-85).
    pub log_head: Option<LogHead>,
    /// The snapshot set (key 3): only with `ro_compat` bit 1, and left out while no snapshot
    /// exists (format spec 14.1).
    pub snapshot_set: Option<TreeRoot<BlobRef>>,
    /// The snapshot lock state (key 6, E17): only with `ro_compat` bit 1, left out while empty.
    pub snapshot_lock: SnapshotLock,
}

impl RootContent {
    /// Records a newly superseded share set, dropping the oldest ones past
    /// [`MAX_SUPERSEDED_SHARE_SETS`].
    pub fn push_superseded(&mut self, set: SupersededShareSet) {
        self.superseded_share_sets.push(set);
        let excess = self
            .superseded_share_sets
            .len()
            .saturating_sub(MAX_SUPERSEDED_SHARE_SETS);
        self.superseded_share_sets.drain(..excess);
    }

    /// The CBOR of the map, padded with zeros to a Padmé length (FS-78), after checking that a
    /// reader accepts it, so a writer refuses what a reader rejects.
    ///
    /// # Errors
    ///
    /// The [`FormatError`] a reader would give for the same content.
    pub(crate) fn to_plaintext(&self, features: Features) -> Result<Vec<u8>, FormatError> {
        // Key 2 is present exactly when `ro_compat` bit 0 is set, for a writer as for a reader.
        if self.log_head.is_some() != has_log(features) {
            return Err(FormatError::Schema);
        }
        // Key 3 needs `ro_compat` bit 1, for a writer as for a reader; the bit alone is allowed.
        if self.snapshot_set.is_some() && !has_snapshots(features) {
            return Err(FormatError::Schema);
        }
        // Key 6 needs `ro_compat` bit 1 and is left out while empty (14.1, v0.56).
        if !self.snapshot_lock.is_empty() && !has_snapshots(features) {
            return Err(FormatError::Schema);
        }
        if self.device_names.len() > MAX_DEVICE_NAMES
            || self.epochs.len() > MAX_EPOCHS
            || self.superseded_share_sets.len() > MAX_SUPERSEDED_SHARE_SETS
        {
            return Err(FormatError::Limit);
        }
        let mut encoder = Encoder::new();
        encoder.map(|map| {
            map.entry(-1, |e| write_tree_root(e, &TreeRoot::from(self.index)))?;
            map.entry(-2, |e| write_tree_root(e, &self.key_table))?;
            map.entry(-3, |e| write_tree_root(e, &self.location))?;
            map.entry(-4, |e| write_tree_root(e, &self.pack_table))?;
            map.entry(-5, |e| {
                e.array(|e| {
                    for entry in &self.epochs {
                        e.map(|m| {
                            m.entry(-1, |e| {
                                e.uint(u64::from(entry.epoch.get()));
                                Ok(())
                            })?;
                            m.entry(-2, |e| {
                                e.bytes(entry.file_hash.as_bytes());
                                Ok(())
                            })?;
                            m.entry(-3, |e| {
                                e.uint(entry.state.code());
                                Ok(())
                            })
                        })?;
                    }
                    Ok(())
                })
            })?;
            map.entry(-6, |e| {
                e.uint(u64::from(self.keyring_gen.get()));
                Ok(())
            })?;
            if let Some(gc) = &self.gc_candidates {
                map.entry(-7, |e| write_tree_root(e, gc))?;
            }
            if let Some(head) = &self.log_head {
                map.entry(2, |e| write_log_head(e, head))?;
            }
            if let Some(set) = &self.snapshot_set {
                check_snapshot_count(set.count)?;
                map.entry(3, |e| write_tree_root(e, set))?;
            }
            map.entry(1, |e| {
                e.array(|e| {
                    for name in &self.device_names {
                        e.map(|m| {
                            m.entry(-1, |e| {
                                e.bytes(name.device_id.as_bytes());
                                Ok(())
                            })?;
                            m.entry(-2, |e| e.text(&name.name))
                        })?;
                    }
                    Ok(())
                })
            })?;
            if !self.snapshot_lock.is_empty() {
                map.entry(6, |e| self.snapshot_lock.write(e))?;
            }
            map.entry(5, |e| {
                e.array(|e| {
                    for share in &self.superseded_share_sets {
                        e.map(|m| {
                            m.entry(-1, |e| {
                                e.bytes(share.share_set_id.as_bytes());
                                Ok(())
                            })?;
                            m.entry(-2, |e| {
                                e.uint(share.superseded_at);
                                Ok(())
                            })
                        })?;
                    }
                    Ok(())
                })
            })
        })?;
        let mut plain = encoder.finish(&Limits::FORMAT_0)?;
        let padded = padme(plain.len() as u64).ok_or(FormatError::Limit)?;
        plain.resize(usize::try_from(padded).map_err(|_| FormatError::Limit)?, 0);
        Self::from_plaintext(&plain, features)?;
        Ok(plain)
    }

    /// Reads a padded plaintext. The checks run in this order (FS-93): the CBOR item (its
    /// encoding and limits), the padding (the total is exactly `padme` of the item's length and
    /// every pad byte is zero: `Padding`), then the schema, key by key.
    ///
    /// `features` are the root's: a `log_head` (key 2) needs `ro_compat` bit 0 and a
    /// `snapshot_set` (key 3) and `snapshot_lock` (key 6) bit 1, else `Schema`. Key 4
    /// (`counter_anchors`) belongs to a later phase and is ignored like any unknown
    /// non-critical key.
    pub(crate) fn from_plaintext(plain: &[u8], features: Features) -> Result<Self, FormatError> {
        let (document, rest) = Document::parse_prefix(plain, &Limits::FORMAT_0)?;
        let item_len = document.as_bytes().len() as u64;
        if padme(item_len) != Some(plain.len() as u64) || rest.iter().any(|byte| *byte != 0) {
            return Err(FormatError::Padding);
        }
        let mut map = document.root().map()?;
        // The keys are read in the byte order of their encodings, so that of two failures the
        // earlier one in the document decides (FS-93): 1, 2, 3 and 5 (0x01 to 0x05), then -1 to
        // -7 (0x20 to 0x26).
        let device_names = read_device_names(map.required(1)?)?;
        // Key 2 (`log_head`) goes with `ro_compat` bit 0, in both directions (14.1, FS-85).
        let log_head = match (map.optional(2)?, has_log(features)) {
            (Some(item), true) => Some(read_log_head(item)?),
            (None, false) => None,
            _ => return Err(FormatError::Schema),
        };
        // Key 3 (`snapshot_set`) goes with `ro_compat` bit 1 and may be absent with it (14.1).
        let snapshot_set = match (map.optional(3)?, has_snapshots(features)) {
            (Some(item), true) => {
                let set = read_tree_root::<BlobRef>(item)?;
                check_snapshot_count(set.count)?;
                Some(set)
            }
            (None, _) => None,
            (Some(_), false) => return Err(FormatError::Schema),
        };
        let superseded_share_sets = read_superseded(map.required(5)?)?;
        // Key 6 (`snapshot_lock`) goes with bit 1 and may be absent with it (14.1, v0.56).
        let snapshot_lock = match (map.optional(6)?, has_snapshots(features)) {
            (Some(item), true) => SnapshotLock::read(item)?,
            (None, _) => SnapshotLock::default(),
            (Some(_), false) => return Err(FormatError::Schema),
        };
        let index = IndexRoot::from(read_tree_root::<BlobRef>(map.required(-1)?)?);
        let key_table = read_tree_root::<BlobRef>(map.required(-2)?)?;
        let location = read_tree_root::<LocatedRef>(map.required(-3)?)?;
        let pack_table = read_tree_root::<LocatedRef>(map.required(-4)?)?;
        let epochs = read_epochs(map.required(-5)?)?;
        let keyring_gen = KeyringGen::try_new(
            u32::try_from(map.required(-6)?.uint()?).map_err(|_| FormatError::Schema)?,
        )?;
        let gc_candidates = map
            .optional(-7)?
            .map(read_tree_root::<BlobRef>)
            .transpose()?;
        map.finish()?;
        Ok(Self {
            index,
            key_table,
            location,
            pack_table,
            epochs,
            keyring_gen,
            gc_candidates,
            device_names,
            superseded_share_sets,
            log_head,
            snapshot_set,
            snapshot_lock,
        })
    }
}

/// The padded plaintext of the sealed part, for the fuzz targets and the TV-15 runner, which
/// seal and open it with their own keys. Only with the test-only `vectors` feature.
#[cfg(feature = "vectors")]
impl RootContent {
    /// The padded plaintext, after checking that a reader accepts it.
    ///
    /// # Errors
    ///
    /// The [`FormatError`] a reader would give for the same content.
    pub fn to_padded_plaintext(&self, features: Features) -> Result<Vec<u8>, FormatError> {
        self.to_plaintext(features)
    }

    /// Reads a padded plaintext as an opened root does (padding, then schema).
    ///
    /// # Errors
    ///
    /// `NonCanonical`, `Limit`, `Truncated` for the CBOR; `Padding`; then `Schema`, `ZeroValue`,
    /// `UnknownCritical` for the map.
    pub fn from_padded_plaintext(plain: &[u8], features: Features) -> Result<Self, FormatError> {
        Self::from_plaintext(plain, features)
    }
}

impl EpochState {
    const fn code(self) -> u64 {
        match self {
            Self::Active => 1,
            Self::Draining => 2,
            Self::Verified => 3,
            Self::Grace => 4,
            Self::Retired => 5,
        }
    }

    fn from_code(code: u64) -> Result<Self, FormatError> {
        match code {
            1 => Ok(Self::Active),
            2 => Ok(Self::Draining),
            3 => Ok(Self::Verified),
            4 => Ok(Self::Grace),
            5 => Ok(Self::Retired),
            _ => Err(FormatError::Schema),
        }
    }
}

/// Whether `features` set `ro_compat` bit 0, the genome log.
fn has_log(features: Features) -> bool {
    features.ro_compat() >> Features::RO_COMPAT_LOG & 1 == 1
}

/// Whether `features` set `ro_compat` bit 1, snapshots.
const fn has_snapshots(features: Features) -> bool {
    features.has_snapshots()
}

/// The count of a snapshot set is 1 to [`MAX_SNAPSHOTS`] (`ZeroValue`, `Limit`); the field is
/// left out for no snapshot.
fn check_snapshot_count(count: u64) -> Result<(), FormatError> {
    match usize::try_from(count) {
        Ok(0) => Err(FormatError::ZeroValue),
        Ok(1..=MAX_SNAPSHOTS) => Ok(()),
        _ => Err(FormatError::Limit),
    }
}

/// `{-1 seq, -2 hash}`.
fn write_log_head(encoder: &mut Encoder, head: &LogHead) -> Result<(), FormatError> {
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(head.seq.get());
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.bytes(head.hash.as_bytes());
            Ok(())
        })
    })
}

fn read_log_head(item: Decoder<'_>) -> Result<LogHead, FormatError> {
    let mut map = item.map()?;
    let seq = LogSeq::try_new(map.required(-1)?.uint()?)?;
    let hash = LogEntryId::try_from_bytes(map.required(-2)?.bytes_exact()?)?;
    map.finish()?;
    Ok(LogHead { seq, hash })
}

/// `{-1 ref, -2 level, -3 count}`.
fn write_tree_root<R: TreeRef>(
    encoder: &mut Encoder,
    root: &TreeRoot<R>,
) -> Result<(), FormatError> {
    encoder.map(|map| {
        map.entry(-1, |e| root.reference.write(e))?;
        map.entry(-2, |e| {
            e.uint(u64::from(root.level));
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.uint(root.count);
            Ok(())
        })
    })
}

/// Reads a tree root: the reference must name a tree node, so it carries an epoch (`Schema`),
/// and the level is at most 15 (`Limit`, FS-11).
fn read_tree_root<R: TreeRef>(item: Decoder<'_>) -> Result<TreeRoot<R>, FormatError> {
    let mut map = item.map()?;
    let reference = R::read(map.required(-1)?)?;
    if reference.blob().epoch.is_none() {
        return Err(FormatError::Schema);
    }
    let level = u8::try_from(map.required(-2)?.uint()?).map_err(|_| FormatError::Limit)?;
    if level >= MAX_DEPTH {
        return Err(FormatError::Limit);
    }
    let count = map.required(-3)?.uint()?;
    map.finish()?;
    Ok(TreeRoot::new(reference, level, count))
}

fn read_epochs(item: Decoder<'_>) -> Result<Vec<EpochEntry>, FormatError> {
    let mut epochs: Vec<EpochEntry> = Vec::new();
    for entry in item.array()? {
        if epochs.len() == MAX_EPOCHS {
            return Err(FormatError::Limit);
        }
        let mut map = entry?.map()?;
        let epoch = Epoch::try_new(
            u32::try_from(map.required(-1)?.uint()?).map_err(|_| FormatError::Schema)?,
        )?;
        let file_hash = Hash32::try_from_bytes(map.required(-2)?.bytes_exact()?)?;
        let state = EpochState::from_code(map.required(-3)?.uint()?)?;
        map.finish()?;
        if epochs.last().is_some_and(|last| last.epoch >= epoch) {
            return Err(FormatError::Schema);
        }
        epochs.push(EpochEntry {
            epoch,
            file_hash,
            state,
        });
    }
    Ok(epochs)
}

fn read_device_names(item: Decoder<'_>) -> Result<Vec<DeviceName>, FormatError> {
    let mut names: Vec<DeviceName> = Vec::new();
    for entry in item.array()? {
        if names.len() == MAX_DEVICE_NAMES {
            return Err(FormatError::Limit);
        }
        let mut map = entry?.map()?;
        let device_id = DeviceId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let name = map.required(-2)?.text()?.to_owned();
        map.finish()?;
        if names
            .last()
            .is_some_and(|last| last.device_id.as_bytes() >= device_id.as_bytes())
        {
            return Err(FormatError::Schema);
        }
        names.push(DeviceName { device_id, name });
    }
    Ok(names)
}

fn read_superseded(item: Decoder<'_>) -> Result<Vec<SupersededShareSet>, FormatError> {
    let mut sets = Vec::new();
    for entry in item.array()? {
        if sets.len() == MAX_SUPERSEDED_SHARE_SETS {
            return Err(FormatError::Limit);
        }
        let mut map = entry?.map()?;
        let share_set_id = ShareSetId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let superseded_at = map.required(-2)?.uint()?;
        map.finish()?;
        sets.push(SupersededShareSet {
            share_set_id,
            superseded_at,
        });
    }
    Ok(sets)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::table::test_support::{
        array, blob_ref, bstr, hash, located, map, uint, with, without,
    };

    fn epoch(n: u32) -> Epoch {
        Epoch::try_new(n).expect("non-zero")
    }

    fn device(n: u8) -> DeviceId {
        DeviceId::try_from_bytes([n; 16]).expect("non-zero")
    }

    pub(crate) fn content() -> RootContent {
        RootContent {
            index: IndexRoot {
                reference: blob_ref(1),
                level: 2,
                leaf_count: 10,
            },
            key_table: TreeRoot::new(blob_ref(2), 1, 5),
            location: TreeRoot::new(located(3), 0, 7),
            pack_table: TreeRoot::new(located(4), 0, 2),
            epochs: vec![
                EpochEntry {
                    epoch: epoch(1),
                    file_hash: hash(11),
                    state: EpochState::Draining,
                },
                EpochEntry {
                    epoch: epoch(2),
                    file_hash: hash(12),
                    state: EpochState::Active,
                },
            ],
            keyring_gen: KeyringGen::try_new(3).expect("non-zero"),
            gc_candidates: Some(TreeRoot::new(blob_ref(5), 0, 4)),
            device_names: vec![
                DeviceName {
                    device_id: device(1),
                    name: "laptop".to_owned(),
                },
                DeviceName {
                    device_id: device(2),
                    name: String::new(),
                },
            ],
            superseded_share_sets: vec![SupersededShareSet {
                share_set_id: ShareSetId::try_from_bytes([9; 16]).expect("non-zero"),
                superseded_at: 5,
            }],
            log_head: None,
            snapshot_set: None,
            snapshot_lock: crypthix_types::snapshot_lock::SnapshotLock::default(),
        }
    }

    fn cbor(item: &dyn Fn(&mut Encoder) -> Result<(), FormatError>) -> Vec<u8> {
        let mut encoder = Encoder::new();
        item(&mut encoder).expect("writes");
        encoder.finish(&Limits::FORMAT_0).expect("one item")
    }

    fn tree_root(reference: Vec<u8>, level: u64, count: u64) -> Vec<u8> {
        map(&[(-1, reference), (-2, uint(level)), (-3, uint(count))])
    }

    fn entries() -> Vec<(i64, Vec<u8>)> {
        let blob = |n: u8| cbor(&|e| blob_ref(n).write(e));
        let located = |n: u8| cbor(&|e| located(n).write(e));
        let epoch_entry = |n: u64, h: u8, state: u64| {
            map(&[(-1, uint(n)), (-2, bstr(&[h; 32])), (-3, uint(state))])
        };
        let name = |n: u8, name: &str| map(&[(-1, bstr(&[n; 16])), (-2, cbor(&|e| e.text(name)))]);
        vec![
            (-1, tree_root(blob(1), 2, 10)),
            (-2, tree_root(blob(2), 1, 5)),
            (-3, tree_root(located(3), 0, 7)),
            (-4, tree_root(located(4), 0, 2)),
            (-5, array(&[epoch_entry(1, 11, 2), epoch_entry(2, 12, 1)])),
            (-6, uint(3)),
            (-7, tree_root(blob(5), 0, 4)),
            (1, array(&[name(1, "laptop"), name(2, "")])),
            (5, array(&[map(&[(-1, bstr(&[9; 16])), (-2, uint(5))])])),
        ]
    }

    fn padded(cbor: &[u8]) -> Vec<u8> {
        let mut out = cbor.to_vec();
        out.resize(
            usize::try_from(padme(cbor.len() as u64).expect("fits")).expect("fits"),
            0,
        );
        out
    }

    fn read(entries: &[(i64, Vec<u8>)]) -> Result<RootContent, FormatError> {
        RootContent::from_plaintext(&padded(&map(entries)), Features::EMPTY)
    }

    #[test]
    fn a_short_located_ref_in_the_root_location_or_pack_table_field_is_a_schema_error() {
        // FS-58: the short form names a blob in the pack of the node that holds it, and a
        // root holds none: it needs the full record, whichever tree it commits to.
        let short = |n: u8| {
            let full = located(n);
            cbor(&|e| crate::table::write_short(&full.reference, full.offset, full.length, e))
        };
        for key in [-3, -4] {
            let mut bad = with(&entries(), key, tree_root(short(3), 0, 7));
            assert_eq!(
                read(&bad),
                Err(FormatError::Schema),
                "key {key}: a short ref in the root"
            );
            // The same root with the full form reads (the control).
            bad = with(
                &entries(),
                key,
                tree_root(cbor(&|e| located(3).write(e)), 0, 7),
            );
            assert!(read(&bad).is_ok(), "key {key}");
        }
    }

    #[test]
    fn content_encodes_to_the_padded_map_and_reads_back() {
        let plain = content().to_plaintext(Features::EMPTY).expect("writes");
        assert_eq!(plain, padded(&map(&entries())));
        assert_eq!(
            RootContent::from_plaintext(&plain, Features::EMPTY),
            Ok(content())
        );
        let mut bare = content();
        bare.gc_candidates = None;
        let plain = bare.to_plaintext(Features::EMPTY).expect("writes");
        assert_eq!(plain, padded(&map(&without(&entries(), -7))));
        assert_eq!(
            RootContent::from_plaintext(&plain, Features::EMPTY),
            Ok(bare)
        );
    }

    /// A padded plaintext that has at least one pad byte, and the length of its CBOR item.
    fn padded_sample() -> (Vec<u8>, usize) {
        for len in 0..200 {
            let mut sample = content();
            sample.device_names[0].name = "x".repeat(len);
            let plain = sample.to_plaintext(Features::EMPTY).expect("writes");
            let (item, rest) =
                Document::parse_prefix(&plain, &Limits::FORMAT_0).expect("starts with an item");
            if !rest.is_empty() {
                return (plain.clone(), item.as_bytes().len());
            }
        }
        panic!("some name length needs padding");
    }

    #[test]
    fn the_plaintext_is_padded_to_a_padme_length_with_zeros() {
        let (plain, cbor_len) = padded_sample();
        assert_eq!(plain.len() as u64, padme(cbor_len as u64).expect("fits"));
        assert!(plain[cbor_len..].iter().all(|byte| *byte == 0));
        let unpadded = content().to_plaintext(Features::EMPTY).expect("writes");
        assert_eq!(
            unpadded.len() as u64,
            padme(map(&entries()).len() as u64).expect("fits")
        );
    }

    #[test]
    fn the_padding_is_checked_exactly() {
        let (exact, cbor_len) = padded_sample();
        assert_eq!(
            RootContent::from_plaintext(&exact, Features::EMPTY).map(|_| ()),
            Ok(())
        );
        let padding = Err(FormatError::Padding);
        let mut longer = exact.clone();
        longer.push(0);
        assert_eq!(
            RootContent::from_plaintext(&longer, Features::EMPTY),
            padding
        );
        let mut shorter = exact.clone();
        shorter.pop();
        assert_eq!(
            RootContent::from_plaintext(&shorter, Features::EMPTY),
            padding
        );
        assert_eq!(
            RootContent::from_plaintext(&exact[..cbor_len], Features::EMPTY),
            padding
        );
        for at in [cbor_len, exact.len() - 1] {
            let mut dirty = exact.clone();
            dirty[at] = 1;
            assert_eq!(
                RootContent::from_plaintext(&dirty, Features::EMPTY),
                padding,
                "{at}"
            );
        }
    }

    #[test]
    fn bytes_that_are_not_a_cbor_item_come_before_the_padding() {
        assert_eq!(
            RootContent::from_plaintext(&[], Features::EMPTY),
            Err(FormatError::Truncated)
        );
        let swapped = [vec![0xa2, 0x21], uint(1), vec![0x20], uint(1)].concat();
        assert_eq!(
            RootContent::from_plaintext(&swapped, Features::EMPTY),
            Err(FormatError::NonCanonical)
        );
    }

    #[test]
    fn a_missing_key_is_a_schema_error() {
        for key in [-1, -2, -3, -4, -5, -6, 1, 5] {
            assert_eq!(
                read(&without(&entries(), key)),
                Err(FormatError::Schema),
                "{key}"
            );
        }
        assert_eq!(
            read(&without(&entries(), -7)).map(|c| c.gc_candidates),
            Ok(None)
        );
    }

    #[test]
    fn unknown_keys_follow_fs_20_and_fs_22() {
        assert_eq!(
            read(&with(&entries(), -8, uint(1))),
            Err(FormatError::UnknownCritical)
        );
        for key in [100, 4096, 0x0A0A, -0x0A0A, 4] {
            assert_eq!(
                read(&with(&entries(), key, bstr(b"x"))),
                Ok(content()),
                "{key}"
            );
        }
    }

    #[test]
    fn key_six_is_the_snapshot_lock_and_needs_bit_one() {
        // v0.56 assigned key 6: without bit 1 it is `Schema`, like key 3.
        assert_eq!(
            read(&with(&entries(), 6, bstr(b"x"))),
            Err(FormatError::Schema)
        );
    }

    fn head_entry(seq: u64, hash: &[u8]) -> Vec<u8> {
        map(&[(-1, uint(seq)), (-2, bstr(hash))])
    }

    fn head(seq: u64, byte: u8) -> LogHead {
        LogHead {
            seq: LogSeq::try_new(seq).expect("non-zero"),
            hash: LogEntryId::try_from_bytes([byte; 32]).expect("non-zero"),
        }
    }

    const LOG: Features = Features::new(0, 1 << Features::RO_COMPAT_LOG, 0);

    fn set_entry(count: u64) -> Vec<u8> {
        map(&[
            (-1, cbor(&|e| blob_ref(3).write(e))),
            (-2, uint(1)),
            (-3, uint(count)),
        ])
    }

    fn the_set(count: u64) -> TreeRoot<BlobRef> {
        TreeRoot::new(blob_ref(3), 1, count)
    }

    const MAX: u64 = MAX_SNAPSHOTS as u64;

    const SNAP: Features = Features::new(0, 1 << Features::RO_COMPAT_SNAPSHOTS, 0);

    #[test]
    fn log_head_and_snapshot_set_need_their_feature_bit() {
        let log_head = head_entry(1, &[1; 32]);
        let with_keys = padded(&map(&with(&with(&entries(), 2, log_head), 3, set_entry(2))));
        let read = |features| RootContent::from_plaintext(&with_keys, features);
        let expect = || {
            let mut both = content();
            both.log_head = Some(head(1, 1));
            both.snapshot_set = Some(the_set(2));
            both
        };
        assert_eq!(read(Features::EMPTY), Err(FormatError::Schema));
        assert_eq!(read(LOG), Err(FormatError::Schema), "key 3 needs bit 1");
        assert_eq!(read(SNAP), Err(FormatError::Schema));
        let both = Features::new(0, 0b11, 0);
        assert_eq!(read(both), Ok(expect()));
        let log = padded(&map(&with(&entries(), 2, head_entry(1, &[1; 32]))));
        let mut log_only = expect();
        log_only.snapshot_set = None;
        assert_eq!(RootContent::from_plaintext(&log, LOG), Ok(log_only));
    }

    #[test]
    fn the_snapshot_lock_is_written_and_read_with_feature_bit_one() {
        // Format spec 14.1 key 6 (v0.56): present only with bit 1 and while not empty.
        use crypthix_types::snapshot_lock::{SnapshotHold, SnapshotLock};
        let lock = SnapshotLock {
            ticks: 3,
            next_id: 1,
            holds: vec![SnapshotHold {
                seq: crypthix_types::id::SnapshotSeq::try_new(2).expect("non-zero"),
                reference: [9; 32],
            }],
            ..SnapshotLock::default()
        };
        let mut with_lock = content();
        with_lock.snapshot_lock = lock.clone();
        let plain = with_lock.to_plaintext(SNAP).expect("writes");
        let back = RootContent::from_plaintext(&plain, SNAP).expect("reads");
        assert_eq!(back.snapshot_lock, lock);
        // The writer refuses what the reader refuses: a lock without its bit.
        assert_eq!(
            with_lock.to_plaintext(Features::EMPTY),
            Err(FormatError::Schema)
        );
        // An empty state leaves the key out, so an old root's bytes do not change.
        assert_eq!(
            content().to_plaintext(SNAP).expect("writes"),
            padded(&map(&entries()))
        );
    }

    #[test]
    fn the_snapshot_set_is_written_and_read_with_feature_bit_one() {
        // Format spec 14.1 key 3: `{-1 ref, -2 level, -3 count}`, present only with bit 1.
        let mut with_set = content();
        with_set.snapshot_set = Some(the_set(5));
        let plain = with_set.to_plaintext(SNAP).expect("writes");
        assert_eq!(plain, padded(&map(&with(&entries(), 3, set_entry(5)))));
        assert_eq!(
            RootContent::from_plaintext(&plain, SNAP),
            Ok(with_set.clone())
        );
        // Bit 1 with no snapshot yet is an empty set: the field is left out.
        let empty = content().to_plaintext(SNAP).expect("writes");
        assert_eq!(RootContent::from_plaintext(&empty, SNAP), Ok(content()));
        // The writer refuses what the reader refuses: a set without its bit.
        assert_eq!(
            with_set.to_plaintext(Features::EMPTY),
            Err(FormatError::Schema)
        );
    }

    #[test]
    fn the_snapshot_set_fields_and_its_count_bound_are_checked() {
        let read = |item: Vec<u8>| {
            RootContent::from_plaintext(&padded(&map(&with(&entries(), 3, item))), SNAP).map(|_| ())
        };
        assert_eq!(read(set_entry(MAX)), Ok(()));
        assert_eq!(read(set_entry(MAX + 1)), Err(FormatError::Limit));
        assert_eq!(read(set_entry(0)), Err(FormatError::ZeroValue));
        let no_epoch =
            cbor(&|e| BlobRef::new(blob_ref(3).blob_id, blob_ref(3).blob_hash, None).write(e));
        assert_eq!(
            read(map(&[(-1, no_epoch), (-2, uint(1)), (-3, uint(1))])),
            Err(FormatError::Schema),
            "a node is sealed under an epoch"
        );
        assert_eq!(
            read(map(&[(-2, uint(1)), (-3, uint(1))])),
            Err(FormatError::Schema)
        );
        assert_eq!(read(uint(1)), Err(FormatError::Schema));
        let mut over = content();
        over.snapshot_set = Some(the_set(MAX + 1));
        assert_eq!(over.to_plaintext(SNAP), Err(FormatError::Limit));
        over.snapshot_set = Some(the_set(0));
        assert_eq!(over.to_plaintext(SNAP), Err(FormatError::ZeroValue));
    }

    #[test]
    fn the_log_head_is_written_and_read_with_feature_bit_zero() {
        // Format spec 14.1 key 2: `{-1 seq, -2 hash}`.
        let mut with_head = content();
        with_head.log_head = Some(head(7, 5));
        let plain = with_head.to_plaintext(LOG).expect("writes");
        assert_eq!(
            plain,
            padded(&map(&with(&entries(), 2, head_entry(7, &[5; 32]))))
        );
        assert_eq!(RootContent::from_plaintext(&plain, LOG), Ok(with_head));
    }

    #[test]
    fn the_head_is_required_with_the_bit_and_refused_without_it_by_writer_and_reader() {
        // A root that sets bit 0 names the head of the log, else a backend could pass a root
        // that drops it for one that commits to nothing (FS-85).
        assert_eq!(content().to_plaintext(LOG), Err(FormatError::Schema));
        assert_eq!(
            RootContent::from_plaintext(&padded(&map(&entries())), LOG),
            Err(FormatError::Schema)
        );
        let mut with_head = content();
        with_head.log_head = Some(head(1, 1));
        assert_eq!(
            with_head.to_plaintext(Features::EMPTY),
            Err(FormatError::Schema)
        );
    }

    #[test]
    fn the_head_fields_are_checked_in_key_order() {
        let read = |item: Vec<u8>| {
            RootContent::from_plaintext(&padded(&map(&with(&entries(), 2, item))), LOG).map(|_| ())
        };
        assert_eq!(read(head_entry(0, &[1; 32])), Err(FormatError::ZeroValue));
        assert_eq!(read(head_entry(1, &[0; 32])), Err(FormatError::ZeroValue));
        assert_eq!(read(head_entry(1, &[1; 31])), Err(FormatError::Schema));
        assert_eq!(read(head_entry(1, &[1; 33])), Err(FormatError::Schema));
        assert_eq!(read(uint(1)), Err(FormatError::Schema));
        assert_eq!(
            read(vec![0xf6]),
            Err(FormatError::Schema),
            "null is no head"
        );
        assert_eq!(read(map(&[(-1, uint(1))])), Err(FormatError::Schema));
        assert_eq!(read(map(&[(-2, bstr(&[1; 32]))])), Err(FormatError::Schema));
        let text = cbor(&|e| e.text("1"));
        assert_eq!(
            read(map(&[(-1, text), (-2, bstr(&[1; 32]))])),
            Err(FormatError::Schema)
        );
        let critical = map(&[(-1, uint(1)), (-2, bstr(&[1; 32])), (-3, uint(1))]);
        assert_eq!(read(critical), Err(FormatError::UnknownCritical));
        // A non-critical key is ignored for meaning, as everywhere (FS-20).
        let ignored = map(&[(-1, uint(1)), (-2, bstr(&[1; 32])), (7, uint(1))]);
        assert_eq!(read(ignored), Ok(()));
        assert_eq!(read(head_entry(u64::MAX, &[1; 32])), Ok(()));
    }

    #[test]
    fn tree_roots_need_an_epoch_and_a_level_below_16() {
        let blob = |n: u8| cbor(&|e| blob_ref(n).write(e));
        let no_epoch = map(&[(-1, bstr(&[1; 32])), (-2, bstr(&[1; 32]))]);
        for key in [-1, -2, -3, -4, -7] {
            let reference = if key == -3 || key == -4 {
                cbor(&|e| located(3).write(e))
            } else {
                blob(2)
            };
            let level = |n| with(&entries(), key, tree_root(reference.clone(), n, 1));
            assert_eq!(read(&level(15)).map(|_| ()), Ok(()), "{key}");
            assert_eq!(read(&level(16)), Err(FormatError::Limit), "{key}");
            assert_eq!(read(&level(256)), Err(FormatError::Limit), "{key}");
        }
        assert_eq!(
            read(&with(&entries(), -2, tree_root(no_epoch, 0, 0))),
            Err(FormatError::Schema)
        );
        assert_eq!(
            read(&with(&entries(), -2, map(&[(-1, blob(1)), (-3, uint(1))]))),
            Err(FormatError::Schema)
        );
    }

    #[test]
    fn the_epoch_set_is_checked() {
        let item =
            |n: u64, h: Vec<u8>, state: u64| map(&[(-1, uint(n)), (-2, h), (-3, uint(state))]);
        let set = |items: &[Vec<u8>]| with(&entries(), -5, array(items));
        let good = bstr(&[11; 32]);
        for state in 1..=5 {
            assert_eq!(
                read(&set(&[item(1, good.clone(), state)])).map(|c| c.epochs.len()),
                Ok(1)
            );
        }
        for state in [0, 6] {
            assert_eq!(
                read(&set(&[item(1, good.clone(), state)])),
                Err(FormatError::Schema)
            );
        }
        assert_eq!(
            read(&set(&[item(0, good.clone(), 1)])),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(
            read(&set(&[item(1, bstr(&[0; 32]), 1)])),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(
            read(&set(&[item(1u64 << 32, good.clone(), 1)])),
            Err(FormatError::Schema)
        );
        let (one, two) = (item(1, good.clone(), 2), item(2, good, 1));
        assert_eq!(
            read(&set(&[two.clone(), one.clone()])),
            Err(FormatError::Schema)
        );
        assert_eq!(read(&set(&[one.clone(), one])), Err(FormatError::Schema));
        assert_eq!(read(&set(&[])).map(|c| c.epochs.len()), Ok(0));
    }

    #[test]
    fn counters_ids_and_names_are_checked() {
        assert_eq!(
            read(&with(&entries(), -6, uint(0))),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(
            read(&with(&entries(), -6, uint(1u64 << 32))),
            Err(FormatError::Schema)
        );
        let name = |n: u8, name: Vec<u8>| map(&[(-1, bstr(&[n; 16])), (-2, name)]);
        let text = |s: &str| cbor(&|e| e.text(s));
        let names = |items: &[Vec<u8>]| with(&entries(), 1, array(items));
        assert_eq!(
            read(&names(&[name(2, text("b")), name(1, text("a"))])),
            Err(FormatError::Schema)
        );
        assert_eq!(
            read(&names(&[name(1, text("a")), name(1, text("b"))])),
            Err(FormatError::Schema)
        );
        assert_eq!(
            read(&names(&[name(0, text("a"))])),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(
            read(&names(&[name(1, bstr(b"a"))])),
            Err(FormatError::Schema)
        );
        assert_eq!(
            read(&names(&[name(1, vec![0x61, 0x07])])),
            Err(FormatError::Schema)
        );
        assert_eq!(read(&names(&[])).map(|c| c.device_names.len()), Ok(0));
        let share =
            |id: Vec<u8>, at: Vec<u8>| with(&entries(), 5, array(&[map(&[(-1, id), (-2, at)])]));
        assert_eq!(
            read(&share(bstr(&[0; 16]), uint(1))),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(
            read(&share(bstr(&[1; 15]), uint(1))),
            Err(FormatError::Schema)
        );
        assert_eq!(
            read(&share(bstr(&[1; 16]), bstr(b"1"))),
            Err(FormatError::Schema)
        );
        assert_eq!(read(&share(bstr(&[1; 16]), uint(0))).map(|_| ()), Ok(()));
    }

    #[test]
    fn epoch_and_keyring_generation_are_read_at_the_top_of_32_bits_and_refused_above() {
        let top = u64::from(u32::MAX);
        let epochs = |n: u64| {
            with(
                &entries(),
                -5,
                array(&[map(&[(-1, uint(n)), (-2, bstr(&[11; 32])), (-3, uint(2))])]),
            )
        };
        assert_eq!(
            read(&epochs(top)).map(|c| c.epochs[0].epoch.get()),
            Ok(u32::MAX)
        );
        assert_eq!(read(&epochs(top + 1)), Err(FormatError::Schema));
        assert_eq!(
            read(&with(&entries(), -6, uint(top))).map(|c| c.keyring_gen.get()),
            Ok(u32::MAX)
        );
        assert_eq!(
            read(&with(&entries(), -6, uint(top + 1))),
            Err(FormatError::Schema)
        );
    }

    #[test]
    fn of_two_failures_in_the_map_the_key_first_in_byte_order_decides() {
        // FS-93: 1, 2, 3 and 5 encode as 0x01 to 0x05 and sort before -1 to -7 (0x20 to 0x26).
        let too_deep = tree_root(cbor(&|e| blob_ref(1).write(e)), 16, 1);
        let zero_name = array(&[map(&[(-1, bstr(&[0; 16])), (-2, cbor(&|e| e.text("a")))])]);
        let zero_share = array(&[map(&[(-1, bstr(&[0; 16])), (-2, uint(1))])]);
        let broken_tree = with(&entries(), -1, too_deep);
        assert_eq!(read(&broken_tree), Err(FormatError::Limit));
        assert_eq!(
            read(&with(&broken_tree, 1, zero_name.clone())),
            Err(FormatError::ZeroValue),
            "key 1 before key -1"
        );
        assert_eq!(
            read(&with(&broken_tree, 5, zero_share.clone())),
            Err(FormatError::ZeroValue),
            "key 5 before key -1"
        );
        let schema_name = array(&[map(&[(-1, bstr(&[1; 15])), (-2, cbor(&|e| e.text("a")))])]);
        assert_eq!(
            read(&with(&with(&broken_tree, 5, zero_share), 1, schema_name)),
            Err(FormatError::Schema),
            "key 1 before key 5"
        );
        // Key 2 without its feature bit (Schema) comes before key -1 as well.
        assert_eq!(
            read(&with(&with(&broken_tree, 1, zero_name), 2, uint(1))),
            Err(FormatError::ZeroValue),
            "key 1 before key 2"
        );
        assert_eq!(
            read(&with(&broken_tree, 2, uint(1))),
            Err(FormatError::Schema),
            "key 2 before key -1"
        );
    }

    #[test]
    fn a_writer_refuses_what_a_reader_rejects() {
        let refused = |edit: &dyn Fn(&mut RootContent)| {
            let mut bad = content();
            edit(&mut bad);
            bad.to_plaintext(Features::EMPTY)
        };
        assert_eq!(refused(&|c| c.index.level = 16), Err(FormatError::Limit));
        assert_eq!(
            refused(&|c| c.key_table.level = 16),
            Err(FormatError::Limit)
        );
        assert_eq!(
            refused(&|c| c.key_table.reference.epoch = None),
            Err(FormatError::Schema)
        );
        assert_eq!(refused(&|c| c.epochs.reverse()), Err(FormatError::Schema));
        assert_eq!(
            refused(&|c| c.device_names.reverse()),
            Err(FormatError::Schema)
        );
        assert_eq!(
            refused(&|c| c.device_names[0].name = "a\nb".to_owned()),
            Err(FormatError::Schema)
        );
        assert!(refused(&|_| ()).is_ok());
    }

    #[test]
    fn debug_leaves_the_device_names_out() {
        let shown = format!("{:?}", content());
        assert!(!shown.contains("laptop"), "{shown}");
    }

    /// A padded sealed part whose superseded list is `over`'s, written without the cap.
    fn plain_without_the_cap(over: &RootContent) -> Vec<u8> {
        let mut encoder = Encoder::new();
        encoder
            .map(|map| {
                map.entry(-1, |e| write_tree_root(e, &TreeRoot::from(over.index)))?;
                map.entry(-2, |e| write_tree_root(e, &over.key_table))?;
                map.entry(-3, |e| write_tree_root(e, &over.location))?;
                map.entry(-4, |e| write_tree_root(e, &over.pack_table))?;
                map.entry(-5, |e| e.array(|_| Ok(())))?;
                map.entry(-6, |e| {
                    e.uint(u64::from(over.keyring_gen.get()));
                    Ok(())
                })?;
                map.entry(1, |e| e.array(|_| Ok(())))?;
                map.entry(5, |e| {
                    e.array(|e| {
                        for share in &over.superseded_share_sets {
                            e.map(|m| {
                                m.entry(-1, |e| {
                                    e.bytes(share.share_set_id.as_bytes());
                                    Ok(())
                                })?;
                                m.entry(-2, |e| {
                                    e.uint(share.superseded_at);
                                    Ok(())
                                })
                            })?;
                        }
                        Ok(())
                    })
                })
            })
            .expect("map");
        padded(&encoder.finish(&Limits::FORMAT_0).expect("one item"))
    }

    #[test]
    fn device_names_and_superseded_share_sets_are_capped_on_write_and_read() {
        // A count with an exact error (`Limit`) bounds what grows, on both sides.
        let with_counts = |names: usize, sets: usize| {
            let mut sample = content();
            sample.device_names = (1..=names)
                .map(|n| DeviceName {
                    device_id: DeviceId::try_from_bytes({
                        let mut id = [0u8; 16];
                        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
                        id
                    })
                    .expect("non-zero"),
                    name: "d".to_owned(),
                })
                .collect();
            sample.superseded_share_sets = (1..=sets)
                .map(|n| SupersededShareSet {
                    share_set_id: ShareSetId::try_from_bytes({
                        let mut id = [0u8; 16];
                        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
                        id
                    })
                    .expect("non-zero"),
                    superseded_at: n as u64,
                })
                .collect();
            sample
        };
        let round_trip = |sample: &RootContent| {
            let plain = sample.to_plaintext(Features::EMPTY)?;
            RootContent::from_plaintext(&plain, Features::EMPTY)
        };
        for (names, sets, expected) in [
            (MAX_DEVICE_NAMES, MAX_SUPERSEDED_SHARE_SETS, Ok(())),
            (MAX_DEVICE_NAMES + 1, 0, Err(FormatError::Limit)),
            (0, MAX_SUPERSEDED_SHARE_SETS + 1, Err(FormatError::Limit)),
        ] {
            assert_eq!(
                round_trip(&with_counts(names, sets)).map(|_| ()),
                expected,
                "{names} {sets}"
            );
        }
        // A file that has one more than the cap is refused by the reader whatever wrote it.
        let mut over = with_counts(0, MAX_SUPERSEDED_SHARE_SETS);
        let one_more = SupersededShareSet {
            share_set_id: ShareSetId::try_from_bytes([0xee; 16]).expect("non-zero"),
            superseded_at: u64::MAX,
        };
        over.superseded_share_sets.push(one_more);
        over.superseded_share_sets
            .sort_by_key(|set| set.superseded_at);
        let plain = plain_without_the_cap(&over);
        assert_eq!(
            RootContent::from_plaintext(&plain, Features::EMPTY).map(|_| ()),
            Err(FormatError::Limit)
        );
        // Pruning keeps the newest and drops the oldest, so a long-lived vault can go on.
        let mut pruned = with_counts(0, MAX_SUPERSEDED_SHARE_SETS);
        pruned.push_superseded(one_more);
        assert_eq!(
            pruned.superseded_share_sets.len(),
            MAX_SUPERSEDED_SHARE_SETS
        );
        assert_eq!(pruned.superseded_share_sets.last(), Some(&one_more));
        assert_eq!(
            pruned
                .superseded_share_sets
                .first()
                .map(|s| s.superseded_at),
            Some(2)
        );
        assert!(round_trip(&pruned).is_ok());
    }
    #[test]
    fn the_epoch_set_is_capped_on_write_and_read() {
        let with_epochs = |n: usize| {
            let mut sample = content();
            sample.epochs = (1..=u8::try_from(n).expect("small"))
                .map(|e| EpochEntry {
                    epoch: epoch(u32::from(e)),
                    file_hash: hash(e),
                    state: if usize::from(e) == n {
                        EpochState::Active
                    } else {
                        EpochState::Retired
                    },
                })
                .collect();
            sample
        };
        let round_trip = |sample: &RootContent| {
            let plain = sample.to_plaintext(Features::EMPTY)?;
            RootContent::from_plaintext(&plain, Features::EMPTY)
        };
        assert!(round_trip(&with_epochs(MAX_EPOCHS)).is_ok());
        // The writer refuses on its own, before any reader sees the file.
        assert_eq!(
            with_epochs(MAX_EPOCHS + 1)
                .to_plaintext(Features::EMPTY)
                .map(|_| ()),
            Err(FormatError::Limit)
        );
        assert_eq!(
            round_trip(&with_epochs(MAX_EPOCHS + 1)).map(|_| ()),
            Err(FormatError::Limit)
        );
        // A reader refuses the 65th entry of a file whatever wrote it, before it reads that entry.
        let over = with_epochs(MAX_EPOCHS + 1);
        let mut encoder = Encoder::new();
        encoder
            .array(|e| {
                for entry in &over.epochs {
                    e.map(|m| {
                        m.entry(-1, |e| {
                            e.uint(u64::from(entry.epoch.get()));
                            Ok(())
                        })?;
                        m.entry(-2, |e| {
                            e.bytes(entry.file_hash.as_bytes());
                            Ok(())
                        })?;
                        m.entry(-3, |e| {
                            e.uint(entry.state.code());
                            Ok(())
                        })
                    })?;
                }
                Ok(())
            })
            .expect("array");
        let bytes = encoder.finish(&Limits::FORMAT_0).expect("one item");
        let document = Document::parse(&bytes, &Limits::FORMAT_0).expect("decodes");
        assert_eq!(
            read_epochs(document.root()).map(|_| ()),
            Err(FormatError::Limit)
        );
    }
}
