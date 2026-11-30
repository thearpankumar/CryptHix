//! A location tree whose inner root has short children, read with hostile bytes (FS-58, T-47,
//! T-86, T-39): the form of a child that lies in the pack of its node.
//!
//! Two leaves and their parent sit in one pack, the leaves first, and the parent names them by
//! `short-ref`. The table of packs lists that pack and the pack the leaves' entries name. The
//! variants a hostile writer with a signing key can make are built here: the parent's CBOR
//! edited and sealed again, a root reference edited, two shard files swapped and the parent laid
//! before or between its children. A read either fails with one of the cross-check errors or
//! gives exactly the entries that were written.

use std::collections::HashMap;
use std::sync::OnceLock;

use crypthix_core::blob::{MetaContext, MetaKey, MetaKind, seal_meta_blob};
use crypthix_core::error::ReadError;
use crypthix_core::pack::{LocKey, PackKind};
use crypthix_core::table::{
    BlobRef, EpochKeys, LocatedRef, LocatedSource, LocationEntry, PackReader, PackTable,
};
use crypthix_core::tree::{TreeEntry, TreeReader, TreeRoot};
use crypthix_crypto::key::KdfKey;
use crypthix_types::cbor::Encoder;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch, PackId, ShardId, VaultId};

use crate::table_load::{edited as flipped, encode, id16, one_node, pack_of, ring, sample_record};

/// The sealed bytes of a node and its ID.
struct Sealed {
    blob_id: BlobId,
    bytes: Vec<u8>,
}

/// What a variant stored.
struct Built {
    files: HashMap<ShardId, Vec<u8>>,
    table_root: TreeRoot<LocatedRef>,
    location_root: TreeRoot<LocatedRef>,
    shared_shard: ShardId,
    table_shard: ShardId,
    /// Whether the parent's CBOR is as it was written before the edits (the same bytes).
    unchanged: bool,
}

/// The pack of the leaves and the parent, and the pack their entries name.
const SHARED: u8 = 2;
const NAMED: u8 = 3;

fn epoch() -> Epoch {
    Epoch::try_new(1).expect("non-zero")
}

fn location_key() -> MetaKey {
    let kek = KdfKey::from_bytes([5; 32]).expect("non-zero key");
    let vault = VaultId::try_from_bytes([1; 16]).expect("non-zero ID");
    MetaKey::derive(&kek, MetaContext::new(vault, MetaKind::Location, epoch())).expect("derives")
}

fn wanted() -> [LocKey; 2] {
    [0x02u8, 0x03].map(|kind| {
        LocKey::meta(
            kind,
            &BlobId::try_from_bytes([kind + 20; 32]).expect("non-zero"),
        )
        .expect("kind")
    })
}

fn node(level: u64, items: impl FnOnce(&mut Encoder) -> Result<(), FormatError>) -> Vec<u8> {
    encode(|e| {
        e.map(|map| {
            map.entry(-1, |e| {
                e.uint(level);
                Ok(())
            })?;
            map.entry(-2, |e| e.array(items))
        })
    })
}

fn seal(key: &MetaKey, cbor: &[u8]) -> Sealed {
    let sealed = seal_meta_blob(key, cbor).expect("seals");
    Sealed {
        blob_id: *sealed.blob_id(),
        bytes: sealed.sealed().to_vec(),
    }
}

/// Where the blobs go: 0 leaves then parent, 1 parent first, 2 parent between the leaves.
fn order(layout: u8) -> [usize; 3] {
    match layout {
        0 => [0, 1, 2],
        1 => [2, 0, 1],
        _ => [0, 2, 1],
    }
}

/// The sealed parent and where each of the three blobs lies (leaf 0, leaf 1, parent), with whether
/// the edits left its CBOR as written. The parent's length depends on the offsets in it, which
/// depend on its place: the fixed point is found in a few rounds.
fn parent_node(layout: u8, leaves: &[Sealed], parent_edits: &[u8]) -> ([u64; 3], Sealed, bool) {
    let key = location_key();
    let wanted = wanted();
    let mut parent_len = 600usize;
    let mut unchanged = true;
    let mut parent = Vec::new();
    for _ in 0..6 {
        let sizes = [leaves[0].bytes.len(), leaves[1].bytes.len(), parent_len];
        let mut at = [0u64; 3];
        let mut next = 0u64;
        for index in order(layout) {
            at[index] = next;
            next += sizes[index] as u64;
        }
        let placeholder = sample_record();
        let cbor = node(1, |e| {
            for (index, loc_key) in wanted.iter().enumerate() {
                let leaf = &leaves[index];
                e.map(|map| {
                    map.entry(-1, |e| {
                        e.bytes(loc_key.as_bytes());
                        Ok(())
                    })?;
                    map.entry(-2, |e| {
                        let reference =
                            BlobRef::to_sealed(leaf.blob_id, &leaf.bytes, Some(epoch()));
                        LocatedRef::new(
                            reference,
                            placeholder.clone(),
                            at[index],
                            sizes[index] as u64,
                        )
                        .write_short(e)
                    })?;
                    map.entry(-3, |e| {
                        e.uint(1);
                        Ok(())
                    })
                })?;
            }
            Ok(())
        });
        let edited = flipped_or_same(&cbor, parent_edits);
        unchanged = edited == cbor;
        let sealed = seal(&key, &edited);
        let done = sealed.bytes.len() == parent_len;
        parent_len = sealed.bytes.len();
        parent = vec![(at, sealed)];
        if done {
            break;
        }
    }
    let (at, parent) = parent.pop().expect("built");
    (at, parent, unchanged)
}

/// The variant: the parent's CBOR edited by `parent_edits` after it was written (nothing if
/// empty), the blobs in `layout`.
fn build(layout: u8, parent_edits: &[u8]) -> Built {
    let key = location_key();
    let epoch_keys = EpochKeys::derive(
        &KdfKey::from_bytes([5; 32]).expect("non-zero key"),
        VaultId::try_from_bytes([1; 16]).expect("non-zero ID"),
        epoch(),
    )
    .expect("derives");
    let wanted = wanted();
    let leaves: Vec<Sealed> = wanted
        .iter()
        .map(|loc_key| {
            let entry = LocationEntry {
                loc_key: loc_key.clone(),
                pack_id: id16(NAMED),
            };
            seal(&key, &node(0, |e| entry.write(e)))
        })
        .collect();
    let (at, parent, unchanged) = parent_node(layout, &leaves, parent_edits);
    let blobs = [&leaves[0], &leaves[1], &parent];
    let in_order: Vec<(LocKey, Vec<u8>)> = order(layout)
        .iter()
        .map(|index| {
            let blob = blobs[*index];
            (
                LocKey::meta(MetaKind::Location.code(), &blob.blob_id).expect("kind"),
                blob.bytes.clone(),
            )
        })
        .collect();
    let (record_shared, shard_shared) = pack_of(SHARED, 2, PackKind::Meta, &in_order, &epoch_keys);
    let (record_named, _) = pack_of(
        NAMED,
        3,
        PackKind::Meta,
        &[(
            LocKey::meta(0x02, &BlobId::try_from_bytes([9; 32]).expect("non-zero")).expect("kind"),
            vec![9; 100],
        )],
        &epoch_keys,
    );
    let records = vec![record_shared.clone(), record_named];
    let table_key = MetaKey::derive(
        &KdfKey::from_bytes([5; 32]).expect("non-zero key"),
        MetaContext::new(
            VaultId::try_from_bytes([1; 16]).expect("non-zero ID"),
            MetaKind::PackTable,
            epoch(),
        ),
    )
    .expect("derives");
    let (table_ref, table_sealed, table_len) = one_node(records, &table_key);
    let (record_table, shard_table) = pack_of(
        1,
        1,
        PackKind::Meta,
        &[(
            LocKey::meta(MetaKind::PackTable.code(), &table_ref.blob_id).expect("kind"),
            table_sealed,
        )],
        &epoch_keys,
    );
    let table_root = TreeRoot::new(
        LocatedRef::new(table_ref, record_table.clone(), 0, table_len),
        0,
        2,
    );
    let root_ref = BlobRef::to_sealed(parent.blob_id, &parent.bytes, Some(epoch()));
    let location_root = TreeRoot::new(
        LocatedRef::new(
            root_ref,
            record_shared.clone(),
            at[2],
            parent.bytes.len() as u64,
        ),
        1,
        2,
    );
    let shared_shard = record_shared.shard_ids[0];
    let table_shard = record_table.shard_ids[0];
    Built {
        files: HashMap::from([(shared_shard, shard_shared), (table_shard, shard_table)]),
        table_root,
        location_root,
        shared_shard,
        table_shard,
        unchanged,
    }
}

fn flipped_or_same(cbor: &[u8], edits: &[u8]) -> Vec<u8> {
    if edits.len() < 4 {
        cbor.to_vec()
    } else {
        flipped(cbor, edits)
    }
}

/// Reads the table, then the packs of both wanted keys through the tree.
fn read(built: &Built, files: &HashMap<ShardId, Vec<u8>>) -> Result<Vec<PackId>, ReadError> {
    read_with(built.table_root.clone(), built.location_root.clone(), files)
}

fn read_with(
    table_root: TreeRoot<LocatedRef>,
    location_root: TreeRoot<LocatedRef>,
    files: &HashMap<ShardId, Vec<u8>>,
) -> Result<Vec<PackId>, ReadError> {
    let source = |id: &ShardId| files.get(id).cloned().ok_or(ReadError::NotFound);
    let table = PackTable::load(table_root, ring(), source)?;
    let located = LocatedSource::new(
        PackReader::new(ring(), |id: &ShardId| {
            files.get(id).cloned().ok_or(ReadError::NotFound)
        }),
        MetaKind::Location,
        Some(&table),
    );
    let mut tree = TreeReader::<LocationEntry, LocatedRef, _>::new(location_root, ring(), located)?;
    wanted().iter().map(|key| tree.pack_of(key)).collect()
}

fn built_intact() -> &'static Built {
    static BUILT: OnceLock<Built> = OnceLock::new();
    BUILT.get_or_init(|| build(0, &[]))
}

fn expected() -> Vec<PackId> {
    vec![id16(NAMED); 2]
}

/// What a read of damaged bytes may fail with: a format error of any rule (a writer with a
/// signing key seals whatever bytes it likes, so the node's CBOR can break any of them), or a
/// shard that is not there; never a sequence or backend error.
fn allowed(error: ReadError) -> bool {
    matches!(error, ReadError::NotFound | ReadError::Format(_))
}

/// The tree with short children reads, to the entries that were written.
///
/// # Panics
///
/// If it does not.
pub(crate) fn intact() {
    let built = built_intact();
    assert_eq!(read(built, &built.files), Ok(expected()));
}

/// The damaged variant `mode` (4 to 7) with `edits`.
///
/// # Panics
///
/// If a read fails with an error other than the cross-checks give, or reads anything but the
/// entries that were written.
pub(crate) fn edited(mode: u8, edits: &[u8]) {
    let built_here;
    let (built, files, same): (&Built, HashMap<ShardId, Vec<u8>>, bool) = match mode {
        4 => {
            built_here = build(0, edits);
            (&built_here, built_here.files.clone(), built_here.unchanged)
        }
        5 => {
            let built = built_intact();
            let bytes = encode(|e| built.location_root.reference.write(e));
            let Ok(reference) = LocatedRef::decode(&flipped(&bytes, edits)) else {
                return;
            };
            let same = reference == built.location_root.reference;
            let root = TreeRoot::new(reference, 1, 2);
            match read_with(built.table_root.clone(), root, &built.files) {
                Ok(found) => assert!(
                    same && found == expected(),
                    "a changed root read: {found:?}"
                ),
                Err(error) => assert!(allowed(error), "{error:?}"),
            }
            return;
        }
        6 => {
            // Swap the two shard files: the names no longer match the contents.
            let built = built_intact();
            let mut files = built.files.clone();
            let (a, b) = (built.shared_shard, built.table_shard);
            let (fa, fb) = (files[&a].clone(), files[&b].clone());
            files.insert(a, fb);
            files.insert(b, fa);
            (built, files, false)
        }
        _ => {
            // The parent before its children, or between them.
            built_here = build(1 + edits[0] % 2, &[]);
            (&built_here, built_here.files.clone(), false)
        }
    };
    match read(built, &files) {
        Ok(found) => {
            assert!(same, "a damaged tree read: {found:?}");
            assert_eq!(found, expected());
        }
        Err(error) => {
            assert!(allowed(error), "{error:?}");
            if mode == 7 {
                // A child at or after its parent's place is refused as `Layout`.
                assert_eq!(error, ReadError::Format(FormatError::Layout), "{error:?}");
            }
        }
    }
}
