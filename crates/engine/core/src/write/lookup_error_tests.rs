//! A lookup in the location tree has three answers that must stay three: found, not found
//! (`Ok(None)`) and an error. Only the first two may decide anything about reuse, and "not found"
//! is safe only for a blob this commit stored itself (FS-91).

use std::collections::BTreeMap;

use crypthix_crypto::hash::Hash32;
use crypthix_types::backend::ReadMode;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch};

use crate::blob::{MetaKind, ObjectClass};
use crate::error::{ReadError, WriteError};
use crate::index::EntryKind;
use crate::pack::LocKey;
use crate::read::{TreeRoots, VaultReader};
use crate::table::{BlobRef, LocationEntry, PackTable};
use crate::test_vault::{committed, path, put_owned};
use crate::write::candidate_tests::{entries, marked, reader, some_file};
use crate::write::reuse::{Absent, Gate};
use crate::write::{Base, Change};

type Stored = BTreeMap<Vec<u8>, Option<LocationEntry>>;

fn format(error: FormatError) -> Result<bool, ReadError> {
    Err(ReadError::Format(error))
}

fn random_ref(byte: u8) -> BlobRef {
    BlobRef {
        blob_id: BlobId::try_from_bytes([byte; 32]).expect("non-zero"),
        blob_hash: Hash32::try_from_bytes([byte; 32]).expect("non-zero"),
        epoch: Epoch::try_new(1).ok(),
    }
}

/// What one test of the lookups needs: a vault whose root lists candidates, and the keys of a
/// real manifest and a real chunk.
struct World {
    vault: crate::test_vault::TestVault,
    backend: crypthix_testkit::MemoryBackend,
    root: crate::root::OpenedRoot,
    manifest: LocKey,
    chunk: LocKey,
}

fn world() -> World {
    let (vault, backend, root) = marked(300);
    let read = reader(&vault, &backend, &root);
    let Some(entry) = read.entry(b"a/file").expect("reads") else {
        panic!("the file is there");
    };
    let EntryKind::File(file) = entry.kind() else {
        panic!("a file");
    };
    let manifest = LocKey::meta(0x02, &file.manifest_ref.blob_id).expect("a key");
    let chunks = vault.manifest_of(&backend, &root, "a/file").chunks;
    let chunk = LocKey::data(&file.object_id, &chunks[0].blob_id);
    drop(read);
    World {
        vault,
        backend,
        root,
        manifest,
        chunk,
    }
}

impl World {
    fn gate(&self) -> Gate {
        let read = reader(&self.vault, &self.backend, &self.root);
        let tree = self.root.gc_candidates().expect("names a tree");
        Gate::Candidates(read.candidates(Some(tree), 1_000).expect("reads"))
    }

    /// A reader whose location tree names an epoch that the ring does not hold.
    fn blind(&self) -> VaultReader<'_> {
        let mut roots = TreeRoots::from(&self.root);
        roots.location.reference.reference.epoch = Epoch::try_new(9).ok();
        VaultReader::open(
            &self.backend,
            &self.vault.ring,
            roots,
            crypthix_types::backend::ReadMode::Uncached,
            None,
        )
        .expect("opens")
    }
}

/// The commit's record holds a blob only if the entry under its key is that blob's own: an entry
/// of another blob under the key (which the writer never makes) does not make a blob "stored".
#[test]
fn a_record_entry_of_another_blob_under_a_key_does_not_make_that_blob_stored() {
    let one = LocKey::meta(0x03, &BlobId::try_from_bytes([1; 32]).expect("non-zero")).expect("key");
    let other =
        LocKey::meta(0x03, &BlobId::try_from_bytes([2; 32]).expect("non-zero")).expect("key");
    let entry = |loc_key: &LocKey| LocationEntry {
        loc_key: loc_key.clone(),
        pack_id: crypthix_types::id::PackId::try_from_bytes([3; 16]).expect("non-zero"),
    };
    let mut stored = Stored::new();
    stored.insert(one.as_bytes().to_vec(), Some(entry(&one)));
    stored.insert(other.as_bytes().to_vec(), Some(entry(&one)));
    assert!(Absent::SafeIfStored(&stored).stored(&one), "its own entry");
    assert!(
        !Absent::SafeIfStored(&stored).stored(&other),
        "another blob's entry under its key"
    );
    stored.insert(other.as_bytes().to_vec(), None);
    assert!(
        !Absent::SafeIfStored(&stored).stored(&other),
        "a removed entry"
    );
    assert!(!Absent::Error.stored(&one) && !Absent::Avoid.stored(&one));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn an_epoch_the_ring_does_not_hold_is_an_error_for_every_caller_and_never_safe() {
    let world = world();
    let blind = world.blind();
    let gate = world.gate();
    let Gate::Candidates(set) = &gate else {
        panic!("a gate with candidates");
    };
    let missing = format(FormatError::MissingKey);
    let index = *world.root.index();
    assert_eq!(
        blind.node_pack_has_candidate(set, MetaKind::Index, &index.reference),
        missing,
        "an index node"
    );
    assert_eq!(
        blind.node_pack_has_candidate(set, MetaKind::KeyTable, &world.root.key_table().reference),
        missing,
        "a key-table node"
    );
    // The commit's own record of its blobs never turns an error into "safe", also not for the
    // blob it holds.
    let mut stored = Stored::new();
    stored.insert(
        world.manifest.as_bytes().to_vec(),
        Some(LocationEntry {
            loc_key: world.manifest.clone(),
            pack_id: crypthix_types::id::PackId::try_from_bytes([3; 16]).expect("non-zero"),
        }),
    );
    for absent in [Absent::Error, Absent::SafeIfStored(&stored)] {
        assert_eq!(
            gate.blob_avoided(&blind, &world.manifest, absent),
            missing,
            "a manifest on rename"
        );
    }
    assert_eq!(
        gate.blob_avoided(&blind, &world.chunk, Absent::Avoid),
        missing,
        "a chunk"
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_blob_the_base_tree_does_not_hold_is_an_exact_error_unless_this_commit_stored_it() {
    let world = world();
    let read = reader(&world.vault, &world.backend, &world.root);
    let gate = world.gate();
    let Gate::Candidates(set) = &gate else {
        panic!("a gate with candidates");
    };
    // A node of the base tree with no entry (a damaged location tree): `Binding`, never a yes.
    for kind in [MetaKind::Index, MetaKind::KeyTable] {
        assert_eq!(
            read.node_pack_has_candidate(set, kind, &random_ref(7)),
            format(FormatError::Binding),
            "{kind:?}"
        );
    }
    // A base manifest with no entry.
    let lost = LocKey::meta(0x02, &random_ref(8).blob_id).expect("a key");
    let mut stored = Stored::new();
    for absent in [Absent::Error, Absent::SafeIfStored(&stored)] {
        assert_eq!(
            gate.blob_avoided(&read, &lost, absent),
            format(FormatError::Binding)
        );
    }
    // A removal in the record is not a blob that was stored.
    stored.insert(lost.as_bytes().to_vec(), None);
    assert_eq!(
        gate.blob_avoided(&read, &lost, Absent::SafeIfStored(&stored)),
        format(FormatError::Binding)
    );
    // The blob the commit itself stored, exactly: safe, in a pack that is new.
    stored.insert(
        lost.as_bytes().to_vec(),
        Some(LocationEntry {
            loc_key: lost.clone(),
            pack_id: crypthix_types::id::PackId::try_from_bytes([4; 16]).expect("non-zero"),
        }),
    );
    assert_eq!(
        gate.blob_avoided(&read, &lost, Absent::SafeIfStored(&stored)),
        Ok(false)
    );
    // Another blob is not covered by it.
    let other = LocKey::meta(0x02, &random_ref(9).blob_id).expect("a key");
    assert_eq!(
        gate.blob_avoided(&read, &other, Absent::SafeIfStored(&stored)),
        format(FormatError::Binding)
    );
    // A chunk of an earlier version with no entry is not reused: it is stored again.
    let chunk = LocKey::data(
        &crypthix_types::id::ObjectId::try_from_bytes([5; 16]).expect("non-zero"),
        &random_ref(6).blob_id,
    );
    assert_eq!(gate.blob_avoided(&read, &chunk, Absent::Avoid), Ok(true));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_pack_the_table_does_not_list_is_never_safe_and_a_listed_one_is_told_by_its_shards() {
    let world = world();
    let mut read = reader(&world.vault, &world.backend, &world.root);
    let gate = world.gate();
    let Gate::Candidates(set) = &gate else {
        panic!("a gate with candidates");
    };
    // Listed, and not a candidate: reusable.
    assert_eq!(
        gate.blob_avoided(&read, &world.manifest, Absent::Error),
        Ok(false)
    );
    let without = |read: &VaultReader<'_>, key: &LocKey| {
        let pack_id = read
            .location_tree()
            .expect("the tree")
            .pack_of(key)
            .expect("located");
        let kept: Vec<_> = read
            .pack_records()
            .map(|record| record.expect("reads"))
            .filter(|record| record.pack_id != pack_id)
            .collect();
        PackTable::from_records(kept).expect("a table")
    };
    // A data pack the table does not list: the chunk in it is never reused.
    read.table = without(&read, &world.chunk);
    for absent in [
        Absent::Error,
        Absent::Avoid,
        Absent::SafeIfStored(&Stored::new()),
    ] {
        assert_eq!(
            gate.blob_avoided(&read, &world.chunk, absent),
            Ok(true),
            "an unlisted data pack"
        );
    }
    // The shared meta pack also holds the location tree's own nodes: with it unlisted, the
    // lookup itself fails, and that error is passed on, never read as "not a candidate".
    let mut read = reader(&world.vault, &world.backend, &world.root);
    read.table = without(&read, &world.manifest);
    let answer = gate.blob_avoided(&read, &world.manifest, Absent::Error);
    assert!(
        matches!(answer, Err(ReadError::Format(_))),
        "an unlisted meta pack: {answer:?}"
    );
    let _ = (set, entries(0..1));
}

fn put_then_rename() -> Vec<Change<'static>> {
    vec![
        put_owned("x/new", ObjectClass::Ordinary, b"fresh".to_vec()),
        Change::Rename {
            from: path("x/new"),
            to: path("x/moved"),
        },
    ]
}

fn assert_moved(world: &World, next: &[u8]) {
    let root = world.vault.open_root(
        next,
        &crate::root::LastAccepted::Root(world.root.accepted()),
    );
    let paths = world.vault.paths(&world.backend, &root);
    assert!(paths.contains(&"x/moved".to_owned()), "{paths:?}");
    assert!(!paths.contains(&"x/new".to_owned()), "{paths:?}");
    assert_eq!(
        world
            .vault
            .read_file(&world.backend, &root, "x/moved", ReadMode::Uncached, None)
            .expect("reads"),
        b"fresh"
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_file_put_and_renamed_in_one_commit_works_with_an_open_gate() {
    let world = world();
    // A base with no list: the gate is open.
    let backend = crypthix_testkit::MemoryBackend::new();
    let first = world
        .vault
        .commit_to(&backend, Base::Empty, some_file())
        .expect("commits");
    let open = world
        .vault
        .open_root(&committed(first), &crate::root::LastAccepted::Nothing);
    let next = committed(
        world
            .vault
            .commit_to(&backend, Base::After(&open), put_then_rename())
            .expect("an open gate keeps the manifest it just stored"),
    );
    let root = world
        .vault
        .open_root(&next, &crate::root::LastAccepted::Root(open.accepted()));
    assert_eq!(
        world
            .vault
            .read_file(&backend, &root, "x/moved", ReadMode::Uncached, None)
            .expect("reads"),
        b"fresh"
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_file_put_and_renamed_in_one_commit_works_with_the_list_carried_over() {
    let world = world();
    let next = committed(
        world
            .vault
            .commit_to(&world.backend, Base::After(&world.root), put_then_rename())
            .expect("the manifest it stored itself is in a new pack, never a candidate"),
    );
    assert_moved(&world, &next);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_file_put_and_renamed_in_one_commit_works_when_the_commit_changes_the_list() {
    let world = world();
    // A marking commit keeps the safe rule for everything of the base; a manifest it stored
    // itself is in a new pack and needs no candidate check.
    let next = committed(
        world
            .vault
            .commit_marked(
                &world.backend,
                Base::After(&world.root),
                put_then_rename(),
                &entries(0..5),
            )
            .expect("an own manifest may move"),
    );
    assert_moved(&world, &next);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn renaming_a_file_of_the_base_while_the_list_changes_stays_refused() {
    let world = world();
    let result = world.vault.commit_marked(
        &world.backend,
        Base::After(&world.root),
        vec![Change::Rename {
            from: path("a/file"),
            to: path("a/other"),
        }],
        &entries(0..5),
    );
    assert!(matches!(result, Err(WriteError::Candidate)), "{result:?}");
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn reading_a_blob_for_reuse_tells_a_missing_entry_from_an_error() {
    let world = world();
    let read = reader(&world.vault, &world.backend, &world.root);
    let len = world
        .vault
        .manifest_of(&world.backend, &world.root, "a/file")
        .chunks[0]
        .ct_len;
    assert!(matches!(read.read_blob(&world.chunk, len), Ok(Some(_))));
    // No entry in the location tree: nothing to give, not an error.
    let lost = LocKey::data(
        &crypthix_types::id::ObjectId::try_from_bytes([5; 16]).expect("non-zero"),
        &random_ref(6).blob_id,
    );
    assert_eq!(read.read_blob(&lost, len), Ok(None));
    // A key the ring lacks is an error.
    assert_eq!(
        world.blind().read_blob(&world.chunk, len),
        Err(ReadError::Format(FormatError::MissingKey))
    );
}
