//! A node that changes on the medium after the commit read it stops the commit: the final check
//! reads the medium again, with caches made for it, and nothing the commit's own lookups kept
//! can answer it (FS-88). A test that only counts the nodes in the caches would not see the
//! caches swapped; this one does, since a swapped cache answers from what it kept and the
//! damage is never read.

use std::sync::Arc;

use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{Backend, PutMode, PutOutcome};
use crypthix_types::store_key::StoreKey;

use crate::blob::ObjectClass;
use crate::pack::PackKind;
use crate::root::LastAccepted;
use crate::test_vault::{TestVault, committed, noise, path, put_owned};
use crate::write::{Base, Change};

/// A vault of several files whose commit of one new file and one folder is run with `damage`
/// done to the medium when the final check begins.
fn commit_after(damage: impl FnOnce(&Arc<MemoryBackend>, &[StoreKey]) + 'static) -> bool {
    let vault = TestVault::new();
    let backend = Arc::new(MemoryBackend::new());
    let base = committed(
        vault
            .commit_to(
                &*backend,
                Base::Empty,
                (0..30u8)
                    .map(|n| {
                        put_owned(
                            &format!("d/f{n:02}"),
                            ObjectClass::Ordinary,
                            noise(900, n.into()),
                        )
                    })
                    .collect(),
            )
            .expect("commits"),
    );
    let root = vault.open_root(&base, &LastAccepted::Nothing);
    // The packs of the base that hold nodes and manifests.
    let meta: Vec<StoreKey> = vault
        .pack_records(&*backend, &root)
        .iter()
        .filter(|record| record.pack_kind == PackKind::Meta)
        .flat_map(|record| record.shard_ids.iter().map(|id| StoreKey::Shard(*id)))
        .collect();
    assert!(!meta.is_empty(), "the base has packs of nodes");
    let held = Arc::clone(&backend);
    crate::fault::before_final_check(move || damage(&held, &meta));
    let changes: Vec<Change<'static>> = vec![
        put_owned("d/new", ObjectClass::Ordinary, noise(900, 99)),
        Change::MakeDirectory(path("e")),
    ];
    vault
        .commit_to(&*backend, Base::After(&root), changes)
        .is_ok()
}

/// Every pack of nodes of the base is damaged when the check starts: the commit read them all
/// before, and the check reads them from the medium and finds them wrong.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_node_changed_on_the_medium_after_the_commit_read_it_stops_the_commit() {
    assert!(
        !commit_after(|backend, keys| {
            for key in keys {
                let mut bytes = backend.file(key).expect("stored");
                let middle = bytes.len() / 2;
                bytes[middle] ^= 1;
                let put = backend.put(key, &bytes, PutMode::Replace);
                assert_eq!(put, Ok(PutOutcome::Created));
            }
        }),
        "the commit went through on nodes the medium no longer holds"
    );
}

/// With the medium left alone the same commit succeeds, so the refusal is the damage's.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_same_commit_with_the_medium_unchanged_succeeds() {
    assert!(commit_after(|_, _| {}));
}
