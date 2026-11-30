//! A commit's number of objects is not limited by the pool of protected key memory: the keys a
//! commit holds for its manifests are held wrapped and opened again when each manifest is checked
//! (FS-87, M-44, T-31). This test file has its own process, so it can give the pool a few pages.

mod vault;

use crypthix_core::blob::ObjectClass;
use crypthix_core::root::LastAccepted;
use crypthix_core::write::{Base, Change};
use crypthix_crypto::secure_mem::{self, Config};
use crypthix_testkit::MemoryBackend;
use vault::{TestVault, committed, put_owned};

/// 8 pages of 4,096 bytes are 1,024 slots of 32 bytes.
const SLOTS: usize = 1_024;

fn small_pool() {
    secure_mem::init(Config::default().with_pages_per_arena(1).with_max_pages(8)).expect("init");
}

fn files(count: usize) -> Vec<Change<'static>> {
    (0..count)
        .map(|i| put_owned(&format!("f{i:05}"), ObjectClass::Ordinary, vec![7u8; 16]))
        .collect()
}

#[test]
fn a_commit_of_more_objects_than_the_pool_has_slots_succeeds_and_frees_every_slot() {
    small_pool();
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let before = secure_mem::status().key_slots_used;
    // Two keys per held manifest would need 2 × 1,200 slots of 1,024.
    let outcome = vault.commit_to(&backend, Base::Empty, files(SLOTS + SLOTS / 5));
    let file = committed(outcome.expect("a commit does not fail for the number of its objects"));
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    assert_eq!(vault.paths(&backend, &root).len(), SLOTS + SLOTS / 5);
    assert_eq!(
        secure_mem::status().key_slots_used,
        before,
        "every key of the commit is wiped and its slot freed"
    );
}
