//! One commit of 50,000 new objects succeeds with the default pool of key memory (it failed with
//! `Memory(PoolExhausted)` at about 16,300, one pair of key slots for each manifest it held).

mod vault;

use crypthix_core::blob::ObjectClass;
use crypthix_core::root::LastAccepted;
use crypthix_core::write::{Base, Change};
use crypthix_testkit::MemoryBackend;
use vault::{TestVault, committed, put_owned};

#[test]
#[ignore = "slow: 50,000 objects in one commit take about seven minutes"]
fn one_commit_of_fifty_thousand_new_objects_succeeds() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let changes: Vec<Change<'static>> = (0..50_000usize)
        .map(|i| {
            put_owned(
                &format!("d{}/f{i:06}", i % 97),
                ObjectClass::Ordinary,
                vec![3u8; 64],
            )
        })
        .collect();
    let file = committed(
        vault
            .commit_to(&backend, Base::Empty, changes)
            .expect("a commit does not fail for the number of its objects"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    assert_eq!(vault.paths(&backend, &root).len(), 50_000 + 97);
}
