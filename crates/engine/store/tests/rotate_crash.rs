//! A KEK rotation of `crypthix-core` through the local backend, crashed after every step of the
//! file I/O and with every kind of lost or torn unsynced write (M-44, T-90, FS-87, FS-90): a
//! restart finds the old root or the rotated one, complete and readable under its own epoch,
//! never both and never a root that names a missing or partial shard, and the rotation runs again
//! on what is left.
//! The local backend is the Linux file backend (no-replace links, folder fsyncs), so this runs
//! on Linux only, like the store's other tests of it.
#![cfg(target_os = "linux")]

mod common;
#[path = "../../core/tests/vault/mod.rs"]
mod vault;

use common::sim_fs::{IMAGES, Image, SimFs};
use crypthix_core::blob::ObjectClass;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{EpochState, LastAccepted};
use crypthix_core::table::{EpochKeyring, EpochKeys};
use crypthix_core::write::{Base, CommitOutcome};
use crypthix_crypto::key::KdfKey;
use crypthix_store::LocalBackend;
use crypthix_testkit::for_each_case;
use crypthix_types::backend::ReadMode;
use crypthix_types::id::Epoch;
use vault::{TestVault, noise, put_owned};

fn ring_of(vault: &TestVault, epoch: u32, byte: u8) -> EpochKeyring {
    let mut ring = EpochKeyring::new(vault.vault_id);
    let kek = KdfKey::from_bytes([byte; 32]).expect("non-zero");
    ring.insert(
        EpochKeys::derive(
            &kek,
            vault.vault_id,
            Epoch::try_new(epoch).expect("non-zero"),
        )
        .expect("derives"),
    )
    .expect("inserts");
    ring
}

#[test]
fn a_rotation_is_crash_safe_in_every_image() {
    let mut vault = TestVault::new();
    vault.learn_epoch(3, 6);
    let base_backend = LocalBackend::new(SimFs::with_layout());
    let base_file = vault::committed(
        vault
            .commit_to(
                &base_backend,
                Base::Empty,
                vec![
                    put_owned("a.txt", ObjectClass::Ordinary, noise(5_000, 1)),
                    put_owned("d/b.bin", ObjectClass::Ordinary, noise(300_000, 2)),
                ],
            )
            .expect("the first commit"),
    );
    let base = vault.open_root(&base_file, &LastAccepted::Nothing);
    let image = |backend: &LocalBackend<SimFs>| backend.fs().image(Image::Lost);
    let dry = LocalBackend::new(image(&base_backend));
    assert!(matches!(
        vault.rotate_to(&dry, &base, 3, 6),
        Ok(CommitOutcome::Committed(_))
    ));
    let total = dry.fs().ops();
    assert!(total > 15, "{total} steps");
    for_each_case(total + 4, |crash| {
        let backend = LocalBackend::new(image(&base_backend));
        backend.fs().crash_after(crash);
        let result = vault.rotate_to(&backend, &base, 3, 6);
        for kind in IMAGES {
            let restarted = LocalBackend::new(backend.fs().image(kind));
            let file = TestVault::current_file(&restarted).expect("a root survives");
            let (root, ring, rotated) = if file == base_file {
                (base.clone(), ring_of(&vault, 2, 5), false)
            } else {
                (vault.open_root_as(&file, 3, 6), ring_of(&vault, 3, 6), true)
            };
            if result.is_ok() && !rotated {
                return Err(format!(
                    "crash after {crash}, {kind:?}: a committed rotation is gone"
                ));
            }
            if rotated {
                let active = root
                    .epochs()
                    .iter()
                    .filter(|e| e.state == EpochState::Active)
                    .count();
                if active != 1 {
                    return Err(format!(
                        "crash after {crash}, {kind:?}: {active} active epochs"
                    ));
                }
            }
            let reader = VaultReader::open(
                &restarted,
                &ring,
                TreeRoots::from(&root),
                ReadMode::Uncached,
                None,
            )
            .map_err(|e| format!("crash after {crash}, {kind:?}: trees do not open: {e:?}"))?;
            reader
                .verify_trees()
                .map_err(|e| format!("crash after {crash}, {kind:?}: a tree: {e:?}"))?;
            let mut reading = TestVault::new();
            reading.ring = ring;
            for (name, seed, len) in [("a.txt", 1, 5_000), ("d/b.bin", 2, 300_000)] {
                let got = reading
                    .read_file(&restarted, &root, name, ReadMode::Uncached, None)
                    .map_err(|e| format!("crash after {crash}, {kind:?}: {name}: {e:?}"))?;
                if got != noise(len, seed) {
                    return Err(format!("crash after {crash}, {kind:?}: {name} differs"));
                }
            }
            if !rotated {
                // The restart: the rotation runs again on the surviving base root.
                match vault.rotate_to(&restarted, &base, 3, 6) {
                    Ok(CommitOutcome::Committed(_)) => {}
                    other => {
                        return Err(format!(
                            "crash after {crash}, {kind:?}: the restart: {other:?}"
                        ));
                    }
                }
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}
