//! A rotation crashed after every backend operation (M-44, T-90, FS-90): a restart finds the
//! base root or the rotated one, whole and readable, never both active, and the rotation can be
//! run again (from the base root) or the next one started (from the rotated root).

mod vault;

use std::collections::BTreeMap;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::WriteError;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{EpochState, LastAccepted, OpenedRoot};
use crypthix_core::table::{EpochKeyring, EpochKeys};
use crypthix_core::write::{Base, CommitOutcome};
use crypthix_crypto::key::KdfKey;
use crypthix_testkit::{MemoryBackend, for_each_crash_point_reads_vary};
use crypthix_types::backend::{Backend, BackendError, ByteRange, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::Epoch;
use crypthix_types::store_key::StoreKey;
use vault::{TestVault, committed, noise, put_owned};

type Files = BTreeMap<String, Vec<u8>>;

fn files() -> Files {
    Files::from([
        ("a/small".to_owned(), noise(1_000, 1)),
        ("a/big".to_owned(), noise(500_000, 2)),
        ("s".to_owned(), noise(300_000, 3)),
    ])
}

fn ring_of(vault: &TestVault, epochs: &[(u32, u8)]) -> EpochKeyring {
    let mut ring = EpochKeyring::new(vault.vault_id);
    for (epoch, byte) in epochs {
        let kek = KdfKey::from_bytes([*byte; 32]).expect("non-zero");
        ring.insert(
            EpochKeys::derive(
                &kek,
                vault.vault_id,
                Epoch::try_new(*epoch).expect("non-zero"),
            )
            .expect("derives"),
        )
        .expect("inserts");
    }
    ring
}

/// The newest root file of the survivor.
fn newest(survivor: &MemoryBackend) -> Vec<u8> {
    let key = survivor
        .files()
        .keys()
        .filter_map(|key| match key {
            StoreKey::Root(_) => Some(*key),
            _ => None,
        })
        .max_by_key(|key| format!("{key:?}"))
        .expect("a root");
    survivor
        .get(&key, ByteRange::prefix(1 << 20), ReadMode::Uncached)
        .expect("reads")
}

fn read_all(
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
    ring: EpochKeyring,
) -> Result<(), String> {
    let reader = VaultReader::open(
        backend,
        &ring,
        TreeRoots::from(root),
        ReadMode::Uncached,
        None,
    )
    .map_err(|e| format!("the trees do not open: {e:?}"))?;
    reader
        .verify_trees()
        .map_err(|e| format!("a tree does not read: {e:?}"))?;
    let mut reading = TestVault::new();
    reading.ring = ring;
    let _ = vault;
    for (name, bytes) in files() {
        let got = reading
            .read_file(backend, root, &name, ReadMode::Uncached, None)
            .map_err(|e| format!("{name}: {e:?}"))?;
        if got != bytes {
            return Err(format!("{name} differs"));
        }
    }
    Ok(())
}

#[test]
fn a_rotation_crashed_at_every_step_leaves_the_old_root_or_the_new_one_whole() {
    let mut vault = TestVault::new();
    vault.learn_epoch(3, 6);
    vault.learn_epoch(4, 7);
    let base_backend = MemoryBackend::new();
    let changes = files()
        .into_iter()
        .map(|(name, bytes)| put_owned(&name, ObjectClass::Ordinary, bytes))
        .collect();
    let file = committed(
        vault
            .commit_to(&base_backend, Base::Empty, changes)
            .expect("the first commit"),
    );
    let base = vault.open_root(&file, &LastAccepted::Nothing);
    let total = for_each_crash_point_reads_vary(
        || MemoryBackend::from_files(base_backend.files()),
        |backend: &dyn Backend| match vault.rotate_to(backend, &base, 3, 6) {
            Ok(_) => Ok(()),
            Err(WriteError::Backend(error)) => Err(error),
            Err(_) => Err(BackendError::InvalidResponse),
        },
        |point, survivor| {
            let bytes = newest(survivor);
            let rotated = bytes != file;
            if rotated {
                let root = vault.open_root_as(&bytes, 3, 6);
                let active: Vec<_> = root
                    .epochs()
                    .iter()
                    .filter(|e| e.state == EpochState::Active)
                    .collect();
                if active.len() != 1 || active[0].epoch.get() != 3 {
                    return Err(format!("at {point:?}: not one active epoch 3"));
                }
                // The new root needs epoch 3 alone.
                read_all(&vault, survivor, &root, ring_of(&vault, &[(3, 6)]))
                    .map_err(|m| format!("at {point:?}: {m}"))?;
                // The next rotation can start from it; the same one cannot be repeated.
                let again = vault.rotate_to(survivor, &root, 3, 6);
                if again.map(|_| ()) != Err(WriteError::Format(FormatError::Binding)) {
                    return Err(format!("at {point:?}: epoch 3 again was not refused"));
                }
                match vault.rotate_with(survivor, &root, 4, 7, &[], &[], 1_700_000_200) {
                    Ok(CommitOutcome::Committed(_)) => {}
                    other => return Err(format!("at {point:?}: the next rotation: {other:?}")),
                }
            } else {
                read_all(&vault, survivor, &base, ring_of(&vault, &[(2, 5)]))
                    .map_err(|m| format!("at {point:?}: {m}"))?;
                // Restarted: the rotation runs again on the base root.
                match vault.rotate_to(survivor, &base, 3, 6) {
                    Ok(CommitOutcome::Committed(second)) => {
                        let root = vault.open_root_as(second.bytes(), 3, 6);
                        read_all(&vault, survivor, &root, ring_of(&vault, &[(3, 6)]))
                            .map_err(|m| format!("at {point:?}, restarted: {m}"))?;
                    }
                    other => return Err(format!("at {point:?}: the restart: {other:?}")),
                }
            }
            Ok(())
        },
    )
    .expect("every crash point is safe");
    assert!(total > 8, "{total} operations");
}
