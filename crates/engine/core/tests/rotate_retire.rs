//! Retirement and the epoch cap through `Writer::rotate` (FS-90, FS-47, R-30): across rotations a
//! replaced epoch goes `Verified`, `Grace`, `Retired` in the root the rotation writes, an epoch a
//! retained root still needs is never retired, retired entries are dropped oldest first at the
//! cap, and a set of live epochs alone at the cap is refused before anything is stored.

mod vault;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::WriteError;
use crypthix_core::root::{EpochEntry, EpochState, LastAccepted, OpenedRoot, RotationPolicy};
use crypthix_crypto::hash::Hash32;
use crypthix_testkit::MemoryBackend;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::Epoch;
use vault::{TestVault, committed, hash, noise, put_owned, shard_count};

fn epoch(n: u32) -> Epoch {
    Epoch::try_new(n).expect("non-zero")
}

/// The first rotation's time, and a day and the grace period after it.
const T1: u64 = 1_700_100_000;
const DAY: u64 = 86_400;

fn states(root: &OpenedRoot) -> Vec<(u32, EpochState)> {
    root.epochs()
        .iter()
        .map(|entry| (entry.epoch.get(), entry.state))
        .collect()
}

/// A vault on epoch 2 that knows epochs 3 to 6, with one file, and its first root.
fn chain() -> (TestVault, MemoryBackend, OpenedRoot) {
    let mut vault = TestVault::new();
    for n in 3..=6 {
        vault.learn_epoch(n, u8::try_from(n).expect("small") + 3);
    }
    let backend = MemoryBackend::new();
    let file = committed(
        vault
            .commit_to(
                &backend,
                crypthix_core::write::Base::Empty,
                vec![put_owned("a", ObjectClass::Ordinary, noise(2_000, 1))],
            )
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    (vault, backend, root)
}

/// Rotates `root` to epoch `to` (KEK byte `to + 3`) and returns the new root.
fn rotate(
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
    to: u32,
    replaced_at: &[(Epoch, u64)],
    needed: &[Epoch],
    now: u64,
) -> OpenedRoot {
    let byte = u8::try_from(to).expect("small") + 3;
    let file = committed(
        vault
            .rotate_with(backend, root, to, byte, replaced_at, needed, now)
            .expect("rotates"),
    );
    vault.open_root_as(&file, to, byte)
}

/// A fresh vault rotated 2 -> 3 and 3 -> 4 a day later: epoch 2 is in its grace period.
fn up_to_epoch_four() -> (TestVault, MemoryBackend, OpenedRoot) {
    let (vault, backend, root2) = chain();
    let root3 = rotate(&vault, &backend, &root2, 3, &[], &[], T1);
    assert_eq!(
        states(&root3),
        [(2, EpochState::Verified), (3, EpochState::Active)],
        "epoch 2 was active, so the new root lists it Verified"
    );
    let root4 = rotate(
        &vault,
        &backend,
        &root3,
        4,
        &[(epoch(2), T1)],
        &[],
        T1 + DAY,
    );
    (vault, backend, root4)
}

#[test]
fn a_replaced_epoch_goes_verified_then_grace_then_retired_across_rotations() {
    let grace = RotationPolicy::default().grace_secs;
    let (vault, backend, root4) = up_to_epoch_four();
    assert_eq!(
        states(&root4),
        [
            (2, EpochState::Grace),
            (3, EpochState::Verified),
            (4, EpochState::Active)
        ]
    );
    // 4 -> 5 one second before the grace of epoch 2 ends: nothing is retired.
    let at = [(epoch(2), T1), (epoch(3), T1 + DAY)];
    let (early_vault, early_backend, early_base) = up_to_epoch_four();
    let early = rotate(
        &early_vault,
        &early_backend,
        &early_base,
        5,
        &at,
        &[],
        T1 + grace - 1,
    );
    assert_eq!(
        states(&early),
        [
            (2, EpochState::Grace),
            (3, EpochState::Grace),
            (4, EpochState::Verified),
            (5, EpochState::Active)
        ]
    );
    // The same rotation when the grace of epoch 2 has passed: it is retired, epoch 3 is not.
    let root5 = rotate(&vault, &backend, &root4, 5, &at, &[], T1 + grace);
    assert_eq!(
        states(&root5),
        [
            (2, EpochState::Retired),
            (3, EpochState::Grace),
            (4, EpochState::Verified),
            (5, EpochState::Active)
        ]
    );
    // A retired entry stays retired and the next replaced epoch follows it.
    let at = [(epoch(3), T1 + DAY), (epoch(4), T1 + grace)];
    let root6 = rotate(&vault, &backend, &root5, 6, &at, &[], T1 + grace + DAY);
    assert_eq!(
        states(&root6),
        [
            (2, EpochState::Retired),
            (3, EpochState::Retired),
            (4, EpochState::Grace),
            (5, EpochState::Verified),
            (6, EpochState::Active)
        ]
    );
}

#[test]
fn an_epoch_a_retained_root_needs_is_not_retired() {
    let grace = RotationPolicy::default().grace_secs;
    let (vault, backend, root4) = up_to_epoch_four();
    let at = [(epoch(2), T1), (epoch(3), T1 + DAY)];
    // Past the grace of epoch 2, with a retained root that still lists it live.
    let kept = rotate(&vault, &backend, &root4, 5, &at, &[epoch(2)], T1 + grace);
    assert_eq!(
        states(&kept),
        [
            (2, EpochState::Grace),
            (3, EpochState::Grace),
            (4, EpochState::Verified),
            (5, EpochState::Active)
        ]
    );
}

/// A base root whose set is `entries` (the last one the vault's active epoch), on a vault that
/// knows the epoch after it.
fn with_set(entries: Vec<EpochEntry>) -> (TestVault, MemoryBackend, OpenedRoot) {
    let last = entries.last().map_or(2, |entry| entry.epoch.get());
    let mut vault = TestVault::new();
    vault.learn_epoch(last, 40);
    vault.learn_epoch(last + 1, 41);
    vault.switch_to(last, 40);
    let backend = MemoryBackend::new();
    let file = committed(
        vault
            .commit_with(
                &backend,
                crypthix_core::write::Base::Empty,
                vec![put_owned("a", ObjectClass::Ordinary, noise(100, 1))],
                |extras| extras.epochs = entries,
            )
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    (vault, backend, root)
}

fn entry(n: u32, state: EpochState) -> EpochEntry {
    let file_hash: Hash32 = hash(u8::try_from(n % 200).expect("small") + 50);
    EpochEntry {
        epoch: epoch(n),
        file_hash,
        state,
    }
}

fn set_of(retired: u32, live: u32) -> Vec<EpochEntry> {
    let mut set: Vec<EpochEntry> = (1..=retired)
        .map(|n| entry(n, EpochState::Retired))
        .collect();
    set.extend((retired + 1..retired + live).map(|n| entry(n, EpochState::Grace)));
    set.push(EpochEntry {
        file_hash: hash(40),
        ..entry(retired + live, EpochState::Active)
    });
    set
}

#[test]
fn at_the_cap_the_oldest_retired_entries_are_dropped_by_a_rotation() {
    let (vault, backend, base) = with_set(set_of(60, 4));
    assert_eq!(base.epochs().len(), 64);
    let new = base.epochs().last().expect("active").epoch.get() + 1;
    let root = rotate(&vault, &backend, &base, new, &[], &[], T1);
    let listed = states(&root);
    assert_eq!(listed.len(), 64, "the set stays at the cap");
    assert_eq!(
        listed[0],
        (2, EpochState::Retired),
        "the oldest retired entry went"
    );
    assert_eq!(listed.last(), Some(&(new, EpochState::Active)));
    assert_eq!(listed[62], (new - 1, EpochState::Verified));
}

#[test]
fn live_epochs_alone_at_the_cap_refuse_the_rotation_and_store_nothing() {
    let (vault, backend, base) = with_set(set_of(0, 64));
    assert_eq!(base.epochs().len(), 64);
    assert!(base.epochs().iter().all(|e| e.state != EpochState::Retired));
    let new = base.epochs().last().expect("active").epoch.get() + 1;
    let before = shard_count(&backend);
    let result = vault.rotate_with(&backend, &base, new, 41, &[], &[], T1);
    assert_eq!(
        result.map(|_| ()),
        Err(WriteError::Format(FormatError::Limit))
    );
    assert_eq!(shard_count(&backend), before, "no shard was stored");
}
