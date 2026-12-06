//! The refusals of the snapshot operations that need a store holding what an honest vault never
//! writes: a record that names a root from the future, one whose signer was revoked, one that
//! names the wrong root file, a name that is taken, a set at its limit, a vault with no snapshot
//! bit. Each is built by writing the record and the set entry directly (E11, FS-91, FS-93).
#![allow(clippy::unwrap_used, clippy::too_many_lines, reason = "tests")]

#[path = "../../../engine/store/tests/common/sim_fs.rs"]
pub(crate) mod sim_fs;

use std::io::Cursor;
use std::ops::ControlFlow;

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_core::root::{DeviceSetEntry, DeviceStatus, VerifiedDeviceSet};
use crypthix_core::trust::{DeviceSetParams, seal_device_set};
use crypthix_core::write::Change;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::Passphrase;
use crypthix_crypto::label::HashLabel;
use crypthix_keys::Credential;
use crypthix_log::{KIND_SNAPSHOT, describe};
use crypthix_snapshot::Policy;
use crypthix_store::{LocalBackend, RootSource, VaultDir, WriterLock};
use crypthix_types::backend::{
    BackendError, ByteRange, Capabilities, DeleteOutcome, ListEntry, ObjectMeta, PutMode,
    PutOutcome, ReadMode,
};
use crypthix_types::id::{DeviceSetSeq, RootSeq, SnapshotSeq};
use crypthix_types::registry::Features;
use crypthix_types::registry::SnapshotOrigin;
use crypthix_types::store_key::{StoreKey, StorePrefix};
use sim_fs::SimFs;

use super::*;
use crate::init::{InitParams, init_into};
use crate::session::{Trust, open_vault};

const NOW: u64 = 1_700_000_000;

struct Rig {
    backend: LocalBackend<SimFs>,
    _dir: VaultDir,
    lock: WriterLock,
}

fn rig(name: &str) -> (Rig, Opened) {
    let secret =
        Passphrase::new_normalized("violet kettle sparrow mosaic lantern".to_owned()).unwrap();
    let backend = LocalBackend::new(SimFs::with_layout());
    let made = init_into(
        &backend,
        backend.fs(),
        &InitParams {
            passphrase: &secret,
            kdf: KdfParams::new(262_144, 3, 1).unwrap(),
            now: NOW,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let sheet = String::from_utf8(made.sheet.as_slice().to_vec()).unwrap();
    let scratch = std::env::temp_dir().join(format!("snap-unit-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();
    let dir = VaultDir::create(&scratch.join("v")).unwrap();
    let lock = dir.lock_writer().unwrap();
    let opened = open_vault(
        &backend,
        backend.fs(),
        &made.vault_id,
        &Credential::Recovery(&sheet),
        &Trust::Strict,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let rig = Rig {
        backend,
        _dir: dir,
        lock,
    };
    (rig, opened)
}

fn put(path: &str, len: usize) -> Change<'static> {
    Change::PutFile {
        path: IndexPath::try_new(path.as_bytes()).unwrap(),
        class: ObjectClass::Ordinary,
        source: Box::new(Cursor::new(vec![7_u8; len])),
        fs_attrs: None,
    }
}

fn commit(rig: &Rig, opened: &mut Opened, changes: Vec<Change<'static>>, now: u64) {
    let landed = flow::commit(
        opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        changes,
        now,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    flow::advance(opened, landed);
}

fn snap(rig: &Rig, opened: &mut Opened, now: u64) -> SnapshotInfo {
    snap_as(rig, opened, now, SnapshotOrigin::Timer)
}

fn snap_as(rig: &Rig, opened: &mut Opened, now: u64, origin: SnapshotOrigin) -> SnapshotInfo {
    create(
        opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        now,
        origin,
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

fn record(opened: &Opened, seq: u64, root_seq: u64, root_hash: Hash32) -> SnapshotRecord {
    SnapshotRecord {
        vault_id: opened.ctx.vault_id,
        seq: SnapshotSeq::try_new(seq).unwrap(),
        root_seq,
        root_hash,
        created_at: NOW + 50,
        device_id: opened.ctx.device_id,
        origin: SnapshotOrigin::Hand,
    }
}

/// Writes `record` as a file a store could hold and commits a set that lists it.
fn plant(rig: &Rig, opened: &mut Opened, record: &SnapshotRecord) {
    let file = seal_record(record, &opened.ctx.signer).unwrap();
    let _ = rig
        .backend
        .put(&StoreKey::Snapshot(record.seq), &file, PutMode::IfAbsent)
        .unwrap();
    let mut entries = read_set(&rig.backend, opened).unwrap();
    entries.push(SnapshotEntry {
        seq: record.seq,
        record_hash: record_hash(&file),
        created_at: record.created_at,
        origin: record.origin,
    });
    let log = draft_of(snapshot_create_details(
        record.seq.get(),
        record.root_seq,
        SnapshotOrigin::Hand,
    ))
    .unwrap();
    let landed = flow::commit_extras(
        opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        Vec::<Change<'static>>::new(),
        NOW + 60,
        vec![log],
        Extras::Snapshots(&entries),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    flow::advance(opened, landed);
}

fn restore_all(rig: &Rig, opened: &mut Opened, seq: u64) -> Result<Restored, VaultError> {
    restore(
        opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 70,
        At::Seq(seq),
        RestoreScope::All,
    )
}

#[test]
fn a_vault_without_the_snapshot_bit_refuses_in_one_spaced_sentence() {
    let old = Features::new(0, 1 << Features::RO_COMPAT_LOG, 0);
    let Err(VaultError::Failed(text)) = need_bit(old) else {
        panic!("a vault without bit 1 must refuse");
    };
    assert!(text.contains("made before snapshots"), "{text}");
    assert!(!text.contains("  "), "a run of spaces in: {text}");
    assert!(need_bit(Features::new(0, 1 << Features::RO_COMPAT_SNAPSHOTS, 0)).is_ok());
}

#[test]
fn a_prune_log_entry_takes_at_most_two_hundred_numbers_and_a_further_one_makes_another() {
    // MAX_PRUNED_PER_ENTRY at its value and one above (the details of an entry are bounded).
    let numbers = |n: u64| -> Vec<u64> { (1..=n).collect() };
    for (count, entries) in [
        (1_u64, 1_usize),
        (199, 1),
        (200, 1),
        (201, 2),
        (400, 2),
        (401, 3),
    ] {
        let drafts = prune_drafts(&numbers(count)).unwrap();
        assert_eq!(drafts.len(), entries, "{count} numbers");
        let total: usize = drafts
            .iter()
            .map(|d| describe(KIND_SNAPSHOT, &d.details).matches(',').count() + 1)
            .sum();
        assert_eq!(total as u64, count, "no number is lost or repeated");
        assert!(drafts.iter().all(|d| d.details.len() <= 4_096));
    }
    assert_eq!(prune_drafts(&[]).unwrap().len(), 0);
}

#[test]
fn a_record_that_names_a_root_from_the_future_is_refused_by_list_restore_and_the_collector() {
    let (rig, mut opened) = rig("future");
    commit(&rig, &mut opened, vec![put("a", 100)], NOW + 1);
    snap(&rig, &mut opened, NOW + 2);
    let ahead = opened.root.root_seq().get() + 50;
    let hash = *opened.root.root_hash();
    let future = record(&opened, 2, ahead, hash);
    plant(&rig, &mut opened, &future);
    let error = list(&rig.backend, &opened).unwrap_err().to_string();
    assert!(error.contains("Rollback"), "{error}");
    let error = restore_all(&rig, &mut opened, 2).unwrap_err().to_string();
    assert!(error.contains("Rollback"), "{error}");
    // The collector fails closed: a root from the future cannot be kept whole.
    let source = crate::gc::VaultRootSource {
        backend: &rig.backend,
        opened: &opened,
    };
    let error = source.pinned(opened.root.root_seq()).unwrap_err();
    assert!(format!("{error:?}").contains("future"), "{error:?}");
}

#[test]
fn the_collector_keeps_a_root_only_if_the_record_names_its_exact_file() {
    // The record names root 1 but with the hash of another root: restore refuses it (Binding),
    // and so must the collector, which reads roots by number alone.
    let (rig, mut opened) = rig("gc-hash");
    commit(&rig, &mut opened, vec![put("a", 100)], NOW + 1);
    commit(&rig, &mut opened, vec![put("a", 200)], NOW + 2);
    let wrong = record(&opened, 1, 1, *opened.root.root_hash());
    plant(&rig, &mut opened, &wrong);
    let source = crate::gc::VaultRootSource {
        backend: &rig.backend,
        opened: &opened,
    };
    let error = source.pinned(opened.root.root_seq()).unwrap_err();
    assert!(format!("{error:?}").contains("Binding"), "{error:?}");
}

/// A device set, signed by the vault's master key, in which the one device is revoked at root
/// `at`.
fn revoked_set(opened: &Opened, cert: &[u8], at: u64) -> VerifiedDeviceSet {
    let file = seal_device_set(
        &opened.ctx.unlocked.master,
        &DeviceSetParams {
            vault_id: opened.ctx.vault_id,
            seq: DeviceSetSeq::try_new(2).unwrap(),
            devices: vec![(
                DeviceSetEntry {
                    device_id: opened.ctx.device_id,
                    cert_hash: hash::hash(HashLabel::File, cert),
                    status: DeviceStatus::Revoked,
                    revoked_at: None,
                },
                Some(RootSeq::try_new(at).unwrap()),
            )],
        },
    )
    .unwrap();
    VerifiedDeviceSet::open(&file, opened.ctx.config.master_pk(), &opened.ctx.vault_id).unwrap()
}

#[test]
fn a_record_whose_signer_was_revoked_at_or_before_its_root_is_refused() {
    let (rig, mut opened) = rig("revoked");
    commit(&rig, &mut opened, vec![put("a", 100)], NOW + 1);
    let made = snap(&rig, &mut opened, NOW + 2);
    assert_eq!(list(&rig.backend, &opened).unwrap(), vec![made]);
    let cert = rig
        .backend
        .get(
            &StoreKey::DeviceCertificate(opened.ctx.device_id),
            ByteRange::prefix(1 << 20),
            ReadMode::Uncached,
        )
        .unwrap();
    // Revoked after the root the record names: what it signed before stays good.
    let named = made.root_seq;
    opened.ctx.set = revoked_set(&opened, &cert, named + 1);
    assert_eq!(list(&rig.backend, &opened).unwrap(), vec![made]);
    // Revoked at that root, or before it: refused.
    for at in [named, 1] {
        opened.ctx.set = revoked_set(&opened, &cert, at);
        let error = list(&rig.backend, &opened).unwrap_err().to_string();
        assert!(error.contains("Revoked"), "revoked at {at}: {error}");
        let error = restore_all(&rig, &mut opened, 1).unwrap_err().to_string();
        assert!(error.contains("Revoked"), "revoked at {at}: {error}");
    }
}

#[test]
fn a_record_that_names_another_root_file_restores_nothing() {
    let (rig, mut opened) = rig("hash");
    commit(&rig, &mut opened, vec![put("a", 100)], NOW + 1);
    commit(&rig, &mut opened, vec![put("a", 200)], NOW + 2);
    let wrong = hash::hash(HashLabel::RootChain, b"not the root file");
    let at = opened.root.root_seq().get();
    let planted = record(&opened, 1, at, wrong);
    plant(&rig, &mut opened, &planted);
    // The record verifies as a record: signed, and what the set lists.
    assert_eq!(list(&rig.backend, &opened).unwrap().len(), 1);
    let roots = opened.root.root_seq();
    let error = restore_all(&rig, &mut opened, 1).unwrap_err().to_string();
    assert!(error.contains("Binding"), "{error}");
    assert_eq!(opened.root.root_seq(), roots, "nothing was written");
}

/// A backend that does not show the snapshot folder in a listing, as one that is behind or
/// hostile would (a name is then taken without the writer seeing it), and that may have lost
/// one record file.
struct HidesSnapshots<'a>(&'a dyn Backend, Option<StoreKey>);

impl Backend for HidesSnapshots<'_> {
    fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
    }
    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        if self.1 == Some(*key) {
            return Err(BackendError::NotFound);
        }
        self.0.get(key, range, read)
    }
    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        self.0.stat(key)
    }
    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
        self.0.put(key, bytes, mode)
    }
    fn list(
        &self,
        prefix: StorePrefix,
        visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
    ) -> Result<(), BackendError> {
        if prefix == StorePrefix::Snapshots {
            return Ok(());
        }
        self.0.list(prefix, visit)
    }
    fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
        self.0.delete(key)
    }
}

#[test]
fn a_name_taken_by_another_file_is_skipped_and_a_planted_huge_name_stops_nothing() {
    let (rig, mut opened) = rig("taken");
    commit(&rig, &mut opened, vec![put("a", 100)], NOW + 1);
    // Foreign files hold the next name and a name near the top of the number range (security-6:
    // a name planted in a store the user owns must not push the numbers or stop creates).
    for number in [1, 18_446_744_073_709_551_615] {
        let _ = rig
            .backend
            .put(
                &StoreKey::Snapshot(SnapshotSeq::try_new(number).unwrap()),
                b"someone else's bytes",
                PutMode::IfAbsent,
            )
            .unwrap();
    }
    let made = snap(&rig, &mut opened, NOW + 2);
    assert_eq!(
        made.seq, 2,
        "the taken name is skipped, the huge one ignored"
    );
    assert_eq!(snap(&rig, &mut opened, NOW + 3).seq, 3);
    assert_eq!(read_set(&rig.backend, &opened).unwrap().len(), 2);
}

#[test]
fn the_set_takes_4096_snapshots_and_a_4097th_is_refused_by_create_and_by_a_whole_restore() {
    let (rig, mut opened) = rig("full");
    commit(&rig, &mut opened, vec![put("a", 100)], NOW + 1);
    // 4,095 entries in one commit: the list is the writer's to give, and only a reader of
    // records would find the hashes are not any file's.
    let fake: Vec<SnapshotEntry> = (1..=4_095_u64)
        .map(|n| SnapshotEntry {
            seq: SnapshotSeq::try_new(n).unwrap(),
            record_hash: Hash32::try_from_bytes([u8::try_from(n % 250).unwrap() + 1; 32]).unwrap(),
            created_at: NOW + n,
            origin: SnapshotOrigin::Hand,
        })
        .collect();
    let log = draft_of(snapshot_create_details(1, 1, SnapshotOrigin::Hand)).unwrap();
    let landed = flow::commit_extras(
        &opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        Vec::<Change<'static>>::new(),
        NOW + 2,
        vec![log],
        Extras::Snapshots(&fake),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    flow::advance(&mut opened, landed);
    // The 4,096th: accepted. The 4,097th: refused, and nothing is written for it.
    let last = snap(&rig, &mut opened, NOW + 3);
    assert_eq!(last.seq, 4_096);
    assert_eq!(read_set(&rig.backend, &opened).unwrap().len(), 4_096);
    let roots = opened.root.root_seq();
    let error = create(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 4,
        SnapshotOrigin::Hand,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("most snapshots"), "{error}");
    // A whole-vault restore needs a place for the pinned snapshot of the current tree.
    commit(&rig, &mut opened, vec![put("a", 300)], NOW + 5);
    let roots_then = opened.root.root_seq();
    let error = restore_all(&rig, &mut opened, 4_096)
        .unwrap_err()
        .to_string();
    assert!(error.contains("most snapshots"), "{error}");
    assert_eq!(
        opened.root.root_seq(),
        roots_then,
        "the refused restore wrote no root"
    );
    assert!(roots < roots_then);
    // A restore of one path needs no place and works at the limit.
    let one = restore(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 6,
        At::Seq(4_096),
        RestoreScope::Path("a"),
    )
    .unwrap();
    assert_eq!((one.changes, one.pre_snapshot), (1, None));
}

/// Commits a set of invented entries (the writer's to give; only a reader of records would find
/// the hashes are not any file's), through the production commit.
fn commit_set(rig: &Rig, opened: &mut Opened, entries: &[SnapshotEntry], now: u64) {
    let log = draft_of(snapshot_create_details(1, 1, SnapshotOrigin::Hand)).unwrap();
    let landed = flow::commit_extras(
        opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        Vec::<Change<'static>>::new(),
        now,
        vec![log],
        Extras::Snapshots(entries),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    flow::advance(opened, landed);
}

fn invented(n: u64, created_at: u64, origin: SnapshotOrigin) -> SnapshotEntry {
    SnapshotEntry {
        seq: SnapshotSeq::try_new(n).unwrap(),
        record_hash: Hash32::try_from_bytes([u8::try_from(n % 250).unwrap() + 1; 32]).unwrap(),
        created_at,
        origin,
    }
}

#[test]
fn the_hourly_call_recovers_a_full_set_by_pruning_before_it_creates() {
    // T-49: a flood of creates fills the 4,096; the hourly call must free room first.
    let (rig, mut opened) = rig("hourly-full");
    commit(&rig, &mut opened, vec![put("a", 100)], NOW + 1);
    let fake: Vec<SnapshotEntry> = (1..=4_096_u64)
        .map(|n| invented(n, NOW + n, SnapshotOrigin::Hand))
        .collect();
    commit_set(&rig, &mut opened, &fake, NOW + 2);
    assert_eq!(read_set(&rig.backend, &opened).unwrap().len(), 4_096);
    let now = NOW + 4_096 + 2 * HOURLY_GAP;
    let done = hourly(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        now,
        now,
    )
    .unwrap()
    .expect("something was due");
    assert_eq!(
        done.pruned.len(),
        4_096 - 20,
        "the hand-made ones beyond 20"
    );
    let made = done.created.expect("the timer snapshot was taken");
    assert_eq!(made.seq, 4_097, "numbers are never reused");
    assert_eq!(read_set(&rig.backend, &opened).unwrap().len(), 21);
}

#[test]
fn the_hourly_snapshot_is_due_at_exactly_one_hour_and_a_hand_made_one_never_delays_it() {
    let (rig, mut opened) = rig("hourly-edge");
    commit(&rig, &mut opened, vec![put("a", 100)], NOW + 1);
    let run = |opened: &mut Opened, now| {
        hourly(opened, &rig.lock, &rig.backend, rig.backend.fs(), now, now).unwrap()
    };
    let first = run(&mut opened, NOW + 10).expect("due").created.unwrap();
    assert_eq!(first.created_at, NOW + 10);
    // A snapshot by hand just before the hour is over must not delay the timer.
    snap_as(
        &rig,
        &mut opened,
        NOW + 10 + HOURLY_GAP - 1,
        SnapshotOrigin::Hand,
    );
    assert!(
        run(&mut opened, NOW + 10 + HOURLY_GAP - 1).is_none(),
        "one second short"
    );
    let second = run(&mut opened, NOW + 10 + HOURLY_GAP).expect("due at exactly an hour");
    assert_eq!(second.created.unwrap().origin, SnapshotOrigin::Timer);
}

#[test]
fn a_65th_pin_is_refused_retention_never_removes_a_pin_and_a_flood_keeps_the_timer_snapshot() {
    let (rig, mut opened) = rig("pins");
    commit(&rig, &mut opened, vec![put("a", 100)], NOW + 1);
    // A real snapshot by hand (a restore needs a record to read), 64 pins, a timer snapshot and
    // a flood of 30 hand-made ones.
    let real = snap_as(&rig, &mut opened, NOW + 2, SnapshotOrigin::Hand);
    let mut set = read_set(&rig.backend, &opened).unwrap();
    set.extend((100..164_u64).map(|n| invented(n, NOW + n, SnapshotOrigin::Pin)));
    set.push(invented(200, NOW + 100, SnapshotOrigin::Timer));
    for n in 201..=230_u64 {
        set.push(invented(n, NOW + 100 + n, SnapshotOrigin::Hand));
    }
    commit_set(&rig, &mut opened, &set, NOW + 3);
    let create_pin = |opened: &mut Opened, now| {
        create(
            opened,
            &rig.lock,
            &rig.backend,
            rig.backend.fs(),
            now,
            SnapshotOrigin::Pin,
        )
    };
    let error = create_pin(&mut opened, NOW + 4).unwrap_err().to_string();
    assert!(error.contains("64 pinned"), "{error}");
    // A whole-vault restore takes a pin too, so it is refused the same way and writes no root.
    commit(&rig, &mut opened, vec![put("a", 300)], NOW + 5);
    let roots = opened.root.root_seq();
    let error = restore_all(&rig, &mut opened, real.seq)
        .unwrap_err()
        .to_string();
    assert!(error.contains("64 pinned"), "{error}");
    assert_eq!(opened.root.root_seq(), roots);
    // Retention far in the future prunes the oldest hand-made ones and the timer snapshot's
    // bucket, and never a pin.
    let gone = prune(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 400 * 86_400,
        Policy::DEFAULT,
    )
    .unwrap();
    assert!(
        gone.iter().all(|n| !(100..164).contains(n)),
        "no pin was pruned: {gone:?}"
    );
    assert_eq!(
        gone.len(),
        31 - 20 + 1,
        "the old timer one and 11 hand-made ones"
    );
    // The flood of hand-made ones evicts no timer snapshot that retention keeps: within the
    // window the timer snapshot stays.
    let (rig2, mut opened2) = self::rig("flood");
    commit(&rig2, &mut opened2, vec![put("a", 100)], NOW + 1);
    let mut set2 = vec![invented(1, NOW + 100, SnapshotOrigin::Timer)];
    for n in 2..=40_u64 {
        set2.push(invented(n, NOW + 200 + n, SnapshotOrigin::Hand));
    }
    commit_set(&rig2, &mut opened2, &set2, NOW + 2);
    let gone = prune(
        &mut opened2,
        &rig2.lock,
        &rig2.backend,
        rig2.backend.fs(),
        NOW + 400,
        Policy::DEFAULT,
    )
    .unwrap();
    assert!(!gone.contains(&1), "the timer snapshot stays: {gone:?}");
    assert_eq!(gone.len(), 39 - 20);
}

#[test]
fn a_prune_needs_no_record_so_a_lost_one_cannot_stop_retention() {
    let (rig, mut opened) = rig("prune-lost");
    commit(&rig, &mut opened, vec![put("a", 100)], NOW + 1);
    snap(&rig, &mut opened, NOW + 2);
    snap(&rig, &mut opened, NOW + 3);
    let policy = Policy::new(0, 0, 1).unwrap();
    // The first record is gone from the store: listing fails, retention does not.
    let lost = HidesSnapshots(
        &rig.backend,
        Some(StoreKey::Snapshot(SnapshotSeq::try_new(1).unwrap())),
    );
    assert!(list(&lost, &opened).is_err());
    let gone = prune(
        &mut opened,
        &rig.lock,
        &lost,
        rig.backend.fs(),
        NOW + 400 * 86_400,
        policy,
    )
    .unwrap();
    assert_eq!(gone, vec![1, 2]);
}

#[test]
fn a_snapshot_is_shown_as_one_line_with_its_number_root_and_utc_time() {
    let info = |seq, created_at, pinned: bool| SnapshotInfo {
        seq,
        root_seq: 12,
        created_at,
        origin: if pinned {
            SnapshotOrigin::Pin
        } else {
            SnapshotOrigin::Timer
        },
    };
    assert_eq!(
        info(3, 1_796_601_600, false).to_string(),
        "snapshot 3  root 12  2026-12-07 00:00:00 UTC"
    );
    assert_eq!(
        info(4, 1_796_601_600 + 3661, true).to_string(),
        "snapshot 4  root 12  2026-12-07 01:01:01 UTC  pinned"
    );
    assert_eq!(
        info(1, 0, false).to_string(),
        "snapshot 1  root 12  1970-01-01 00:00:00 UTC"
    );
    // The last second of a leap day, and a time far past 2038.
    assert_eq!(
        info(1, 1_709_251_199, false).to_string(),
        "snapshot 1  root 12  2024-02-29 23:59:59 UTC"
    );
    assert_eq!(
        info(1, 4_102_444_800, false).to_string(),
        "snapshot 1  root 12  2100-01-01 00:00:00 UTC"
    );
}

fn what(operation: u8) -> Response {
    Response {
        operation,
        program: [3; 32],
        path: [4; 32],
        tree: vec![[5; 32]],
    }
}

/// The log lines of the entries that belong to the root `root_seq`.
fn lines_of(rig: &Rig, opened: &Opened, root_seq: u64) -> Vec<String> {
    let mut out = Vec::new();
    crate::log::verify_log(&rig.backend, opened, &mut |line| {
        if line.root_seq == root_seq {
            out.push(line.text.clone());
        }
    })
    .unwrap_or_else(|e| panic!("{e}"));
    out
}

fn seqs(rig: &Rig, opened: &Opened) -> Vec<(u64, SnapshotOrigin)> {
    read_set(&rig.backend, opened)
        .unwrap()
        .iter()
        .map(|e| (e.seq.get(), e.origin))
        .collect()
}

#[test]
fn a_freeze_pins_a_snapshot_and_logs_it_in_the_same_commit() {
    let (rig, mut opened) = rig("freeze_pin");
    commit(&rig, &mut opened, vec![put("a.txt", 10)], NOW + 1);
    let before = opened.root.root_seq().get();
    let done = respond(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 5,
        &what(crypthix_log::OP_RESPONSE_FREEZE_TREE),
        true,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(opened.root.root_seq().get(), before + 1, "one commit");
    let pin = done.pinned.expect("a pin");
    assert!(!done.pin_refused);
    assert_eq!(seqs(&rig, &opened), vec![(pin.seq, SnapshotOrigin::Pin)]);
    let lines = lines_of(&rig, &opened, before + 1);
    assert!(
        lines.iter().any(|l| l.contains("freezes of the tree")),
        "{lines:?}"
    );
    assert!(lines.iter().any(|l| l.starts_with("Snapshot")), "{lines:?}");
}

#[test]
fn a_response_that_pins_nothing_still_logs_in_one_commit() {
    let (rig, mut opened) = rig("response_nopin");
    let before = opened.root.root_seq().get();
    let done = respond(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 5,
        &what(crypthix_log::OP_RESPONSE_THROTTLE),
        false,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(done.pinned.is_none() && !done.pin_refused);
    assert_eq!(opened.root.root_seq().get(), before + 1);
    assert_eq!(seqs(&rig, &opened).len(), 0);
    let lines = lines_of(&rig, &opened, before + 1);
    assert!(
        lines.iter().any(|l| l.contains("throttles of program")),
        "{lines:?}"
    );
}

#[test]
fn a_pin_past_the_cap_is_refused_and_the_freeze_is_still_logged() {
    let (rig, mut opened) = rig("freeze_cap");
    for n in 0..MAX_PINNED {
        snap_as(&rig, &mut opened, NOW + 10 + n, SnapshotOrigin::Pin);
    }
    let before = opened.root.root_seq().get();
    let done = respond(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 500,
        &what(crypthix_log::OP_RESPONSE_FREEZE_VAULT),
        true,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(done.pinned.is_none());
    assert!(done.pin_refused, "refused, never silently dropped");
    assert_eq!(
        opened.root.root_seq().get(),
        before + 1,
        "the log still lands"
    );
    assert_eq!(seqs(&rig, &opened).len() as u64, MAX_PINNED);
    let lines = lines_of(&rig, &opened, before + 1);
    assert!(
        lines.iter().any(|l| l.contains("freezes of the vault")),
        "{lines:?}"
    );
}
