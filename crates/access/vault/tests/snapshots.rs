//! Snapshots through a held vault on a real folder: create, list, prune, pin and point-in-time
//! restore of a file, a folder and the whole vault, each a new commit with its log entry
//! (format spec 14.1, 15, FS-87, FS-88; E11).
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::too_many_lines, reason = "tests")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_snapshot::Policy;
use crypthix_store::{LocalBackend, RealFs};
use crypthix_types::id::VaultId;
use crypthix_types::registry::SnapshotOrigin;
use crypthix_vault::fs::{FsChange, FsKind};
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::snapshot::{At, RestoreScope};

const NOW: u64 = 1_700_000_000;
const HOUR: u64 = 3600;
const DAY: u64 = 86_400;
const PASS: &str = "violet kettle sparrow mosaic lantern";

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

fn make(name: &str) -> (PathBuf, VaultId) {
    use std::os::unix::fs::DirBuilderExt;
    let root =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("snap-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("folder");
    let staging = root.join("staging");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .expect("staging");
    let dir = crypthix_store::VaultDir::create(&staging).unwrap_or_else(|e| panic!("{e:?}"));
    let backend: LocalBackend<RealFs> = dir.backend();
    let made = init_into(
        &backend,
        &RealFs::new(staging.clone()),
        &InitParams {
            passphrase: &pass(),
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: NOW,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    drop((dir, backend));
    let id = root.join(crypthix_vault::session::hex(made.vault_id.as_bytes()));
    fs::rename(&staging, &id).expect("renames");
    (id, made.vault_id)
}

fn held(path: &Path, id: &VaultId) -> HeldVault {
    HeldVault::open(
        path,
        id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ seed.wrapping_mul(0xff51_afd7_ed55_8ccd);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_be_bytes()[0]
        })
        .collect()
}

fn put(path: &str, bytes: Vec<u8>) -> FsChange<'static> {
    FsChange::Put {
        path: path.as_bytes().to_vec(),
        secret: false,
        mode: 0o640,
        mtime_ns: 5,
        source: Box::new(Cursor::new(bytes)),
    }
}

fn commit(vault: &mut HeldVault, now: u64, changes: Vec<FsChange<'static>>) {
    vault
        .fs_commit(changes, now)
        .unwrap_or_else(|e| panic!("{e}"));
}

/// Every file of the vault with its bytes, and every directory with an empty value marker.
fn tree(vault: &HeldVault) -> BTreeMap<String, Option<Vec<u8>>> {
    fn walk(vault: &HeldVault, dir: &str, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for child in vault.fs_children(dir.as_bytes(), None, 10_000).unwrap() {
            let name = String::from_utf8(child.name).unwrap();
            let path = if dir.is_empty() {
                name
            } else {
                format!("{dir}/{name}")
            };
            if child.kind == FsKind::Dir {
                out.insert(path.clone(), None);
                walk(vault, &path, out);
            } else {
                let stat = vault.fs_stat(path.as_bytes()).unwrap().unwrap();
                let bytes = vault
                    .fs_read(path.as_bytes(), 0, usize::try_from(stat.size).unwrap())
                    .unwrap();
                out.insert(path, Some(bytes.as_slice().to_vec()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(vault, "", &mut out);
    out
}

fn files(path: &Path, part: &str) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(path.join(part))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    found.sort();
    found
}

fn shard_count(path: &Path) -> usize {
    let mut n = 0;
    for fan in fs::read_dir(path.join("store/shards")).unwrap() {
        n += fs::read_dir(fan.unwrap().path()).unwrap().count();
    }
    n
}

fn shard_names(path: &Path) -> BTreeSet<PathBuf> {
    let mut names = BTreeSet::new();
    for fan in fs::read_dir(path.join("store/shards")).unwrap() {
        for shard in fs::read_dir(fan.unwrap().path()).unwrap() {
            names.insert(shard.unwrap().path());
        }
    }
    names
}

fn log_text(vault: &HeldVault) -> Vec<String> {
    vault
        .log(usize::MAX)
        .unwrap()
        .0
        .into_iter()
        .map(|l| l.text)
        .collect()
}

#[test]
fn a_snapshot_names_the_root_it_was_taken_at_and_costs_the_same_for_any_vault_size() {
    // E11: a snapshot is a record and one tree node, so O(1) in the vault's size (target 1).
    let mut added = Vec::new();
    for (name, count) in [("o1-small", 2usize), ("o1-big", 40)] {
        let (path, id) = make(name);
        let mut vault = held(&path, &id);
        let changes: Vec<_> = (0..count)
            .map(|i| put(&format!("d/f{i}"), noise(300 + i, i as u64)))
            .collect();
        commit(&mut vault, NOW, changes);
        let before_root = vault.summary().root_seq;
        let before = shard_count(&path);
        let made = vault
            .snapshot_create(NOW + 10, SnapshotOrigin::Hand)
            .unwrap();
        assert_eq!(
            (made.seq, made.root_seq, made.origin),
            (1, before_root, SnapshotOrigin::Hand)
        );
        assert_eq!(vault.summary().root_seq, before_root + 1);
        added.push(shard_count(&path) - before);
        assert_eq!(vault.snapshot_list().unwrap(), vec![made]);
        // The record is a file of its own under snapshots/.
        assert_eq!(files(&path, "store/snapshots").len(), 1);
    }
    assert_eq!(added[0], added[1], "shards a snapshot adds: {added:?}");
}

#[test]
fn every_create_prune_and_restore_is_a_snapshot_entry_of_the_log_in_the_same_commit() {
    let (path, id) = make("log");
    let mut vault = held(&path, &id);
    commit(&mut vault, NOW, vec![put("a", noise(500, 1))]);
    let snapshots = |v: &HeldVault, what: &str| {
        log_text(v)
            .iter()
            .filter(|t| t.starts_with("Snapshot") && t.contains(what))
            .count()
    };
    vault
        .snapshot_create(NOW + 1, SnapshotOrigin::Timer)
        .unwrap();
    assert_eq!(snapshots(&vault, "created"), 1, "{:?}", log_text(&vault));
    // The entry is in the commit of the snapshot's own root: the log of that root names it.
    commit(&mut vault, NOW + 2, vec![put("a", noise(500, 2))]);
    vault
        .snapshot_restore(NOW + 3, At::Seq(1), RestoreScope::Path("a"))
        .unwrap();
    let restores = log_text(&vault)
        .iter()
        .filter(|t| t.starts_with("Restore"))
        .count();
    assert_eq!(restores, 1, "{:?}", log_text(&vault));
    vault
        .snapshot_create(NOW + 4, SnapshotOrigin::Timer)
        .unwrap();
    let pruned = vault
        .snapshot_prune(NOW + 400 * DAY, Policy::new(0, 0, 1).unwrap())
        .unwrap();
    assert_eq!(pruned, vec![1, 2]);
    assert_eq!(snapshots(&vault, "pruned"), 1, "{:?}", log_text(&vault));
    // The whole chain, with every signature, still verifies.
    vault.log(usize::MAX).unwrap();
}

#[test]
fn restoring_a_file_puts_the_old_content_back_in_a_new_root_and_history_stays() {
    let (path, id) = make("file");
    let mut vault = held(&path, &id);
    let (v1, v2) = (noise(700_000, 1), noise(10_000, 2));
    commit(
        &mut vault,
        NOW,
        vec![put("docs/a.txt", v1.clone()), put("b", noise(30, 3))],
    );
    let snap = vault
        .snapshot_create(NOW + 1, SnapshotOrigin::Hand)
        .unwrap();
    commit(
        &mut vault,
        NOW + 2,
        vec![put("docs/a.txt", v2), put("b", noise(40, 4))],
    );
    let roots_before = files(&path, "store/roots").len();
    let out = vault
        .snapshot_restore(NOW + 3, At::Seq(snap.seq), RestoreScope::Path("docs/a.txt"))
        .unwrap();
    assert_eq!(out.changes, 1);
    assert_eq!(out.pre_snapshot, None);
    assert_eq!(out.root_seq, Some(vault.summary().root_seq));
    let now = tree(&vault);
    assert_eq!(now["docs/a.txt"], Some(v1));
    assert_eq!(
        now["b"],
        Some(noise(40, 4)),
        "a file outside the scope is not touched"
    );
    // A restore is one more root: no root was rewritten or removed.
    assert_eq!(files(&path, "store/roots").len(), roots_before + 1);
    // Restoring what already matches changes nothing and makes no root.
    let again = vault
        .snapshot_restore(NOW + 4, At::Seq(snap.seq), RestoreScope::Path("docs/a.txt"))
        .unwrap();
    assert_eq!((again.root_seq, again.changes), (None, 0));
    assert_eq!(files(&path, "store/roots").len(), roots_before + 1);
    // A path that is in neither the snapshot nor the tree is not found.
    let missing = vault.snapshot_restore(NOW + 5, At::Seq(snap.seq), RestoreScope::Path("nope"));
    assert!(
        matches!(missing, Err(crypthix_vault::VaultError::NotFound(_))),
        "{missing:?}"
    );
}

#[test]
fn an_add_only_restore_puts_back_and_replaces_but_removes_nothing_and_counts_what_it_left() {
    // The daemon's path restore: the API has no delete (M-84).
    let (path, id) = make("addonly");
    let mut vault = held(&path, &id);
    commit(
        &mut vault,
        NOW,
        vec![put("p/change", noise(100, 2)), put("p/gone", noise(100, 3))],
    );
    let snap = vault
        .snapshot_create(NOW + 1, SnapshotOrigin::Hand)
        .unwrap();
    commit(
        &mut vault,
        NOW + 2,
        vec![
            put("p/change", noise(100, 12)),
            FsChange::Remove(b"p/gone".to_vec()),
            put("p/new", noise(100, 13)),
            put("p/new2", noise(100, 14)),
        ],
    );
    let done = vault
        .snapshot_restore(NOW + 3, At::Seq(snap.seq), RestoreScope::AddOnly("p"))
        .unwrap();
    assert_eq!(done.left, 2, "the two entries the snapshot lacks stay");
    assert_eq!(done.pre_snapshot, None);
    let got = tree(&vault);
    assert_eq!(got["p/change"], Some(noise(100, 2)));
    assert_eq!(got["p/gone"], Some(noise(100, 3)));
    assert_eq!(got["p/new"], Some(noise(100, 13)));
    assert_eq!(got["p/new2"], Some(noise(100, 14)));
}

#[test]
fn restoring_a_folder_makes_it_what_it_was_and_leaves_its_neighbours() {
    let (path, id) = make("folder");
    let mut vault = held(&path, &id);
    commit(
        &mut vault,
        NOW,
        vec![
            put("p/keep", noise(100, 1)),
            put("p/change", noise(100, 2)),
            put("p/gone", noise(100, 3)),
            put("p/sub/deep", noise(100, 4)),
            put("q/other", noise(100, 5)),
        ],
    );
    let wanted = tree(&vault);
    let snap = vault
        .snapshot_create(NOW + 1, SnapshotOrigin::Hand)
        .unwrap();
    commit(
        &mut vault,
        NOW + 2,
        vec![
            put("p/change", noise(100, 12)),
            FsChange::Remove(b"p/gone".to_vec()),
            put("p/new", noise(100, 13)),
            put("p/sub/more", noise(100, 14)),
            FsChange::Remove(b"p/sub/deep".to_vec()),
            put("q/other", noise(100, 15)),
            put("q/added", noise(100, 16)),
        ],
    );
    let neighbours = tree(&vault)
        .into_iter()
        .filter(|(p, _)| p.starts_with('q'))
        .collect::<BTreeMap<_, _>>();
    vault
        .snapshot_restore(NOW + 3, At::Seq(snap.seq), RestoreScope::Path("p"))
        .unwrap();
    let got = tree(&vault);
    let inside = |t: &BTreeMap<String, Option<Vec<u8>>>| {
        t.iter()
            .filter(|(p, _)| p.starts_with('p'))
            .map(|(p, v)| (p.clone(), v.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    assert_eq!(inside(&got), inside(&wanted));
    let outside: BTreeMap<_, _> = got
        .into_iter()
        .filter(|(p, _)| p.starts_with('q'))
        .collect();
    assert_eq!(outside, neighbours);
}

#[test]
fn restoring_the_whole_vault_keeps_the_current_tree_as_a_pinned_snapshot_first() {
    let (path, id) = make("all");
    let mut vault = held(&path, &id);
    commit(
        &mut vault,
        NOW,
        vec![put("a", noise(200, 1)), put("d/b", noise(200, 2))],
    );
    let wanted = tree(&vault);
    let snap = vault
        .snapshot_create(NOW + 1, SnapshotOrigin::Hand)
        .unwrap();
    commit(
        &mut vault,
        NOW + 2,
        vec![
            put("a", noise(200, 3)),
            put("c", noise(200, 4)),
            FsChange::Remove(b"d/b".to_vec()),
        ],
    );
    let damaged = tree(&vault);
    let out = vault
        .snapshot_restore(NOW + 3, At::Seq(snap.seq), RestoreScope::All)
        .unwrap();
    assert_eq!(
        tree(&vault)
            .into_iter()
            .filter(|(_, v)| v.is_some())
            .collect::<BTreeMap<_, _>>(),
        wanted
            .iter()
            .filter(|(_, v)| v.is_some())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<BTreeMap<_, _>>()
    );
    let pre = out
        .pre_snapshot
        .expect("a snapshot of the current tree was taken first");
    let list = vault.snapshot_list().unwrap();
    let kept = list.iter().find(|s| s.seq == pre).expect("listed");
    assert!(
        kept.origin.is_pinned(),
        "a restore's safety snapshot is never pruned by retention"
    );
    // Going back to the safety snapshot recovers what the restore replaced.
    vault
        .snapshot_restore(NOW + 4, At::Seq(pre), RestoreScope::All)
        .unwrap();
    let back = tree(&vault);
    assert_eq!(back["c"], damaged["c"]);
    assert_eq!(back["a"], damaged["a"]);
    assert!(!back.contains_key("d/b"));
}

#[test]
fn at_a_time_picks_the_newest_snapshot_made_at_or_before_it() {
    let (path, id) = make("time");
    let mut vault = held(&path, &id);
    commit(&mut vault, NOW, vec![put("a", noise(50, 1))]);
    let s1 = vault
        .snapshot_create(NOW + 100, SnapshotOrigin::Hand)
        .unwrap();
    commit(&mut vault, NOW + 150, vec![put("a", noise(50, 2))]);
    let s2 = vault
        .snapshot_create(NOW + 200, SnapshotOrigin::Hand)
        .unwrap();
    commit(&mut vault, NOW + 250, vec![put("a", noise(50, 3))]);
    vault
        .snapshot_restore(NOW + 300, At::Time(NOW + 199), RestoreScope::Path("a"))
        .unwrap();
    assert_eq!(tree(&vault)["a"], Some(noise(50, 1)));
    vault
        .snapshot_restore(NOW + 301, At::Time(NOW + 200), RestoreScope::Path("a"))
        .unwrap();
    assert_eq!(tree(&vault)["a"], Some(noise(50, 2)));
    let before_all = vault.snapshot_restore(NOW + 302, At::Time(NOW + 99), RestoreScope::Path("a"));
    assert!(before_all.is_err(), "no snapshot is that old");
    let unknown = vault.snapshot_restore(NOW + 303, At::Seq(99), RestoreScope::All);
    assert!(unknown.is_err());
    assert_eq!((s1.seq, s2.seq), (1, 2));
}

#[test]
fn prune_follows_the_policy_keeps_pins_and_never_reuses_a_number() {
    let (path, id) = make("prune");
    let mut vault = held(&path, &id);
    commit(&mut vault, NOW, vec![put("a", noise(50, 1))]);
    // One snapshot every 25 hours for ten days, and a pinned one in the middle.
    let mut seqs = Vec::new();
    for i in 0..10u64 {
        let origin = if i == 3 {
            SnapshotOrigin::Pin
        } else {
            SnapshotOrigin::Timer
        };
        seqs.push(
            vault
                .snapshot_create(NOW + i * 25 * HOUR, origin)
                .unwrap()
                .seq,
        );
    }
    let now = NOW + 10 * 25 * HOUR;
    // Keep only the last two days, hourly: older unpinned ones go, the pinned one stays.
    let pruned = vault
        .snapshot_prune(now, Policy::new(48, 0, 0).unwrap())
        .unwrap();
    assert_eq!(pruned.len(), 8, "{pruned:?}");
    let left: Vec<u64> = vault
        .snapshot_list()
        .unwrap()
        .iter()
        .map(|s| s.seq)
        .collect();
    assert!(
        left.contains(&seqs[3]),
        "the pinned snapshot stays: {left:?}"
    );
    assert!(left.contains(&seqs[9]));
    assert!(pruned.iter().all(|p| !left.contains(p)));
    // Nothing to prune: no commit.
    let root = vault.summary().root_seq;
    assert_eq!(
        vault
            .snapshot_prune(now, Policy::new(48, 0, 0).unwrap())
            .unwrap(),
        Vec::<u64>::new()
    );
    assert_eq!(vault.summary().root_seq, root);
    // The record files stay; a new snapshot gets a number above every earlier one.
    let next = vault
        .snapshot_create(now + 1, SnapshotOrigin::Hand)
        .unwrap();
    assert_eq!(next.seq, 11);
    assert_eq!(files(&path, "store/snapshots").len(), 11);
}

#[test]
fn a_changed_record_is_refused_before_anything_in_it_is_trusted() {
    let (path, id) = make("forged");
    let mut vault = held(&path, &id);
    commit(&mut vault, NOW, vec![put("a", noise(50, 1))]);
    vault
        .snapshot_create(NOW + 1, SnapshotOrigin::Hand)
        .unwrap();
    commit(&mut vault, NOW + 2, vec![put("a", noise(50, 2))]);
    vault
        .snapshot_create(NOW + 3, SnapshotOrigin::Hand)
        .unwrap();
    assert_eq!(vault.snapshot_list().unwrap().len(), 2);
    let records = files(&path, "store/snapshots");
    // A bit of the first record: its hash no longer matches the set's entry.
    let mut bytes = fs::read(&records[0]).unwrap();
    bytes[40] ^= 1;
    fs::write(&records[0], &bytes).unwrap();
    assert!(vault.snapshot_list().is_err());
    let restore = vault.snapshot_restore(NOW + 4, At::Seq(1), RestoreScope::All);
    assert!(restore.is_err(), "a changed record restores nothing");
    // One record under the other's name: valid and signed, but not what the set lists.
    fs::copy(&records[1], &records[0]).unwrap();
    assert!(vault.snapshot_list().is_err());
}

#[test]
fn collection_keeps_every_shard_a_kept_snapshot_needs_and_prune_lets_them_go() {
    let (path, id) = make("gc");
    let mut vault = held(&path, &id);
    let big = noise(900_000, 7);
    let empty = shard_names(&path);
    commit(&mut vault, NOW, vec![put("big", big.clone())]);
    let big_shards: BTreeSet<PathBuf> = shard_names(&path).difference(&empty).cloned().collect();
    assert!(!big_shards.is_empty());
    let snap = vault
        .snapshot_create(NOW + 1, SnapshotOrigin::Hand)
        .unwrap();
    commit(
        &mut vault,
        NOW + 2,
        vec![
            FsChange::Remove(b"big".to_vec()),
            put("small", noise(80, 8)),
        ],
    );
    commit(&mut vault, NOW + 3, vec![put("small", noise(81, 9))]);
    let policy = crypthix_store::GcPolicy::DEFAULT;
    let late = NOW + 40 * DAY;
    let before = shard_names(&path);
    vault.gc_mark(late, policy).unwrap();
    let swept = vault.gc_sweep(late + 2 * DAY, policy).unwrap();
    // Roots before the newest are out of retention, yet the snapshot keeps its root whole: the
    // sweep deleted garbage (the shards of roots nobody keeps) and not one shard of `big`.
    assert!(!swept.deleted.is_empty(), "the sweep collected garbage");
    let after = shard_names(&path);
    assert!(
        after.len() < before.len(),
        "{} -> {}",
        before.len(),
        after.len()
    );
    assert!(
        big_shards.is_subset(&after),
        "every shard of the file the snapshot names is still stored"
    );
    vault
        .snapshot_restore(late + 3 * DAY, At::Seq(snap.seq), RestoreScope::Path("big"))
        .unwrap();
    assert_eq!(tree(&vault)["big"], Some(big));
    // Without the snapshot the same collection deletes what only its root held.
    let (path2, id2) = make("gc-control");
    let mut control = held(&path2, &id2);
    commit(&mut control, NOW, vec![put("big", noise(900_000, 7))]);
    commit(
        &mut control,
        NOW + 2,
        vec![
            FsChange::Remove(b"big".to_vec()),
            put("small", noise(80, 8)),
        ],
    );
    commit(&mut control, NOW + 3, vec![put("small", noise(81, 9))]);
    let before2 = shard_count(&path2);
    control.gc_mark(late, policy).unwrap();
    let out = control.gc_sweep(late + 2 * DAY, policy).unwrap();
    assert!(!out.deleted.is_empty(), "the control vault has garbage");
    assert!(shard_count(&path2) < before2);
}

#[test]
fn a_pin_is_a_snapshot_that_retention_never_prunes() {
    // The guard's freeze will call this; nothing does yet.
    let (path, id) = make("pin");
    let mut vault = held(&path, &id);
    commit(&mut vault, NOW, vec![put("a", noise(50, 1))]);
    let pin = vault.snapshot_pin(NOW + 1).unwrap();
    assert!(pin.origin.is_pinned());
    let plain = vault
        .snapshot_create(NOW + 2, SnapshotOrigin::Timer)
        .unwrap();
    let pruned = vault
        .snapshot_prune(NOW + 400 * DAY, Policy::new(1, 1, 1).unwrap())
        .unwrap();
    assert_eq!(pruned, vec![plain.seq]);
    assert_eq!(vault.snapshot_list().unwrap(), vec![pin]);
}

#[test]
fn a_number_a_prune_freed_is_never_given_again() {
    let (path, id) = make("reuse");
    let mut vault = held(&path, &id);
    commit(&mut vault, NOW, vec![put("a", noise(50, 1))]);
    vault
        .snapshot_create(NOW + 1, SnapshotOrigin::Timer)
        .unwrap();
    vault
        .snapshot_create(NOW + 2, SnapshotOrigin::Timer)
        .unwrap();
    // Everything is older than a week: both go, and the set is empty.
    let pruned = vault
        .snapshot_prune(NOW + 400 * DAY, Policy::new(0, 0, 1).unwrap())
        .unwrap();
    assert_eq!(pruned, vec![1, 2]);
    assert_eq!(vault.snapshot_list().unwrap(), Vec::new());
    // The record files stay in the store, so the next number is above them.
    let next = vault
        .snapshot_create(NOW + 400 * DAY + 1, SnapshotOrigin::Hand)
        .unwrap();
    assert_eq!(next.seq, 3);
}

/// Every entry of the vault: what it is and, for a file, its bytes, class and stored mode.
#[derive(PartialEq, Eq, Debug)]
enum Shape {
    Dir,
    File {
        bytes: Vec<u8>,
        secret: bool,
        mode: Option<u16>,
        mtime_ns: Option<u64>,
    },
    Link(Vec<u8>),
}

fn shape(vault: &HeldVault) -> BTreeMap<String, Shape> {
    fn walk(vault: &HeldVault, dir: &str, out: &mut BTreeMap<String, Shape>) {
        for child in vault.fs_children(dir.as_bytes(), None, 10_000).unwrap() {
            let name = String::from_utf8(child.name).unwrap();
            let path = if dir.is_empty() {
                name
            } else {
                format!("{dir}/{name}")
            };
            let stat = vault.fs_stat(path.as_bytes()).unwrap().unwrap();
            match child.kind {
                FsKind::Dir => {
                    out.insert(path.clone(), Shape::Dir);
                    walk(vault, &path, out);
                }
                FsKind::Symlink => {
                    out.insert(
                        path.clone(),
                        Shape::Link(vault.fs_readlink(path.as_bytes()).unwrap()),
                    );
                }
                FsKind::File => {
                    let bytes = vault
                        .fs_read(path.as_bytes(), 0, usize::try_from(stat.size).unwrap())
                        .unwrap()
                        .as_slice()
                        .to_vec();
                    out.insert(
                        path,
                        Shape::File {
                            bytes,
                            secret: stat.secret,
                            mode: stat.mode,
                            mtime_ns: stat.mtime_ns,
                        },
                    );
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(vault, "", &mut out);
    out
}

fn secret_put(path: &str, bytes: Vec<u8>) -> FsChange<'static> {
    FsChange::Put {
        path: path.as_bytes().to_vec(),
        secret: true,
        mode: 0o600,
        mtime_ns: 9,
        source: Box::new(Cursor::new(bytes)),
    }
}

#[test]
fn a_whole_restore_puts_back_links_folders_secret_files_and_entries_that_changed_kind() {
    let (path, id) = make("kinds");
    let mut vault = held(&path, &id);
    commit(
        &mut vault,
        NOW,
        vec![
            put("keep", noise(40, 1)),
            FsChange::Symlink {
                path: b"ln".to_vec(),
                target: b"keep".to_vec(),
            },
            put("was_file", noise(60, 2)),
            put("was_dir/inner", noise(70, 3)),
            put("deep/a/b/c", noise(80, 4)),
            FsChange::Mkdir(b"empty".to_vec()),
            secret_put("keys/id", noise(90, 5)),
            put("plain_then_secret", noise(95, 6)),
        ],
    );
    let wanted = shape(&vault);
    assert!(matches!(wanted["ln"], Shape::Link(_)));
    assert!(matches!(
        wanted["keys/id"],
        Shape::File { secret: true, .. }
    ));
    let snap = vault
        .snapshot_create(NOW + 1, SnapshotOrigin::Hand)
        .unwrap();
    // Every kind of entry is replaced by another: a link by a file, a file by a folder, a folder
    // by a file, a secret file by an ordinary one and the reverse; an empty folder and a deep
    // chain are removed; the neighbour is changed.
    commit(
        &mut vault,
        NOW + 2,
        vec![
            FsChange::Remove(b"ln".to_vec()),
            put("ln", noise(10, 11)),
            FsChange::Remove(b"was_file".to_vec()),
            put("was_file/child", noise(10, 12)),
            FsChange::Remove(b"was_dir/inner".to_vec()),
            FsChange::Remove(b"was_dir".to_vec()),
            put("was_dir", noise(10, 13)),
            FsChange::Remove(b"deep/a/b/c".to_vec()),
            FsChange::Remove(b"deep/a/b".to_vec()),
            FsChange::Remove(b"deep/a".to_vec()),
            FsChange::Remove(b"deep".to_vec()),
            FsChange::Remove(b"empty".to_vec()),
            FsChange::Remove(b"keys/id".to_vec()),
            put("keys/id", noise(90, 5)),
            FsChange::Remove(b"plain_then_secret".to_vec()),
            secret_put("plain_then_secret", noise(95, 6)),
            put("keep", noise(41, 14)),
        ],
    );
    assert_ne!(shape(&vault), wanted);
    let out = vault
        .snapshot_restore(NOW + 3, At::Seq(snap.seq), RestoreScope::All)
        .unwrap();
    assert!(out.changes > 5 && out.pre_snapshot.is_some(), "{out:?}");
    assert_eq!(shape(&vault), wanted, "the vault is what the snapshot had");
    // Again: nothing differs, so nothing is written, and no safety snapshot is made for it.
    let roots = files(&path, "store/roots").len();
    let listed = vault.snapshot_list().unwrap().len();
    let again = vault
        .snapshot_restore(NOW + 4, At::Seq(snap.seq), RestoreScope::All)
        .unwrap();
    assert_eq!(
        (again.root_seq, again.changes, again.pre_snapshot),
        (None, 0, None)
    );
    assert_eq!(files(&path, "store/roots").len(), roots);
    assert_eq!(vault.snapshot_list().unwrap().len(), listed);
}

#[test]
fn a_file_written_again_with_the_same_bytes_and_mode_is_not_a_change_but_another_mode_is() {
    let (path, id) = make("same");
    let mut vault = held(&path, &id);
    commit(&mut vault, NOW, vec![put("f", noise(300_000, 1))]);
    let snap = vault
        .snapshot_create(NOW + 1, SnapshotOrigin::Hand)
        .unwrap();
    // A new version with the same content and attributes: the entry differs, the bytes do not.
    commit(&mut vault, NOW + 2, vec![put("f", noise(300_000, 1))]);
    let same = vault
        .snapshot_restore(NOW + 3, At::Seq(snap.seq), RestoreScope::Path("f"))
        .unwrap();
    assert_eq!((same.root_seq, same.changes), (None, 0));
    // The same bytes with another time: the manifest differs, so the file is put back as it was.
    commit(
        &mut vault,
        NOW + 4,
        vec![FsChange::Put {
            path: b"f".to_vec(),
            secret: false,
            mode: 0o640,
            mtime_ns: 77,
            source: Box::new(Cursor::new(noise(300_000, 1))),
        }],
    );
    let different = vault
        .snapshot_restore(NOW + 5, At::Seq(snap.seq), RestoreScope::Path("f"))
        .unwrap();
    assert_eq!(different.changes, 1);
    let stat = vault.fs_stat(b"f").unwrap().unwrap();
    assert_eq!((stat.mode, stat.mtime_ns), (Some(0o640), Some(5)));
}

#[test]
fn a_restore_of_many_files_and_a_big_one_puts_them_all_back() {
    let (path, id) = make("many");
    let mut vault = held(&path, &id);
    let changes: Vec<_> = (0..60_u64)
        .map(|i| {
            put(
                &format!("d/f{i:02}"),
                noise(2_000 + usize::try_from(i).unwrap(), i),
            )
        })
        .chain([put("big", noise(2_500_000, 99))])
        .collect();
    commit(&mut vault, NOW, changes);
    let wanted = shape(&vault);
    let snap = vault
        .snapshot_create(NOW + 1, SnapshotOrigin::Hand)
        .unwrap();
    let rewrites: Vec<_> = (0..60_u64)
        .map(|i| put(&format!("d/f{i:02}"), noise(1_000, 500 + i)))
        .chain([FsChange::Remove(b"big".to_vec())])
        .collect();
    commit(&mut vault, NOW + 2, rewrites);
    let out = vault
        .snapshot_restore(NOW + 3, At::Seq(snap.seq), RestoreScope::All)
        .unwrap();
    assert_eq!(out.changes, 61);
    assert_eq!(shape(&vault), wanted);
}

#[test]
fn a_damaged_record_of_one_snapshot_does_not_stop_a_restore_of_another() {
    let (path, id) = make("beside");
    let mut vault = held(&path, &id);
    commit(&mut vault, NOW, vec![put("a", noise(60, 1))]);
    let s1 = vault
        .snapshot_create(NOW + 10, SnapshotOrigin::Timer)
        .unwrap();
    commit(&mut vault, NOW + 11, vec![put("a", noise(60, 2))]);
    let s2 = vault
        .snapshot_create(NOW + 20, SnapshotOrigin::Timer)
        .unwrap();
    commit(&mut vault, NOW + 21, vec![put("a", noise(60, 3))]);
    let s3 = vault
        .snapshot_create(NOW + 30, SnapshotOrigin::Timer)
        .unwrap();
    // The first record is gone, the third is changed by a bit.
    let records = files(&path, "store/snapshots");
    fs::remove_file(&records[0]).unwrap();
    let mut bytes = fs::read(&records[2]).unwrap();
    bytes[40] ^= 1;
    fs::write(&records[2], &bytes).unwrap();
    assert!(
        vault.snapshot_list().is_err(),
        "the damage is found when all are read"
    );
    // The second restores, by number and by time, and the damaged ones refuse on their own.
    vault
        .snapshot_restore(NOW + 40, At::Seq(s2.seq), RestoreScope::Path("a"))
        .unwrap();
    assert_eq!(tree(&vault)["a"], Some(noise(60, 2)));
    vault
        .snapshot_restore(NOW + 41, At::Time(NOW + 25), RestoreScope::Path("a"))
        .unwrap();
    for bad in [s1.seq, s3.seq] {
        assert!(
            vault
                .snapshot_restore(NOW + 42, At::Seq(bad), RestoreScope::Path("a"))
                .is_err(),
            "snapshot {bad}"
        );
    }
    // Retention reads no record: the damaged ones can be pruned, and the set is whole again.
    let pruned = vault
        .snapshot_prune(NOW + 400 * DAY, Policy::new(0, 0, 1).unwrap())
        .unwrap();
    assert_eq!(pruned.len(), 3);
    assert_eq!(vault.snapshot_list().unwrap(), Vec::new());
}

#[test]
fn a_whole_restore_that_fails_leaves_no_safety_snapshot_and_no_root() {
    let (path, id) = make("atomic");
    let mut vault = held(&path, &id);
    // `a` and `big` are put in commits of their own, so they do not share a data pack.
    commit(&mut vault, NOW, vec![put("a", noise(50, 1))]);
    commit(&mut vault, NOW, vec![put("big", noise(900_000, 5))]);
    let snap = vault
        .snapshot_create(NOW + 1, SnapshotOrigin::Hand)
        .unwrap();
    commit(
        &mut vault,
        NOW + 2,
        vec![FsChange::Remove(b"big".to_vec()), put("a", noise(50, 2))],
    );
    // The data pack of `big` is lost from the store (a hostile or failing backend).
    for shard in shard_names(&path) {
        if fs::metadata(&shard).unwrap().len() > 600_000 {
            fs::remove_file(shard).unwrap();
        }
    }
    let roots = files(&path, "store/roots").len();
    let listed = vault.snapshot_list().unwrap();
    let failed = vault.snapshot_restore(NOW + 3, At::Seq(snap.seq), RestoreScope::All);
    assert!(failed.is_err(), "the file cannot be read back");
    assert_eq!(
        files(&path, "store/roots").len(),
        roots,
        "no root was written"
    );
    assert_eq!(
        vault.snapshot_list().unwrap(),
        listed,
        "no pinned snapshot was left behind"
    );
    // What is left is still usable: the other file restores.
    vault
        .snapshot_restore(NOW + 4, At::Seq(snap.seq), RestoreScope::Path("a"))
        .unwrap();
    assert_eq!(tree(&vault)["a"], Some(noise(50, 1)));
}

#[test]
fn the_hourly_snapshot_is_taken_when_the_newest_is_an_hour_old_and_prunes_by_the_default_policy() {
    // E11: the key holder's timer asks this every few minutes; it makes one snapshot per gap
    // (never a burst after a suspend), by the wall clock, and prunes in the same call.
    let (path, id) = make("hourly");
    let mut vault = held(&path, &id);
    commit(&mut vault, NOW, vec![put("a", noise(50, 1))]);
    let first = vault
        .snapshot_hourly(NOW + 5, NOW + 5)
        .unwrap()
        .expect("none yet: due");
    let created = first.created.expect("taken");
    assert_eq!((created.seq, created.origin), (1, SnapshotOrigin::Timer));
    assert_eq!(first.pruned, Vec::<u64>::new());
    let root = vault.summary().root_seq;
    assert!(
        vault
            .snapshot_hourly(NOW + 5 + HOUR - 1, NOW + 5 + HOUR - 1)
            .unwrap()
            .is_none(),
        "not due"
    );
    assert_eq!(
        vault.summary().root_seq,
        root,
        "a call that is not due commits nothing"
    );
    // A suspend of three days: one snapshot, not seventy-two.
    let late = NOW + 5 + 3 * DAY;
    let next = vault.snapshot_hourly(late, late).unwrap().expect("due");
    assert_eq!(next.created.expect("taken").seq, 2);
    assert!(vault.snapshot_hourly(late + 1, late + 1).unwrap().is_none());
    assert_eq!(
        vault.snapshot_list().unwrap().len(),
        2,
        "both inside the 30-day window"
    );
    // Only the timer's snapshots decide whether the hourly one is due: a pin and a snapshot by
    // hand do not, and a future-dated one of the timer does not either.
    vault.snapshot_pin(late + 2 * HOUR).unwrap();
    vault
        .snapshot_create(late + 2 * HOUR + 1, SnapshotOrigin::Hand)
        .unwrap();
    assert!(
        vault
            .snapshot_hourly(late + 2 * HOUR + 2, late + 2 * HOUR + 2)
            .unwrap()
            .is_some(),
        "a pin and a hand-made snapshot are not the timer's"
    );
    vault
        .snapshot_create(late + 100 * DAY, SnapshotOrigin::Timer)
        .unwrap();
    assert!(
        vault
            .snapshot_hourly(late + 4 * HOUR, late + 4 * HOUR)
            .unwrap()
            .is_some(),
        "the newest timer snapshot not dated after now decides, not a future-dated one"
    );
    // The timer's snapshot is the daily/weekly bucket winner and old ones are pruned by it.
    let far = late + 200 * DAY;
    let made = vault.snapshot_hourly(far, far).unwrap().expect("due");
    assert!(
        !made.pruned.is_empty(),
        "snapshots past every window go in the same call"
    );
    vault.log(usize::MAX).unwrap();
}

#[test]
fn a_wall_clock_moved_forward_does_not_prune_what_the_retention_clock_has_not_reached() {
    // E17, M-32, T-77: the hourly prune by the wall clock alone would drop every timer snapshot
    // outside the windows when the clock is moved forward, with no delay and no presence. The
    // key holder passes the time of its retention clock, which a wall clock does not move.
    let (path, id) = make("clock-forward-prune");
    let mut vault = held(&path, &id);
    commit(&mut vault, NOW, vec![put("a", noise(50, 1))]);
    for hour in 0..6 {
        let at = NOW + 5 + hour * HOUR;
        vault.snapshot_hourly(at, at).unwrap().expect("due");
    }
    let before = vault.snapshot_list().unwrap().len();
    assert_eq!(before, 6);
    // The wall clock jumps 400 days; the retention clock has advanced only an hour.
    let jumped = NOW + 400 * DAY;
    let retention = NOW + 5 + 6 * HOUR;
    let made = vault
        .snapshot_hourly(jumped, retention)
        .unwrap()
        .expect("due");
    assert_eq!(made.pruned, Vec::<u64>::new(), "no prune on a jumped clock");
    assert_eq!(vault.snapshot_list().unwrap().len(), before + 1);
    // The same call with the wall clock as the prune time is what an unguarded timer did.
    let again = jumped + HOUR;
    let unguarded = vault.snapshot_hourly(again, again).unwrap().expect("due");
    assert!(
        !unguarded.pruned.is_empty(),
        "the unguarded prune drops them"
    );
}
