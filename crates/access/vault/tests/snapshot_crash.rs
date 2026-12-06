//! A crash at every step of a commit, a snapshot, a prune and garbage collection (marking and
//! sweeping) leaves every snapshot the vault still lists restorable: no interleaving loses a
//! shard a kept snapshot needs (FS-87, FS-91, E11).
#![cfg(target_os = "linux")]

#[path = "../../../engine/store/tests/common/sim_fs.rs"]
mod sim_fs;

use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_core::write::Change;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_snapshot::Policy;
use crypthix_store::{GcPolicy, LocalBackend, VaultDir, WriterLock};
use crypthix_testkit::for_each_case;
use crypthix_types::id::VaultId;
use crypthix_types::registry::SnapshotOrigin;
use crypthix_vault::error::VaultError;
use crypthix_vault::flow;
use crypthix_vault::gc::{mark, sweep_due};
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::read::read_file;
use crypthix_vault::session::{Opened, Trust, open_vault};
use crypthix_vault::snapshot::{At, RestoreScope, create, list, prune, restore};
use sim_fs::{IMAGES, Image, SimFs};

const NOW: u64 = 1_700_000_000;
const DAY: u64 = 86_400;
const LATER: u64 = NOW + 40 * DAY;

fn secret() -> Passphrase {
    Passphrase::new_normalized("violet kettle sparrow mosaic lantern".to_owned()).expect("p")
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

fn open(backend: &LocalBackend<SimFs>, id: &VaultId, sheet: &str) -> Result<Opened, String> {
    open_vault(
        backend,
        backend.fs(),
        id,
        &Credential::Recovery(sheet),
        &Trust::Strict,
    )
    .map_err(|e| e.to_string())
}

fn put(path: &str, bytes: Vec<u8>) -> Change<'static> {
    Change::PutFile {
        path: IndexPath::try_new(path.as_bytes()).expect("path"),
        class: ObjectClass::Ordinary,
        source: Box::new(Cursor::new(bytes)),
        fs_attrs: None,
    }
}

fn remove(path: &str) -> Change<'static> {
    Change::Remove(IndexPath::try_new(path.as_bytes()).expect("path"))
}

fn commit(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &LocalBackend<SimFs>,
    changes: Vec<Change<'static>>,
    now: u64,
) -> Result<(), VaultError> {
    let landed = flow::commit_with_entries(
        opened,
        lock,
        backend,
        backend.fs(),
        changes,
        now,
        Vec::new(),
    )?;
    opened.root = landed.root;
    opened.state = Some(landed.state);
    opened.log_tail = landed.log_tail;
    Ok(())
}

/// The whole story, stopping at the first step the crash or a refusal ends.
fn story(
    opened: &mut Opened,
    lock: &WriterLock,
    dir: &VaultDir,
    backend: &LocalBackend<SimFs>,
    big: &[u8],
) -> Result<(), VaultError> {
    let fs = backend.fs();
    let gc = GcPolicy::DEFAULT;
    commit(opened, lock, backend, vec![put("big", big.to_vec())], NOW)?;
    create(opened, lock, backend, fs, NOW + 1, SnapshotOrigin::Hand)?;
    commit(
        opened,
        lock,
        backend,
        vec![remove("big"), put("small", noise(60, 2))],
        NOW + 2,
    )?;
    // A pinned one of the tree without `big`: retention never prunes it.
    create(opened, lock, backend, fs, NOW + 3, SnapshotOrigin::Pin)?;
    // Out of retention but for the newest root: only the snapshot keeps `big`.
    mark(opened, lock, dir, backend, fs, LATER, gc)?;
    sweep_due(opened, lock, dir, backend, fs, LATER + 2 * DAY, gc)?;
    prune(
        opened,
        lock,
        backend,
        fs,
        LATER + 2 * DAY,
        Policy::new(0, 0, 1).expect("policy"),
    )?;
    // After the prune: a whole-vault restore (a pinned snapshot of the current tree and a
    // second commit with the log entries) and a plain commit, then another collection.
    restore(
        opened,
        lock,
        backend,
        fs,
        LATER + 3 * DAY,
        At::Seq(2),
        RestoreScope::All,
    )?;
    commit(
        opened,
        lock,
        backend,
        vec![put("later", noise(70, 3))],
        LATER + 3 * DAY,
    )?;
    mark(opened, lock, dir, backend, fs, LATER + 4 * DAY, gc)?;
    sweep_due(opened, lock, dir, backend, fs, LATER + 6 * DAY, gc)?;
    Ok(())
}

fn shards(fs: &SimFs) -> std::collections::BTreeSet<String> {
    fs.names()
        .into_iter()
        .filter(|n| n.contains("/shards/"))
        .collect()
}

#[test]
fn a_crash_at_every_step_of_snapshots_prune_and_collection_loses_no_shard_a_snapshot_needs() {
    let secret = secret();
    let backend = LocalBackend::new(SimFs::with_layout());
    let made = init_into(
        &backend,
        backend.fs(),
        &InitParams {
            passphrase: &secret,
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: NOW,
        },
    )
    .expect("init");
    let sheet = String::from_utf8(made.sheet.as_slice().to_vec()).expect("words");
    let scratch = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("sc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = VaultDir::create(&scratch.join("v")).expect("dir");
    let lock = dir.lock_writer().expect("lock");
    let base = backend.fs().image(Image::Lost);
    let big = noise(200_000, 1);
    let run = |fs: SimFs, crash: Option<u64>| {
        let backend = LocalBackend::new(fs);
        let mut opened = open(&backend, &made.vault_id, &sheet).unwrap_or_else(|e| panic!("{e}"));
        let before = backend.fs().ops();
        if let Some(c) = crash {
            backend.fs().crash_after(c);
        }
        let result = story(&mut opened, &lock, &dir, &backend, &big);
        (backend, result.map_err(|e| e.to_string()), before)
    };
    let (dry, finished, before) = run(base.image(Image::Lost), None);
    assert_eq!(finished, Ok(()), "the dry run");
    let total = dry.fs().ops() - before;
    assert!(total > 60, "{total} steps");
    // The story ends with `big` collected: the crash test sees the deletion, not only the keep.
    let grown = {
        let (kept, ..) =
            run_until_second_collection(&base, &made.vault_id, &sheet, &lock, &dir, &big);
        shards(kept.fs())
    };
    assert!(
        !grown.is_subset(&shards(dry.fs())),
        "the last sweep deletes the shards of `big`"
    );
    let small = noise(60, 2);
    let restored = AtomicU64::new(0);
    for_each_case(total + 3, |crash| {
        let (crashed, ..) = run(base.image(Image::Lost), Some(crash));
        for image in IMAGES {
            let restarted = LocalBackend::new(crashed.fs().image(image));
            let mut opened = open(&restarted, &made.vault_id, &sheet)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: does not open: {e}"))?;
            let listed = list(&restarted, &opened)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: list: {e}"))?;
            for snapshot in listed {
                // The whole tree comes back from the snapshot's own root, so a shard a kept
                // snapshot needs and the sweep deleted is found. Snapshot 1 held `big`, 2 held
                // `small`; whatever else a snapshot holds must read back right.
                restore(
                    &mut opened,
                    &lock,
                    &restarted,
                    restarted.fs(),
                    LATER + 7 * DAY,
                    At::Seq(snapshot.seq),
                    RestoreScope::All,
                )
                .map_err(|e| format!("crash {crash}/{total} {image:?}: restore: {e}"))?;
                restored.fetch_add(1, Ordering::Relaxed);
                for (name, want) in [("big", &big[..]), ("small", &small[..])] {
                    let mut out = Vec::new();
                    let read = read_file(&restarted, &opened, name, &mut out);
                    let must = (snapshot.seq == 1 && name == "big")
                        || (snapshot.seq == 2 && name == "small");
                    match read {
                        Ok(_) if out != want => {
                            return Err(format!("crash {crash}/{total} {image:?}: wrong bytes"));
                        }
                        Err(e) if must => {
                            return Err(format!(
                                "crash {crash}/{total} {image:?}: snapshot {} read {name}: {e}",
                                snapshot.seq
                            ));
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
    assert!(
        restored.load(Ordering::Relaxed) > total,
        "the restores ran: {}",
        restored.load(Ordering::Relaxed)
    );
}

/// The story up to and including the first sweep, for the shard count before the second one.
fn run_until_second_collection(
    base: &SimFs,
    id: &VaultId,
    sheet: &str,
    lock: &WriterLock,
    dir: &VaultDir,
    big: &[u8],
) -> (LocalBackend<SimFs>,) {
    let backend = LocalBackend::new(base.image(Image::Lost));
    let mut opened = open(&backend, id, sheet).unwrap_or_else(|e| panic!("{e}"));
    let fs = backend.fs();
    let gc = GcPolicy::DEFAULT;
    commit(
        &mut opened,
        lock,
        &backend,
        vec![put("big", big.to_vec())],
        NOW,
    )
    .expect("put");
    create(
        &mut opened,
        lock,
        &backend,
        fs,
        NOW + 1,
        SnapshotOrigin::Hand,
    )
    .expect("snapshot");
    commit(
        &mut opened,
        lock,
        &backend,
        vec![remove("big"), put("small", noise(60, 2))],
        NOW + 2,
    )
    .expect("change");
    create(
        &mut opened,
        lock,
        &backend,
        fs,
        NOW + 3,
        SnapshotOrigin::Pin,
    )
    .expect("pinned");
    mark(&mut opened, lock, dir, &backend, fs, LATER, gc).expect("mark");
    sweep_due(&mut opened, lock, dir, &backend, fs, LATER + 2 * DAY, gc).expect("sweep");
    (backend,)
}
