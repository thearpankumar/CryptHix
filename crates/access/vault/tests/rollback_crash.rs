//! A crash at every step of a rollback leaves the vault either as the attack left it, with no
//! Restore entry in the log, or rolled back, with exactly one entry in the root that holds the
//! restore, and a retry on what the crash left finishes the job (FS-87, FS-88, U3).
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, reason = "tests")]

#[path = "../../../engine/store/tests/common/sim_fs.rs"]
mod sim_fs;

use std::collections::BTreeSet;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_core::write::Change;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_guard::path_hash;
use crypthix_keys::Credential;
use crypthix_log::{DenySummary, Draft, KIND_GUARD_ALERT, Presence};
use crypthix_store::{LocalBackend, VaultDir, WriterLock};
use crypthix_testkit::for_each_case;
use crypthix_types::id::VaultId;
use crypthix_types::registry::SnapshotOrigin;
use crypthix_vault::flow;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::log::verify_log;
use crypthix_vault::read::read_file;
use crypthix_vault::rollback::{Attribution, RollbackRequest, Scope, rollback};
use crypthix_vault::session::{Opened, Trust, open_vault};
use crypthix_vault::snapshot::create;
use sim_fs::{IMAGES, Image, SimFs};

const NOW: u64 = 1_700_000_000;
const OFFENDER: [u8; 32] = [0xee; 32];

fn secret() -> Passphrase {
    Passphrase::new_normalized("violet kettle sparrow mosaic lantern".to_owned()).expect("p")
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

fn put(path: &str, bytes: &[u8]) -> Change<'static> {
    Change::PutFile {
        path: IndexPath::try_new(path.as_bytes()).expect("path"),
        class: ObjectClass::Ordinary,
        source: Box::new(Cursor::new(bytes.to_vec())),
        fs_attrs: None,
    }
}

fn commit(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &LocalBackend<SimFs>,
    changes: Vec<Change<'static>>,
    now: u64,
    entries: Vec<Draft>,
) {
    let landed =
        flow::commit_with_entries(opened, lock, backend, backend.fs(), changes, now, entries)
            .unwrap_or_else(|e| panic!("{e}"));
    opened.root = landed.root;
    opened.state = Some(landed.state);
    opened.log_tail = landed.log_tail;
}

fn request(scope: Scope) -> RollbackRequest {
    RollbackRequest {
        offender: OFFENDER,
        scope,
        attribution: Attribution {
            offender: ["a", "b", "evil"]
                .iter()
                .map(|p| path_hash(p.as_bytes()))
                .collect(),
            others: BTreeSet::new(),
        },
        presence: Presence::Passphrase,
        expect_snapshot: None,
    }
}

/// The vault as an attack leaves it: a clean snapshot, then two files overwritten, one planted
/// and the guard's first alert logged in the same commit.
fn attacked(opened: &mut Opened, lock: &WriterLock, backend: &LocalBackend<SimFs>) {
    commit(
        opened,
        lock,
        backend,
        vec![put("a", b"alpha"), put("b", b"bravo"), put("c", b"charlie")],
        NOW,
        Vec::new(),
    );
    create(
        opened,
        lock,
        backend,
        backend.fs(),
        NOW + 1_000,
        SnapshotOrigin::Timer,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let alert = DenySummary {
        program: OFFENDER,
        path: [1; 32],
        operation: 22,
        count: 1,
        since: NOW + 3_100,
        until: NOW + 3_100,
        tree: Vec::new(),
    };
    commit(
        opened,
        lock,
        backend,
        vec![
            put("a", b"\x13\x37 x"),
            put("b", b"\x13\x37 y"),
            put("evil", b"note"),
        ],
        NOW + 3_000,
        vec![Draft {
            kind: KIND_GUARD_ALERT,
            details: alert.encode().expect("encodes"),
        }],
    );
}

fn read(backend: &LocalBackend<SimFs>, opened: &Opened, name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    read_file(backend, opened, name, &mut out).ok().map(|_| out)
}

/// The tree as a string, the root of each Restore entry the log holds and how many pinned
/// snapshots the vault lists.
fn state(backend: &LocalBackend<SimFs>, opened: &Opened) -> (String, Vec<u64>, usize) {
    let files: Vec<String> = ["a", "b", "c", "evil"]
        .iter()
        .map(|n| {
            format!(
                "{n}={}",
                read(backend, opened, n)
                    .map_or("-".to_owned(), |b| String::from_utf8_lossy(&b).into_owned())
            )
        })
        .collect();
    let mut restores = Vec::new();
    verify_log(backend, opened, &mut |line| {
        if line.text.starts_with("Rollback of") {
            restores.push(line.root_seq);
        }
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let pins = crypthix_vault::snapshot::list(backend, opened)
        .unwrap_or_else(|e| panic!("{e}"))
        .iter()
        .filter(|s| s.origin == SnapshotOrigin::Pin)
        .count();
    (files.join(","), restores, pins)
}

const ATTACKED: &str = "a=\x13\x37 x,b=\x13\x37 y,c=charlie,evil=note";
const CLEAN: &str = "a=alpha,b=bravo,c=charlie,evil=-";

#[test]
fn a_crash_at_every_step_of_a_rollback_leaves_the_attack_or_the_whole_restore_and_never_half() {
    crash_at_every_step(Scope::Affected, 0);
}

#[test]
fn a_crash_at_every_step_of_a_whole_vault_rollback_leaves_no_pin_and_no_entry_or_one_pin_and_one_entry()
 {
    crash_at_every_step(Scope::Vault, 1);
}

/// Runs `scope` with a crash at every step: the vault is either as the attack left it, with no
/// entry and no pin, or rolled back with one entry in the restore's root and `pins` pins; a retry
/// leaves one entry and the same pins.
fn crash_at_every_step(scope: Scope, pins: usize) {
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
        .join(format!("rc-{scope:?}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = VaultDir::create(&scratch.join("v")).expect("dir");
    let lock = dir.lock_writer().expect("lock");
    let base = backend.fs().image(Image::Lost);
    let run = |fs: SimFs, crash: Option<u64>| {
        let backend = LocalBackend::new(fs);
        let mut opened = open(&backend, &made.vault_id, &sheet).unwrap_or_else(|e| panic!("{e}"));
        attacked(&mut opened, &lock, &backend);
        assert_eq!(
            state(&backend, &opened),
            (ATTACKED.to_owned(), Vec::new(), 0)
        );
        let before = backend.fs().ops();
        if let Some(c) = crash {
            backend.fs().crash_after(c);
        }
        let result = rollback(
            &mut opened,
            &lock,
            &backend,
            backend.fs(),
            NOW + 4_000,
            &request(scope),
        );
        (backend, opened, result.map_err(|e| e.to_string()), before)
    };
    let (dry, opened, done, before) = run(base.image(Image::Lost), None);
    done.expect("the dry run of the whole story");
    let total = dry.fs().ops() - before;
    assert!(total > 10, "{total} steps");
    let (files, restores, pinned) = state(&dry, &opened);
    assert_eq!(files, CLEAN);
    assert_eq!(
        restores,
        vec![opened.root.root_seq().get()],
        "one entry, in the root of the restore"
    );
    assert_eq!(pinned, pins);
    let landed = AtomicU64::new(0);
    for_each_case(total + 3, |crash| {
        let (crashed, ..) = run(base.image(Image::Lost), Some(crash));
        for image in IMAGES {
            let restarted = LocalBackend::new(crashed.fs().image(image));
            let mut opened = open(&restarted, &made.vault_id, &sheet)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: does not open: {e}"))?;
            let (files, restores, pinned) = state(&restarted, &opened);
            match (files.as_str(), restores.as_slice(), pinned) {
                (ATTACKED, [], 0) => {}
                (CLEAN, [root], n) if *root == opened.root.root_seq().get() && n == pins => {
                    landed.fetch_add(1, Ordering::Relaxed);
                }
                other => {
                    return Err(format!(
                        "crash {crash}/{total} {image:?}: half a rollback: {other:?}"
                    ));
                }
            }
            // A retry on what the crash left finishes the job, with one entry in all.
            rollback(
                &mut opened,
                &lock,
                &restarted,
                restarted.fs(),
                NOW + 5_000,
                &request(scope),
            )
            .map_err(|e| format!("crash {crash}/{total} {image:?}: retry: {e}"))?;
            let (files, restores, pinned) = state(&restarted, &opened);
            if files != CLEAN || restores.len() != 1 || pinned != pins {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: after the retry {files}, {} entries, \
                     {pinned} pins",
                    restores.len()
                ));
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
    assert!(
        landed.load(Ordering::Relaxed) > 0,
        "some crash came after the landing"
    );
}
