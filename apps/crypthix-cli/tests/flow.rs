//! The order lock, commit, root, device state, and what a restart finds after a crash at every
//! step of the file model (M-44, FS-81, FS-87), plus the refusal of a rolled-back or forked root
//! (TV-15, T-41, T-44).

#[path = "../../../crates/engine/store/tests/common/sim_fs.rs"]
mod sim_fs;

use std::io::Cursor;
use std::path::PathBuf;

use crypthix_cli::flow;
use crypthix_cli::init::{InitParams, init_into};
use crypthix_cli::session::{Opened, Trust, open_vault};
use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_core::write::Change;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, StateRead, VaultDir, WriterLock, read_state};
use crypthix_testkit::for_each_case;
use crypthix_types::id::VaultId;
use sim_fs::{IMAGES, Image, SimFs};

const NOW: u64 = 1_700_000_000;

struct Made {
    backend: LocalBackend<SimFs>,
    vault_id: VaultId,
    sheet: String,
    _dir: VaultDir,
    lock: WriterLock,
}

fn scratch(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn made() -> Made {
    let backend = LocalBackend::new(SimFs::with_layout());
    let secret = Passphrase::new_normalized("correct horse battery staple".to_owned()).expect("p");
    let init = init_into(
        &backend,
        backend.fs(),
        &InitParams {
            passphrase: &secret,
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: NOW,
        },
    )
    .expect("init");
    let dir = VaultDir::create(&scratch("flow").join("v")).expect("dir");
    let lock = dir.lock_writer().expect("lock");
    Made {
        backend,
        vault_id: init.vault_id,
        sheet: String::from_utf8(init.sheet.as_slice().to_vec()).expect("words"),
        _dir: dir,
        lock,
    }
}

fn open(
    backend: &LocalBackend<SimFs>,
    id: &VaultId,
    sheet: &str,
    trust: &Trust<'_>,
) -> Result<Opened, crypthix_cli::error::CliError> {
    open_vault(
        backend,
        backend.fs(),
        id,
        &Credential::Recovery(sheet),
        trust,
    )
}

fn put(name: &str, bytes: Vec<u8>) -> Change<'static> {
    Change::PutFile {
        path: IndexPath::try_new(name.as_bytes()).expect("path"),
        class: ObjectClass::Ordinary,
        source: Box::new(Cursor::new(bytes)),
    }
}

fn stored_state_seq(opened: &Opened, backend: &LocalBackend<SimFs>) -> u64 {
    match read_state(backend.fs(), &opened.ctx.state_key, true).expect("state") {
        StateRead::Known(state) => state.last_root_seq.get(),
        _ => panic!("no state"),
    }
}

#[test]
fn a_commit_moves_the_device_state_only_after_its_root_landed() {
    let m = made();
    let o =
        open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(stored_state_seq(&o, &m.backend), 1);
    let landed = flow::commit(
        &o,
        &m.lock,
        &m.backend,
        m.backend.fs(),
        [put("a.txt", vec![7; 5000])],
        NOW + 1,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(landed.root.root_seq().get(), 2);
    assert_eq!(landed.state.last_root_seq.get(), 2);
    assert_eq!(stored_state_seq(&o, &m.backend), 2);
    let again =
        open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(again.root.root_seq().get(), 2);
}

#[test]
fn a_crash_at_every_step_leaves_a_root_the_state_is_never_ahead_of() {
    let m = made();
    let base = m.backend.fs().image(Image::Lost);
    let run = |fs: SimFs, crash: Option<u64>| {
        let backend = LocalBackend::new(fs);
        let o =
            open(&backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
        let before = backend.fs().ops();
        if let Some(c) = crash {
            backend.fs().crash_after(c);
        }
        let result = flow::commit(
            &o,
            &m.lock,
            &backend,
            backend.fs(),
            [put("a.txt", vec![9; 40_000])],
            NOW + 1,
        );
        (backend, result.is_ok(), before)
    };
    let (dry, ok, before) = run(base.image(Image::Lost), None);
    assert!(ok);
    let total = dry.fs().ops() - before;
    assert!(total > 20, "{total} steps");
    for_each_case(total + 3, |crash| {
        let (backend, done, _) = run(base.image(Image::Lost), Some(crash));
        for image in IMAGES {
            let restarted = LocalBackend::new(backend.fs().image(image));
            let o = open(&restarted, &m.vault_id, &m.sheet, &Trust::Strict)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: does not open: {e}"))?;
            let (root, state) = (o.root.root_seq().get(), stored_state_seq(&o, &restarted));
            if state > root || root > state + 1 || !(1..=2).contains(&root) || (done && root != 2) {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: root {root}, state {state}, done {done}"
                ));
            }
            // The next commit works on what is left, and moves the state to its own root.
            let next = flow::commit(
                &o,
                &m.lock,
                &restarted,
                restarted.fs(),
                [put("b.txt", vec![1; 3000])],
                NOW + 2,
            )
            .map_err(|e| format!("crash {crash}/{total} {image:?}: next commit: {e}"))?;
            if next.state.last_root_seq != next.root.root_seq() {
                return Err("state does not follow the root".to_owned());
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}

#[test]
fn a_rolled_back_store_is_refused_as_rollback() {
    let m = made();
    let o =
        open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
    flow::commit(
        &o,
        &m.lock,
        &m.backend,
        m.backend.fs(),
        [put("a.txt", vec![7; 100])],
        NOW + 1,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let root2 = "store/roots/00000000000000000002.chx";
    assert!(
        crypthix_store::Fs::remove(m.backend.fs(), std::path::Path::new(root2)).expect("removes")
    );
    let error = open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict)
        .err()
        .expect("refused");
    assert!(error.to_string().contains("Rollback"), "{error}");
    assert_eq!(error.exit_code(), 3);
}

#[test]
fn a_forked_root_is_refused_as_fork() {
    let m = made();
    let base = m.backend.fs().image(Image::Lost);
    let side_a = LocalBackend::new(base.image(Image::Lost));
    let side_b = LocalBackend::new(base.image(Image::Lost));
    for (backend, name) in [(&side_a, "a.txt"), (&side_b, "b.txt")] {
        let o =
            open(backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
        flow::commit(
            &o,
            &m.lock,
            backend,
            backend.fs(),
            [put(name, vec![5; 100])],
            NOW + 1,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    }
    // Side A accepted its root 2; the other side's root 2 is put in its place.
    let root2 = "store/roots/00000000000000000002.chx";
    let theirs = side_b
        .fs()
        .content(root2)
        .expect("root 2 of the other side");
    crypthix_store::Fs::remove(side_a.fs(), std::path::Path::new(root2)).expect("removes");
    side_a.fs().plant(root2, &theirs);
    let error = open(&side_a, &m.vault_id, &m.sheet, &Trust::Strict)
        .err()
        .expect("refused");
    assert!(error.to_string().contains("Fork"), "{error}");
}

#[test]
fn a_lost_or_damaged_state_is_state_lost_until_the_user_retrusts() {
    let m = made();
    let o =
        open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
    crypthix_store::Fs::remove(m.backend.fs(), std::path::Path::new("device/state.chx"))
        .expect("removes");
    let error = open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict)
        .err()
        .expect("refused");
    assert!(error.to_string().contains("StateLost"), "{error}");
    // Damaged, not missing, is the same.
    m.backend
        .fs()
        .plant("device/state.chx", b"garbage garbage garbage");
    let error = open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict)
        .err()
        .expect("refused");
    assert!(error.to_string().contains("StateLost"), "{error}");
    let back = open(&m.backend, &m.vault_id, &m.sheet, &Trust::Retrust(&m.lock))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(stored_state_seq(&back, &m.backend), 1);
    open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
    drop(o);
}
