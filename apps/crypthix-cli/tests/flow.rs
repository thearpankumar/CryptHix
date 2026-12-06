//! The order lock, commit, root, device state, and what a restart finds after a crash at every
//! step of the file model (M-44, FS-81, FS-87), plus the refusal of a rolled-back or forked root
//! (TV-15, T-41, T-44).
#![cfg(target_os = "linux")]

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
use crypthix_crypto::key::{KdfKey, Passphrase};
use crypthix_keys::{Credential, open_keyring_file, seal_epoch_file};
use crypthix_store::{Fs, LocalBackend, StateRead, VaultDir, WriterLock, read_state};
use crypthix_testkit::{Fault, FaultBackend, MemoryBackend, OpKind, for_each_case};
use crypthix_types::backend::{Backend, ByteRange, PutMode, PutOutcome, ReadMode};
use crypthix_types::id::{Epoch, KeyringGen, RootSeq, VaultId};
use crypthix_types::store_key::{StoreKey, StorePrefix};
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
    let secret =
        Passphrase::new_normalized("violet kettle sparrow mosaic lantern".to_owned()).expect("p");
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
        fs_attrs: None,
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

#[test]
fn a_crash_at_every_step_of_a_rotation_leaves_a_root_the_state_is_never_ahead_of() {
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
        let result = flow::rotate(&o, &m.lock, &backend, backend.fs(), NOW + 1);
        (backend, result.is_ok(), before)
    };
    let (dry, ok, before) = run(base.image(Image::Lost), None);
    assert!(ok);
    let total = dry.fs().ops() - before;
    assert!(total > 10, "{total} steps");
    for_each_case(total + 3, |crash| {
        let (backend, done, _) = run(base.image(Image::Lost), Some(crash));
        for image in IMAGES {
            let restarted = LocalBackend::new(backend.fs().image(image));
            let o = open(&restarted, &m.vault_id, &m.sheet, &Trust::Strict)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: does not open: {e}"))?;
            let (root, state) = (o.root.root_seq().get(), stored_state_seq(&o, &restarted));
            let epoch = o.ctx.epoch.epoch().get();
            if state > root
                || root > state + 1
                || !(1..=2).contains(&root)
                || (done && root != 2)
                || u64::from(epoch) != root
            {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: root {root}, state {state}, epoch \
                     {epoch}, done {done}"
                ));
            }
            // The next rotation works on what is left (a stray epoch file is used again, not
            // a second candidate) and moves the state to its own root.
            let (next, _) = flow::rotate(&o, &m.lock, &restarted, restarted.fs(), NOW + 2)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: next rotation: {e}"))?;
            if next.state.last_root_seq != next.root.root_seq()
                || next.epoch.epoch().get() != epoch + 1
            {
                return Err("state or epoch does not follow the root".to_owned());
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}

#[test]
fn the_sixty_fourth_epoch_is_the_last_and_the_next_rotation_says_why() {
    let m = made();
    let mut last = None;
    // A vault starts with one epoch; nothing retires one yet (E8), so a list of 64 is the end.
    for round in 1_u64..=63 {
        let o = open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict)
            .unwrap_or_else(|e| panic!("round {round}: {e}"));
        let (landed, _) = flow::rotate(&o, &m.lock, &m.backend, m.backend.fs(), NOW + round)
            .unwrap_or_else(|e| panic!("rotation {round}: {e}"));
        last = Some(landed.root.epochs().len());
    }
    assert_eq!(last, Some(64));
    let o =
        open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
    let before = m.backend.fs().names();
    let error = flow::rotate(&o, &m.lock, &m.backend, m.backend.fs(), NOW + 100)
        .err()
        .expect("refused");
    assert!(error.to_string().contains("cannot rotate again"), "{error}");
    assert!(error.to_string().contains("E8"), "{error}");
    assert_eq!(error.exit_code(), 1);
    assert_eq!(
        m.backend.fs().names(),
        before,
        "a refused rotation makes no key file and stores nothing"
    );
}

#[test]
fn a_healthy_state_is_never_reset_by_retrust() {
    let m = made();
    // The state init wrote holds the slot parameters; `--retrust` on a readable state changes
    // nothing and says so, where a rewrite from the root would drop them (M-10, FS-81).
    let before =
        open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
    let StateRead::Known(old) =
        read_state(m.backend.fs(), &before.ctx.state_key, true).expect("state")
    else {
        panic!("no state")
    };
    assert_eq!(old.slot_params.len(), 1, "init records the slot");
    let again = open(&m.backend, &m.vault_id, &m.sheet, &Trust::Retrust(&m.lock))
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!again.retrusted, "nothing was lost, nothing is re-trusted");
    let StateRead::Known(new) =
        read_state(m.backend.fs(), &again.ctx.state_key, true).expect("state")
    else {
        panic!("no state")
    };
    assert_eq!(new, old);
    // A lost state is re-trusted and says so.
    Fs::remove(m.backend.fs(), std::path::Path::new("device/state.chx")).expect("removes");
    let back = open(&m.backend, &m.vault_id, &m.sheet, &Trust::Retrust(&m.lock))
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(back.retrusted);
}

fn crafted_epoch_file(o: &Opened, backend: &LocalBackend<SimFs>, epoch: u32) -> Vec<u8> {
    let vault_id = o.ctx.vault_id;
    let root_key = o.ctx.unlocked.root.root_key(&vault_id).expect("root key");
    let generation = KeyringGen::try_new(1).expect("gen");
    let keyring = backend
        .get(
            &StoreKey::Keyring(generation),
            ByteRange::prefix(1 << 16),
            ReadMode::Uncached,
        )
        .expect("keyring file");
    let (_, keyring_key) = open_keyring_file(&keyring, &root_key, &vault_id).expect("opens");
    seal_epoch_file(
        &keyring_key,
        &vault_id,
        Epoch::try_new(epoch).expect("epoch"),
        generation,
        NOW + 77,
        &KdfKey::random().expect("kek"),
    )
    .expect("seals")
}

#[test]
fn an_epoch_key_file_that_is_not_the_one_the_root_names_is_refused() {
    let m = made();
    let o =
        open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
    flow::rotate(&o, &m.lock, &m.backend, m.backend.fs(), NOW + 1)
        .unwrap_or_else(|e| panic!("{e}"));
    let two =
        open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(two.root.epochs().len(), 2);
    // The older live epoch's file is replaced by another valid file for the same epoch, with
    // another KEK: it opens, and only the root's own list of file hashes shows it is not the
    // file the root commits to (FS-78).
    let other = crafted_epoch_file(&two, &m.backend, 1);
    let name = "store/keys/epoch-1.chx";
    let original = m.backend.fs().content(name).expect("the file");
    Fs::remove(m.backend.fs(), std::path::Path::new(name)).expect("removes");
    m.backend.fs().plant(name, &other);
    let error = open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict)
        .err()
        .expect("refused");
    assert!(error.to_string().contains("epoch file"), "{error}");
    assert!(error.to_string().contains("Binding"), "{error}");
    assert_eq!(error.exit_code(), 3);
    // Put back, it opens again; hiding the newest epoch's file is refused too.
    Fs::remove(m.backend.fs(), std::path::Path::new(name)).expect("removes");
    m.backend.fs().plant(name, &original);
    open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
    let newest = "store/keys/epoch-2.chx";
    let kept = m.backend.fs().content(newest).expect("the file");
    Fs::remove(m.backend.fs(), std::path::Path::new(newest)).expect("removes");
    assert!(open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict).is_err());
    m.backend.fs().plant(newest, &kept);
    open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict).unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn opening_a_vault_lists_no_roots_however_many_there_are() {
    let m = made();
    for round in 0..5_u64 {
        let o = open(&m.backend, &m.vault_id, &m.sheet, &Trust::Strict)
            .unwrap_or_else(|e| panic!("{e}"));
        flow::commit(
            &o,
            &m.lock,
            &m.backend,
            m.backend.fs(),
            [put(&format!("f{round}"), vec![1; 100])],
            NOW + round,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    }
    let counted = FaultBackend::new(
        LocalBackend::new(m.backend.fs().image(Image::Lost)),
        Fault::None,
    );
    let o = open_vault_counted(&counted, &m);
    assert_eq!(o.root.root_seq().get(), 6);
    let listed_roots = counted
        .log()
        .iter()
        .filter(|op| op.kind == OpKind::List(StorePrefix::Roots))
        .count();
    assert_eq!(listed_roots, 0, "the newest root is found by probing");
    let probes = counted
        .log()
        .iter()
        .filter(|op| matches!(op.key, Some(StoreKey::Root(_))) && op.kind == OpKind::Get)
        .count();
    assert_eq!(
        probes, 3,
        "root 6 is read to find it, root 7 is absent, root 6 again to open"
    );
}

fn open_vault_counted(backend: &dyn Backend, m: &Made) -> Opened {
    crypthix_cli::session::open_vault(
        backend,
        m.backend.fs(),
        &m.vault_id,
        &Credential::Recovery(&m.sheet),
        &Trust::Strict,
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn a_flood_of_names_in_one_folder_is_refused_before_anything_is_read() {
    use crypthix_cli::session::for_each_key;

    let backend = MemoryBackend::new();
    for n in 1..=5_u64 {
        let stored = backend
            .put(
                &StoreKey::Root(RootSeq::try_new(n).expect("seq")),
                b"x",
                PutMode::IfAbsent,
            )
            .expect("puts");
        assert_eq!(stored, PutOutcome::Created);
    }
    let mut seen = 0;
    for_each_key(&backend, StorePrefix::Roots, 5, &mut |_| seen += 1).expect("at the limit");
    assert_eq!(seen, 5);
    let error = for_each_key(&backend, StorePrefix::Roots, 4, &mut |_| {})
        .expect_err("one above the limit");
    assert!(error.to_string().contains("Limit"), "{error}");
}
