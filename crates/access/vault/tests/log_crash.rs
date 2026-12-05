//! The genome log through a crash at every step of `init` and of a key rotation (FS-87, FS-88,
//! FS-90): the root that is left names a head whose segment is there, the chain verifies whole,
//! and the entries of a step land with its root or not at all.
#![cfg(target_os = "linux")]

#[path = "../../../engine/store/tests/common/sim_fs.rs"]
mod sim_fs;

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, VaultDir};
use crypthix_testkit::for_each_case;
use crypthix_types::id::VaultId;
use crypthix_vault::flow;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::log::verify_log;
use crypthix_vault::session::{Opened, Trust, open_vault};
use sim_fs::{IMAGES, Image, SimFs};

const NOW: u64 = 1_700_000_000;

fn secret() -> Passphrase {
    Passphrase::new_normalized("violet kettle sparrow mosaic lantern".to_owned()).expect("p")
}

fn params(secret: &Passphrase) -> InitParams<'_> {
    InitParams {
        passphrase: secret,
        kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
        now: NOW,
    }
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

fn count(fs: &SimFs, part: &str) -> usize {
    fs.names().iter().filter(|name| name.contains(part)).count()
}

#[test]
fn a_crash_at_every_step_of_init_leaves_no_root_without_its_log_segment() {
    let secret = secret();
    let run = |crash: Option<u64>| {
        let backend = LocalBackend::new(SimFs::with_layout());
        if let Some(c) = crash {
            backend.fs().crash_after(c);
        }
        let result = init_into(&backend, backend.fs(), &params(&secret));
        (backend, result)
    };
    let (dry, made) = run(None);
    let made = made.expect("the dry run");
    let total = dry.fs().ops();
    assert!(total > 20, "{total} steps");
    assert!(count(dry.fs(), "/log/") >= 1, "init writes entry 1");
    assert!(count(dry.fs(), "/roots/") >= 1, "and the first root");
    assert!(count(dry.fs(), "device-key") >= 1, "and enrols the device");
    let sheet = String::from_utf8(made.sheet.as_slice().to_vec()).expect("words");
    let report = open(&dry, &made.vault_id, &sheet)
        .and_then(|opened| verify_log(&dry, &opened, &mut |_| {}).map_err(|e| e.to_string()))
        .expect("a finished init verifies");
    assert_eq!(
        (report.entries, report.head_seq, report.root_seq),
        (1, 1, 1)
    );
    for_each_case(total + 3, |crash| {
        let (crashed, result) = run(Some(crash));
        for image in IMAGES {
            let fs = crashed.fs().image(image);
            let roots = count(&fs, "/roots/");
            let segments = count(&fs, "/log/");
            // FS-87: a root that names a head is never there without the segment of that head.
            if roots > 0 && segments == 0 {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: a root, no segment"
                ));
            }
            // The device key file is the last step: the vault is enrolled only if init finished.
            if result.is_err() && count(&fs, "device-key") > 0 && roots == 0 {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: enrolled with no root"
                ));
            }
        }
        if let Ok(made) = result {
            let sheet = String::from_utf8(made.sheet.as_slice().to_vec()).expect("words");
            // Read on a restarted machine: the crashed one counts no more operations.
            let restarted = LocalBackend::new(crashed.fs().image(Image::Lost));
            let opened = open(&restarted, &made.vault_id, &sheet)?;
            let report = verify_log(&restarted, &opened, &mut |_| {}).map_err(|e| e.to_string())?;
            if report.entries != 1 {
                return Err(format!("crash {crash}: {report:?}"));
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}

#[test]
fn a_crash_at_every_step_of_a_rotation_leaves_the_log_whole_with_its_root() {
    let backend = LocalBackend::new(SimFs::with_layout());
    let secret = secret();
    let made = init_into(&backend, backend.fs(), &params(&secret)).expect("init");
    let sheet = String::from_utf8(made.sheet.as_slice().to_vec()).expect("words");
    let dir_path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_path);
    std::fs::create_dir_all(&dir_path).expect("scratch");
    let dir = VaultDir::create(&dir_path.join("v")).expect("dir");
    let lock = dir.lock_writer().expect("lock");
    let base = backend.fs().image(Image::Lost);
    let run = |fs: SimFs, crash: Option<u64>| {
        let backend = LocalBackend::new(fs);
        let opened = open(&backend, &made.vault_id, &sheet).unwrap_or_else(|e| panic!("{e}"));
        let before = backend.fs().ops();
        if let Some(c) = crash {
            backend.fs().crash_after(c);
        }
        let result = flow::rotate(&opened, &lock, &backend, backend.fs(), NOW + 1);
        (backend, result.is_ok(), before)
    };
    let (dry, ok, before) = run(base.image(Image::Lost), None);
    assert!(ok, "the dry run");
    let total = dry.fs().ops() - before;
    let after = open(&dry, &made.vault_id, &sheet).expect("opens");
    let done = verify_log(&dry, &after, &mut |_| {}).expect("verifies");
    assert!(done.entries > 1, "the rotation is in the log: {done:?}");
    for_each_case(total + 3, |crash| {
        let (crashed, finished, _) = run(base.image(Image::Lost), Some(crash));
        for image in IMAGES {
            let restarted = LocalBackend::new(crashed.fs().image(image));
            let opened = open(&restarted, &made.vault_id, &sheet)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: does not open: {e}"))?;
            let root = opened.root.root_seq().get();
            let report = verify_log(&restarted, &opened, &mut |_| {})
                .map_err(|e| format!("crash {crash}/{total} {image:?}: log: {e}"))?;
            // The rotation's entries and its root land together or not at all.
            let want = if root == 2 { done.entries } else { 1 };
            if !(1..=2).contains(&root)
                || (finished && root != 2)
                || report.entries != want
                || report.head_seq != want
                || report.root_seq != root
            {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: root {root}, log {report:?}, want {want}"
                ));
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}

#[test]
fn a_crash_at_every_step_of_appended_entries_leaves_them_whole_with_their_root() {
    let backend = LocalBackend::new(SimFs::with_layout());
    let secret = secret();
    let made = init_into(&backend, backend.fs(), &params(&secret)).expect("init");
    let sheet = String::from_utf8(made.sheet.as_slice().to_vec()).expect("words");
    let dir_path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lca-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_path);
    std::fs::create_dir_all(&dir_path).expect("scratch");
    let dir = VaultDir::create(&dir_path.join("v")).expect("dir");
    let lock = dir.lock_writer().expect("lock");
    let base = backend.fs().image(Image::Lost);
    let run = |fs: SimFs, crash: Option<u64>| {
        let backend = LocalBackend::new(fs);
        let opened = open(&backend, &made.vault_id, &sheet).unwrap_or_else(|e| panic!("{e}"));
        let before = backend.fs().ops();
        if let Some(c) = crash {
            backend.fs().crash_after(c);
        }
        let extra = vec![crypthix_log::Draft {
            kind: crypthix_log::KIND_APPROVAL,
            details: vec![0xa0],
        }];
        let result = flow::commit_with_entries(
            &opened,
            &lock,
            &backend,
            backend.fs(),
            Vec::<crypthix_core::write::Change<'static>>::new(),
            NOW + 1,
            extra,
        );
        (backend, result.is_ok(), before)
    };
    let (dry, ok, before) = run(base.image(Image::Lost), None);
    assert!(ok, "the dry run");
    let total = dry.fs().ops() - before;
    let after = open(&dry, &made.vault_id, &sheet).expect("opens");
    let done = verify_log(&dry, &after, &mut |_| {}).expect("verifies");
    assert!(done.entries > 1, "the entry is in the log: {done:?}");
    for_each_case(total + 3, |crash| {
        let (crashed, finished, _) = run(base.image(Image::Lost), Some(crash));
        for image in IMAGES {
            let restarted = LocalBackend::new(crashed.fs().image(image));
            let opened = open(&restarted, &made.vault_id, &sheet)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: does not open: {e}"))?;
            let root = opened.root.root_seq().get();
            let report = verify_log(&restarted, &opened, &mut |_| {})
                .map_err(|e| format!("crash {crash}/{total} {image:?}: log: {e}"))?;
            // The appended entries and its root land together or not at all.
            let want = if root == 2 { done.entries } else { 1 };
            if !(1..=2).contains(&root)
                || (finished && root != 2)
                || report.entries != want
                || report.head_seq != want
                || report.root_seq != root
            {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: root {root}, log {report:?}, want {want}"
                ));
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}
