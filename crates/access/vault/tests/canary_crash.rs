//! A crash at every step of a canary placement leaves either no canary file and no record of the
//! set, or every file and the record, with one root (A6, FS-87, FS-88). The placement is one
//! commit of the decoy files with the set's log entry, which is the call `place_canaries` makes.
#![cfg(target_os = "linux")]

#[path = "../../../engine/store/tests/common/sim_fs.rs"]
mod sim_fs;

use std::io::Cursor;

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_core::write::Change;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_guard::path_hash;
use crypthix_keys::Credential;
use crypthix_log::{CanarySet, Draft, KIND_GUARD_ALERT};
use crypthix_store::{LocalBackend, VaultDir};
use crypthix_testkit::for_each_case;
use crypthix_types::id::VaultId;
use crypthix_vault::flow;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::log::latest_canaries;
use crypthix_vault::read::read_file;
use crypthix_vault::session::{Opened, Trust, open_vault};
use sim_fs::{IMAGES, Image, SimFs};

const NOW: u64 = 1_700_000_000;
const PATHS: [&str; 2] = ["app/.env", ".aws/credentials"];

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

fn has_file(backend: &LocalBackend<SimFs>, opened: &Opened, path: &str) -> bool {
    read_file(backend, opened, path, &mut Vec::new()).is_ok()
}

#[test]
fn a_crash_at_every_step_of_a_placement_leaves_all_of_it_or_none_of_it() {
    let backend = LocalBackend::new(SimFs::with_layout());
    let secret = secret();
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
        .join(format!("cc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = VaultDir::create(&scratch.join("v")).expect("dir");
    let lock = dir.lock_writer().expect("lock");
    let base = backend.fs().image(Image::Lost);
    let mut hashes: Vec<[u8; 32]> = PATHS.iter().map(|p| path_hash(p.as_bytes())).collect();
    hashes.sort_unstable();
    let run = |fs: SimFs, crash: Option<u64>| {
        let backend = LocalBackend::new(fs);
        let opened = open(&backend, &made.vault_id, &sheet).unwrap_or_else(|e| panic!("{e}"));
        let before = backend.fs().ops();
        if let Some(c) = crash {
            backend.fs().crash_after(c);
        }
        let changes: Vec<Change<'static>> = PATHS
            .iter()
            .map(|path| Change::PutFile {
                path: IndexPath::try_new(path.as_bytes()).expect("path"),
                class: ObjectClass::Secret,
                source: Box::new(Cursor::new(vec![b'k'; 90])),
                fs_attrs: None,
            })
            .collect();
        let entry = Draft {
            kind: KIND_GUARD_ALERT,
            details: CanarySet {
                hashes: hashes.clone(),
            }
            .encode()
            .expect("set"),
        };
        let result = flow::commit_with_entries(
            &opened,
            &lock,
            &backend,
            backend.fs(),
            changes,
            NOW + 1,
            vec![entry],
        );
        (backend, result.is_ok(), before)
    };
    let (dry, ok, before) = run(base.image(Image::Lost), None);
    assert!(ok, "the dry run");
    let total = dry.fs().ops() - before;
    assert!(total > 10, "{total} steps");
    for_each_case(total + 3, |crash| {
        let (crashed, finished, _) = run(base.image(Image::Lost), Some(crash));
        for image in IMAGES {
            let restarted = LocalBackend::new(crashed.fs().image(image));
            let opened = open(&restarted, &made.vault_id, &sheet)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: does not open: {e}"))?;
            let root = opened.root.root_seq().get();
            let files = PATHS
                .iter()
                .filter(|p| has_file(&restarted, &opened, p))
                .count();
            let set = latest_canaries(&restarted, &opened)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: log: {e}"))?;
            let whole = root == 2
                && files == PATHS.len()
                && set.as_ref().is_some_and(|s| s.hashes == hashes);
            let nothing = root == 1 && files == 0 && set.is_none();
            if (finished || !nothing) && !whole {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: root {root}, {files} files, set {set:?}"
                ));
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}
