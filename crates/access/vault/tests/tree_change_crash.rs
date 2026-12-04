//! The changes of the mount (a rename of a folder, a removal, a file put with its mode and time,
//! a new folder) landed in one commit and crashed after every step, in the three disk images of
//! the store tests: the root that is left is the one before the change, whole, or the one after
//! it, whole, never a mixture, and the device state is never ahead of it (FS-87, FS-88, A1).
#![cfg(target_os = "linux")]

#[path = "../../../engine/store/tests/common/sim_fs.rs"]
mod sim_fs;

use std::io::Cursor;

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::{EntryKind, IndexPath};
use crypthix_core::manifest::FsAttrs;
use crypthix_core::read::{TreeRoots, VaultReader, WalkLimits, referenced_shards};
use crypthix_core::write::Change;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, StateRead, VaultDir, read_state};
use crypthix_testkit::for_each_case;
use crypthix_types::backend::ReadMode;
use crypthix_types::id::VaultId;
use crypthix_vault::flow;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::session::{Opened, Trust, open_vault};
use sim_fs::{IMAGES, Image, SimFs};

const NOW: u64 = 1_700_000_000;

fn body(n: usize) -> Vec<u8> {
    (0..20_000 + n * 7_000)
        .map(|i| u8::try_from((i * (n + 3)) % 251).expect("byte"))
        .collect()
}

fn put(path: &str, bytes: Vec<u8>, attrs: Option<FsAttrs>) -> Change<'static> {
    Change::PutFile {
        fs_attrs: attrs,
        path: IndexPath::try_new(path.as_bytes()).expect("path"),
        class: ObjectClass::Ordinary,
        source: Box::new(Cursor::new(bytes)),
    }
}

fn first() -> Vec<Change<'static>> {
    (0..3)
        .map(|n| put(&format!("g/{n}.bin"), body(n), None))
        .collect()
}

/// A folder renamed, a file of it removed, a new file with its mode and time, a new folder.
fn change() -> Vec<Change<'static>> {
    let path = |p: &str| IndexPath::try_new(p.as_bytes()).expect("path");
    vec![
        Change::Rename {
            from: path("g"),
            to: path("h"),
        },
        Change::Remove(path("h/0.bin")),
        put(
            "h/new.bin",
            body(9),
            Some(FsAttrs::new(0o640, 99).expect("attrs")),
        ),
        Change::MakeDirectory(path("d")),
    ]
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

fn present(reader: &VaultReader<'_>, path: &str) -> Result<bool, String> {
    Ok(reader
        .entry(path.as_bytes())
        .map_err(|e| format!("{e:?}"))?
        .is_some())
}

/// The root reads through every check and shows exactly the tree of before or of after.
fn shows(backend: &LocalBackend<SimFs>, opened: &Opened, after: bool) -> Result<(), String> {
    let reader = VaultReader::open(
        backend,
        &opened.ctx.ring,
        TreeRoots::from(&opened.root),
        ReadMode::Uncached,
        None,
    )
    .map_err(|e| format!("trees: {e:?}"))?;
    reader
        .verify_trees()
        .map_err(|e| format!("tree walk: {e:?}"))?;
    let signers: Vec<_> = opened
        .ctx
        .certificates
        .iter()
        .map(|c| {
            c.manifest_signer(&opened.ctx.vault_id)
                .map_err(|e| format!("{e:?}"))
        })
        .collect::<Result<_, _>>()?;
    referenced_shards(
        backend,
        &opened.ctx.ring,
        &opened.root,
        &signers,
        WalkLimits::DEFAULT,
    )
    .map_err(|e| format!("walk: {e:?}"))?;
    let expect: [(&str, bool); 8] = [
        ("g/0.bin", !after),
        ("g/1.bin", !after),
        ("g/2.bin", !after),
        ("h/0.bin", false),
        ("h/1.bin", after),
        ("h/2.bin", after),
        ("h/new.bin", after),
        ("d", after),
    ];
    for (path, want) in expect {
        if present(&reader, path)? != want {
            return Err(format!("{path}: expected {want}"));
        }
    }
    if after {
        let entry = reader
            .entry(b"h/new.bin")
            .map_err(|e| format!("{e:?}"))?
            .expect("there");
        let EntryKind::File(file) = entry.kind() else {
            return Err("not a file".to_owned());
        };
        let read = reader
            .open_file(file, &signers)
            .map_err(|e| format!("{e:?}"))?;
        if read.manifest().fs_attrs != Some(FsAttrs::new(0o640, 99).expect("attrs")) {
            return Err("the attributes were lost".to_owned());
        }
    }
    Ok(())
}

#[test]
fn a_crash_at_every_step_of_a_change_of_the_tree_leaves_the_tree_before_or_after() {
    let backend = LocalBackend::new(SimFs::with_layout());
    let secret =
        Passphrase::new_normalized("violet kettle sparrow mosaic lantern".to_owned()).expect("p");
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
    let dir_path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("tc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_path);
    std::fs::create_dir_all(&dir_path).expect("scratch");
    let dir = VaultDir::create(&dir_path.join("v")).expect("dir");
    let lock = dir.lock_writer().expect("lock");
    // Root 2 holds the first group; the crash window is the change that makes root 3.
    let opened = open(&backend, &made.vault_id, &sheet).expect("opens");
    flow::commit(&opened, &lock, &backend, backend.fs(), first(), NOW + 1).expect("first group");
    let base = backend.fs().image(Image::Lost);
    let run = |fs: SimFs, crash: Option<u64>| {
        let backend = LocalBackend::new(fs);
        let opened = open(&backend, &made.vault_id, &sheet).unwrap_or_else(|e| panic!("{e}"));
        let before = backend.fs().ops();
        if let Some(c) = crash {
            backend.fs().crash_after(c);
        }
        let result = flow::commit(&opened, &lock, &backend, backend.fs(), change(), NOW + 2);
        (backend, result.is_ok(), before)
    };
    let (dry, ok, before) = run(base.image(Image::Lost), None);
    assert!(ok, "the dry run");
    let total = dry.fs().ops() - before;
    assert!(total > 20, "{total} steps");
    for_each_case(total + 3, |crash| {
        let (crashed, done, _) = run(base.image(Image::Lost), Some(crash));
        for image in IMAGES {
            let restarted = LocalBackend::new(crashed.fs().image(image));
            let opened = open(&restarted, &made.vault_id, &sheet)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: does not open: {e}"))?;
            let root = opened.root.root_seq().get();
            let state = match read_state(restarted.fs(), &opened.ctx.state_key, true) {
                Ok(StateRead::Known(s)) => s.last_root_seq.get(),
                other => return Err(format!("state: {other:?}")),
            };
            if state > root || root > state + 1 || !(2..=3).contains(&root) || (done && root != 3) {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: root {root}, state {state}, done {done}"
                ));
            }
            shows(&restarted, &opened, root == 3)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: root {root}: {e}"))?;
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}
