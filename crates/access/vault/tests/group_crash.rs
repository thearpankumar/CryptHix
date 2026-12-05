//! A commit of several files at once (the daemon's group commit, FS-59) crashed after every
//! step, in the three disk images of the store tests: the root that is left names only whole
//! shards, a root past the first shows every file of the group and never part of it, the device
//! state is never ahead of the root, and the next commit works on what is left (FS-87, FS-88).
#![cfg(target_os = "linux")]

#[path = "../../../engine/store/tests/common/sim_fs.rs"]
mod sim_fs;

use std::io::Cursor;

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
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
use crypthix_vault::log::verify_log;
use crypthix_vault::session::{Opened, Trust, open_vault};
use sim_fs::{IMAGES, Image, SimFs};

const NOW: u64 = 1_700_000_000;

fn body(n: usize) -> Vec<u8> {
    (0..20_000 + n * 7_000)
        .map(|i| u8::try_from((i * (n + 3)) % 251).expect("byte"))
        .collect()
}

fn group() -> Vec<Change<'static>> {
    (0..4)
        .map(|n| Change::PutFile {
            fs_attrs: None,
            path: IndexPath::try_new(format!("g/{n}.bin").as_bytes()).expect("path"),
            class: if n == 3 {
                ObjectClass::Secret
            } else {
                ObjectClass::Ordinary
            },
            source: Box::new(Cursor::new(body(n))),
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

/// Every node and every file of `opened`'s root reads, and the shards it names are all whole.
fn whole(backend: &LocalBackend<SimFs>, opened: &Opened, files: usize) -> Result<(), String> {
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
    for n in 0..files {
        let entry = reader
            .entry(format!("g/{n}.bin").as_bytes())
            .map_err(|e| format!("{e:?}"))?;
        if entry.is_none() {
            return Err(format!("file {n} of the group is missing"));
        }
    }
    Ok(())
}

#[test]
fn a_crash_at_every_step_of_a_group_commit_leaves_all_of_it_or_none_of_it() {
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
        .join(format!("gc-{}", std::process::id()));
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
        let result = flow::commit(&opened, &lock, &backend, backend.fs(), group(), NOW + 1);
        (backend, result.is_ok(), before)
    };
    let (dry, ok, before) = run(base.image(Image::Lost), None);
    assert!(ok, "the dry run");
    let total = dry.fs().ops() - before;
    assert!(total > 30, "{total} steps");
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
            if state > root || root > state + 1 || !(1..=2).contains(&root) || (done && root != 2) {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: root {root}, state {state}, done {done}"
                ));
            }
            // Root 2 is the whole group, read through every check; root 1 shows none of it.
            if root == 2 {
                whole(&restarted, &opened, 4)
                    .map_err(|e| format!("crash {crash}/{total} {image:?}: root 2: {e}"))?;
            } else {
                let reader = VaultReader::open(
                    &restarted,
                    &opened.ctx.ring,
                    TreeRoots::from(&opened.root),
                    ReadMode::Uncached,
                    None,
                )
                .map_err(|e| format!("{e:?}"))?;
                for n in 0..4 {
                    if reader
                        .entry(format!("g/{n}.bin").as_bytes())
                        .map_err(|e| format!("{e:?}"))?
                        .is_some()
                    {
                        return Err(format!(
                            "crash {crash}/{total} {image:?}: root 1 shows file {n}"
                        ));
                    }
                }
            }
            // The group's entries and its root land together or not at all (FS-87): root 1 holds
            // entry 1 of `init` and root 2 holds it and the four puts of the group, whole chain
            // verified, and the head the root names is the head of the chain.
            let want = if root == 2 { 5 } else { 1 };
            let report = verify_log(&restarted, &opened, &mut |_| {})
                .map_err(|e| format!("crash {crash}/{total} {image:?}: log: {e}"))?;
            if report.entries != want || report.head_seq != want || report.root_seq != root {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: log {report:?} for root {root}"
                ));
            }
            // The next group works on what is left, shares nothing with the lost one's shards.
            let next = flow::commit(&opened, &lock, &restarted, restarted.fs(), group(), NOW + 2)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: next commit: {e}"));
            // The group's paths exist already when root 2 survived: a second put of an existing
            // path replaces it, which is a new version and a valid commit.
            let next = next?;
            if next.state.last_root_seq != next.root.root_seq() {
                return Err("state does not follow the root".to_owned());
            }
            whole(&restarted, &open(&restarted, &made.vault_id, &sheet)?, 4).map_err(|e| {
                format!("crash {crash}/{total} {image:?}: after the next commit: {e}")
            })?;
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}
