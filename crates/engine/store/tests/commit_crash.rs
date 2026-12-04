//! A whole commit of `crypthix-core` through the local backend, crashed after every step of the
//! file I/O and with every kind of lost or torn unsynced write (M-44, T-90, FS-87): a restart
//! finds the old root or the new one, complete and readable, never a root that names a missing
//! or partial shard, and the next commit works.
//! The local backend is the Linux file backend (no-replace links, folder fsyncs), so this runs
//! on Linux only, like the store's other tests of it.
#![cfg(target_os = "linux")]

mod common;
#[path = "../../core/tests/vault/mod.rs"]
mod vault;

use std::collections::BTreeMap;

use common::sim_fs::{IMAGES, Image, SimFs};
use crypthix_core::blob::ObjectClass;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::LastAccepted;
use crypthix_core::write::{Base, Change, CommitOutcome};
use crypthix_store::LocalBackend;
use crypthix_testkit::for_each_case;
use crypthix_types::backend::{Backend, ReadMode};
use vault::{TestVault, noise, put_owned};

type Files = BTreeMap<String, Vec<u8>>;

fn files_of(list: &[(&str, usize, u64)]) -> Files {
    list.iter()
        .map(|(name, len, seed)| ((*name).to_owned(), noise(*len, *seed)))
        .collect()
}

fn changes(files: &Files) -> Vec<Change<'static>> {
    files
        .iter()
        .map(|(name, bytes)| put_owned(name, ObjectClass::Ordinary, bytes.clone()))
        .collect()
}

fn check(
    vault: &TestVault,
    backend: &dyn Backend,
    allowed: &[&Option<Files>],
) -> Result<(), String> {
    let Some(root) = vault.current(backend) else {
        return if allowed.iter().any(|a| a.is_none()) {
            Ok(())
        } else {
            Err("no root, but a commit had been made".to_owned())
        };
    };
    let reader = VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Uncached,
        None,
    )
    .map_err(|e| format!("the root's trees do not open: {e:?}"))?;
    reader
        .verify_trees()
        .map_err(|e| format!("a tree does not read: {e:?}"))?;
    let matches_one = allowed.iter().filter_map(|a| a.as_ref()).any(|files| {
        files.iter().all(|(name, bytes)| {
            vault
                .read_file(backend, &root, name, ReadMode::Uncached, None)
                .is_ok_and(|read| &read == bytes)
        }) && vault
            .paths(backend, &root)
            .iter()
            .filter(|p| files.contains_key(*p))
            .count()
            == files.len()
    });
    if matches_one {
        Ok(())
    } else {
        Err("the root is neither the old state nor the new one".to_owned())
    }
}

/// Crashes the commit of `after` on top of `before` after every step, in every image.
fn crash_every_step(before: Option<&Files>, after: &Files) -> u64 {
    let vault = TestVault::new();
    let base_fs = SimFs::with_layout();
    let base_backend = LocalBackend::new(base_fs);
    let base_root = before.map(|files| {
        let file = vault::committed(
            vault
                .commit_to(&base_backend, Base::Empty, changes(files))
                .expect("the first commit"),
        );
        vault.open_root(&file, &LastAccepted::Nothing)
    });
    let new_state = {
        let mut state = before.cloned().unwrap_or_default();
        state.extend(after.clone());
        Some(state)
    };
    let before_state = before.cloned();
    let run = |backend: &LocalBackend<SimFs>| {
        let base = match &base_root {
            Some(root) => Base::After(root),
            None => Base::Empty,
        };
        vault.commit_to(backend, base, changes(after))
    };
    let dry = LocalBackend::new(base_fs_image(&base_backend));
    let done = run(&dry).expect("the dry run");
    assert!(matches!(done, CommitOutcome::Committed(_)));
    let total = dry.fs().ops();
    for_each_case(total + 4, |crash| {
        let backend = LocalBackend::new(base_fs_image(&base_backend));
        backend.fs().crash_after(crash);
        let result = run(&backend);
        for image in IMAGES {
            let restarted = LocalBackend::new(backend.fs().image(image));
            let allowed: &[&Option<Files>] = if result.is_ok() {
                &[&new_state]
            } else {
                &[&before_state, &new_state]
            };
            check(&vault, &restarted, allowed)
                .map_err(|e| format!("crash after {crash} of {total} steps, {image:?}: {e}"))?;
            // The next commit works on whatever the crash left.
            let current = vault.current(&restarted);
            let next = files_of(&[("later.txt", 3000, 99)]);
            let base = current.as_ref().map_or(Base::Empty, Base::After);
            let outcome = vault
                .commit_to(&restarted, base, changes(&next))
                .map_err(|e| {
                    format!("crash after {crash}, {image:?}: the next commit fails: {e:?}")
                })?;
            if !matches!(outcome, CommitOutcome::Committed(_)) {
                return Err(format!(
                    "crash after {crash}, {image:?}: next commit {outcome:?}"
                ));
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
    total
}

fn base_fs_image(backend: &LocalBackend<SimFs>) -> SimFs {
    backend.fs().image(Image::Lost)
}

#[test]
fn the_first_commit_of_a_vault_is_crash_safe() {
    let steps = crash_every_step(
        None,
        &files_of(&[("a.txt", 5000, 1), ("dir/b.txt", 40_000, 2)]),
    );
    assert!(steps > 20, "{steps} steps");
}

#[test]
fn a_later_commit_is_crash_safe() {
    let before = files_of(&[("a.txt", 5000, 1), ("b.txt", 300_000, 2)]);
    let after = files_of(&[("a.txt", 6000, 3), ("c/d.txt", 70_000, 4)]);
    let steps = crash_every_step(Some(&before), &after);
    assert!(steps > 20, "{steps} steps");
}
