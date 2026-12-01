//! What a commit holds in ordinary memory grows with the number of its objects, by a measured
//! amount for each, and a commit with more changes than `WriterLimits::max_changes` is refused
//! before anything is stored, with an exact error that says to split it.

mod vault;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::WriteError;
use crypthix_core::write::{Base, Change, WriterLimits};
use crypthix_testkit::MemoryBackend;
use vault::{TestVault, put_owned};

fn files(count: usize) -> Vec<Change<'static>> {
    (0..count)
        .map(|i| {
            put_owned(
                // At the root: no folder is made, so only the changes given count.
                &format!("f{i:06}"),
                ObjectClass::Ordinary,
                vec![7u8; 64],
            )
        })
        .collect()
}

#[test]
fn a_commit_with_more_changes_than_the_limit_is_refused_before_anything_is_stored() {
    let limits = WriterLimits {
        max_changes: 10,
        ..WriterLimits::DEFAULT
    };
    let vault = TestVault::new().with_limits(limits);
    let backend = MemoryBackend::new();
    let refused = vault.commit_to(&backend, Base::Empty, files(11));
    assert!(
        matches!(refused, Err(WriteError::TooManyChanges)),
        "{:?}",
        refused.map(|_| ())
    );
    assert!(
        backend.files().is_empty(),
        "a refused commit stored nothing"
    );
    let exact = vault.commit_to(&backend, Base::Empty, files(10));
    assert!(exact.is_ok(), "{:?}", exact.map(|_| ()));
}

/// A removal or rename of a directory is one change given, whatever it expands to: its size is
/// not refused (nothing that worked at 106ee01 is), and the tree after it is the model's.
#[test]
fn a_removal_or_rename_of_a_directory_is_not_refused_for_the_entries_it_expands_to() {
    use crypthix_core::write::Change;
    use vault::{committed, path};
    let tight = WriterLimits {
        max_changes: 10,
        ..WriterLimits::DEFAULT
    };
    for what in ["remove", "rename"] {
        let mut vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    (0..40)
                        .map(|i| put_owned(&format!("d/f{i}"), ObjectClass::Ordinary, vec![1; 40]))
                        .collect(),
                )
                .expect("commits"),
        );
        let root = vault.open_root(&file, &crypthix_core::root::LastAccepted::Nothing);
        vault.limits = tight;
        let change = if what == "remove" {
            Change::RemoveTree(path("d"))
        } else {
            Change::Rename {
                from: path("d"),
                to: path("e"),
            }
        };
        let file = committed(
            vault
                .commit_to(&backend, Base::After(&root), vec![change])
                .unwrap_or_else(|error| panic!("{what}: {error:?}")),
        );
        let after = vault.open_root(
            &file,
            &crypthix_core::root::LastAccepted::Root(root.accepted()),
        );
        let mut expected: Vec<String> = if what == "remove" {
            Vec::new()
        } else {
            let mut names: Vec<String> = (0..40).map(|i| format!("e/f{i}")).collect();
            names.push("e".into());
            names
        };
        expected.sort();
        let mut found = vault.paths(&backend, &after);
        found.sort();
        assert_eq!(found, expected, "{what}");
    }
}

/// The folders a commit makes for the paths it is given are index changes it holds too: they
/// count with the changes given, at exactly the limit, and a refusal stores nothing.
#[test]
fn the_folders_made_for_a_path_count_with_the_changes_given() {
    use vault::path;
    // `a/b/c/d/f` is one change and makes four folders: five in all.
    for (limit, ok) in [(5usize, true), (4, false)] {
        let vault = TestVault::new().with_limits(WriterLimits {
            max_changes: limit,
            ..WriterLimits::DEFAULT
        });
        let backend = MemoryBackend::new();
        let result = vault.commit_to(
            &backend,
            Base::Empty,
            vec![put_owned("a/b/c/d/f", ObjectClass::Ordinary, vec![1; 10])],
        );
        if ok {
            assert!(result.is_ok(), "{limit}: {:?}", result.map(|_| ()));
        } else {
            assert!(
                matches!(result, Err(WriteError::TooManyChanges)),
                "{limit}: {:?}",
                result.map(|_| ())
            );
            assert!(backend.files().is_empty(), "a refusal stored nothing");
        }
    }
    // A folder that exists already is not made again and not counted.
    let vault = TestVault::new().with_limits(WriterLimits {
        max_changes: 2,
        ..WriterLimits::DEFAULT
    });
    let backend = MemoryBackend::new();
    let result = vault.commit_to(
        &backend,
        Base::Empty,
        vec![
            put_owned("a/f", ObjectClass::Ordinary, vec![1; 10]),
            put_owned("a/g", ObjectClass::Ordinary, vec![1; 10]),
        ],
    );
    assert!(
        matches!(result, Err(WriteError::TooManyChanges)),
        "two given and one folder made"
    );
    let _ = path;
}

/// A directory with more entries below it than the limit allows changes still has entries below
/// it: removing it alone is `Path` (FS-96 rule 3), not a refusal for its size.
#[test]
fn a_plain_removal_of_a_directory_with_more_entries_than_the_limit_is_still_path() {
    use vault::{committed, path};
    let mut vault = TestVault::new();
    let backend = MemoryBackend::new();
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                (0..12)
                    .map(|i| put_owned(&format!("d/f{i}"), ObjectClass::Ordinary, vec![1; 40]))
                    .collect(),
            )
            .expect("commits"),
    );
    let root = vault.open_root(&file, &crypthix_core::root::LastAccepted::Nothing);
    vault.limits.max_changes = 10;
    let result = vault.commit_to(
        &backend,
        Base::After(&root),
        vec![crypthix_core::write::Change::Remove(path("d"))],
    );
    assert!(
        matches!(
            result,
            Err(WriteError::Format(
                crypthix_types::format_error::FormatError::Path
            ))
        ),
        "{:?}",
        result.map(|_| ())
    );
}

mod pack_table_limit {
    use crypthix_core::blob::ObjectClass;
    use crypthix_core::error::{ReadError, WriteError};
    use crypthix_core::read::{TreeRoots, VaultReader};
    use crypthix_core::root::LastAccepted;
    use crypthix_core::table::{MAX_PACK_RECORDS, PackLimits};
    use crypthix_core::tree::TreeRoot;
    use crypthix_core::write::{Base, WriterLimits};
    use crypthix_testkit::MemoryBackend;
    use crypthix_types::backend::ReadMode;
    use crypthix_types::format_error::FormatError;
    use crypthix_types::store_key::StoreKey;

    use crate::vault::{TestVault, committed, put_owned};

    fn put(name: &str) -> Vec<crypthix_core::write::Change<'static>> {
        vec![put_owned(name, ObjectClass::Ordinary, vec![1; 40])]
    }

    #[test]
    fn a_reader_refuses_a_table_over_the_limit_before_it_reads_a_node_and_accepts_the_value() {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, put("a"))
                .expect("commits"),
        );
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        let open = |count: u64| {
            let mut roots = TreeRoots::from(&root);
            roots.pack_table = TreeRoot {
                count,
                ..roots.pack_table
            };
            VaultReader::open(&backend, &vault.ring, roots, ReadMode::Uncached, None).map(|_| ())
        };
        assert_eq!(
            open(MAX_PACK_RECORDS + 1),
            Err(ReadError::Format(FormatError::Limit))
        );
        // At the limit it is read, and the count that is not the table's is `Merkle`.
        assert_eq!(
            open(MAX_PACK_RECORDS),
            Err(ReadError::Format(FormatError::Merkle))
        );
    }

    #[test]
    fn a_commit_that_would_list_more_packs_than_the_limit_stops_and_one_on_a_full_table_stores_nothing()
     {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, put("a"))
                .expect("commits"),
        );
        let first = vault.open_root(&file, &LastAccepted::Nothing);
        let listed = vault.pack_records(&backend, &first).len() as u64;
        let with = |limit: u64| TestVault {
            limits: WriterLimits {
                pack_records: limit,
                ..WriterLimits::DEFAULT
            },
            ..TestVault::new()
        };
        // The same commit ends with `listed` records: exactly the limit passes, one less stops.
        assert!(
            with(listed)
                .commit_to(&MemoryBackend::new(), Base::Empty, put("a"))
                .is_ok()
        );
        let tight = MemoryBackend::new();
        let stopped = with(listed - 1).commit_to(&tight, Base::Empty, put("a"));
        assert!(
            matches!(stopped, Err(WriteError::PackTableFull)),
            "{:?}",
            stopped.map(|_| ())
        );
        assert!(
            !tight
                .files()
                .keys()
                .any(|key| matches!(key, crypthix_types::store_key::StoreKey::Root(_))),
            "no root was put"
        );
        // It stops before it stores the pack that would pass the limit: the packs it stored
        // before (unreferenced, as after any failed commit) are the ones the table has room for.
        assert_eq!(
            crate::vault::shard_count(&tight) as u64,
            listed - 1,
            "a pack past the limit was stored"
        );
        // A root that already lists the limit: the next commit is refused before it stores a byte.
        let before = backend.files();
        let full = with(listed).commit_to(&backend, Base::After(&first), put("b"));
        assert!(
            matches!(full, Err(WriteError::PackTableFull)),
            "{:?}",
            full.map(|_| ())
        );
        assert_eq!(backend.files(), before, "a refused commit stored nothing");
    }

    /// The rule of a reader and the rule of a writer are one: a table of exactly the limit is
    /// written and read, a table one byte over is neither, and a writer never puts a root that a
    /// reader with the same limit refuses.
    #[test]
    fn a_writer_and_a_reader_agree_on_the_byte_limit_at_the_limit_and_one_byte_past_it() {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, put("a"))
                .expect("commits"),
        );
        let first = vault.open_root(&file, &LastAccepted::Nothing);
        let listed = vault.pack_records(&backend, &first).len() as u64;
        let reader = |roots: TreeRoots, bytes: u64| {
            VaultReader::open_within(
                &backend,
                &vault.ring,
                roots,
                ReadMode::Uncached,
                None,
                PackLimits {
                    bytes,
                    ..PackLimits::FORMAT_0
                },
            )
        };
        let weight = reader(TreeRoots::from(&first), u64::MAX)
            .expect("opens")
            .pack_table()
            .weight();
        assert!(weight >= listed * 200, "{weight} for {listed} records");
        assert!(
            reader(TreeRoots::from(&first), weight).is_ok(),
            "at the limit"
        );
        assert_eq!(
            reader(TreeRoots::from(&first), weight - 1).map(|_| ()),
            Err(ReadError::Format(FormatError::Limit)),
            "one byte past it"
        );
        // The writer: the same commit with the limit at the weight passes, one byte less stops,
        // and a commit that stops stored no root.
        let with = |bytes: u64| TestVault {
            limits: WriterLimits {
                pack_table_bytes: bytes,
                ..WriterLimits::DEFAULT
            },
            ..TestVault::new()
        };
        assert!(
            with(weight)
                .commit_to(&MemoryBackend::new(), Base::Empty, put("a"))
                .is_ok()
        );
        let tight = MemoryBackend::new();
        let stopped = with(weight - 1).commit_to(&tight, Base::Empty, put("a"));
        assert!(
            matches!(stopped, Err(WriteError::PackTableFull)),
            "{:?}",
            stopped.map(|_| ())
        );
        assert!(
            !tight
                .files()
                .keys()
                .any(|key| matches!(key, StoreKey::Root(_))),
            "no root was put"
        );
        // It stops before it stores the pack that would pass the limit.
        assert_eq!(
            crate::vault::shard_count(&tight) as u64,
            listed - 1,
            "a pack past the limit was stored"
        );
    }

    #[test]
    fn a_root_whose_table_already_takes_the_byte_limit_is_refused_before_anything_is_stored() {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, put("a"))
                .expect("commits"),
        );
        let first = vault.open_root(&file, &LastAccepted::Nothing);
        let weight = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&first),
            ReadMode::Uncached,
            None,
        )
        .expect("opens")
        .pack_table()
        .weight();
        let before = backend.files();
        let writer = TestVault {
            limits: WriterLimits {
                pack_table_bytes: weight,
                ..WriterLimits::DEFAULT
            },
            ..TestVault::new()
        };
        let full = writer.commit_to(&backend, Base::After(&first), put("b"));
        assert!(
            matches!(full, Err(WriteError::PackTableFull)),
            "{:?}",
            full.map(|_| ())
        );
        assert_eq!(backend.files(), before, "a refused commit stored nothing");
    }
}
