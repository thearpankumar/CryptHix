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

/// A folder that every entry was removed from one by one in the commit has nothing below it any
/// more: removing it then works (FS-96 rule 3), and an entry that the commit put below it keeps it
/// from being removed.
#[test]
fn a_folder_has_below_it_what_the_changes_leave_and_not_what_they_removed() {
    use crypthix_core::write::Change;
    use vault::{committed, path};
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                ["a", "b", "c"]
                    .iter()
                    .map(|name| put_owned(&format!("d/{name}"), ObjectClass::Ordinary, vec![1; 40]))
                    .collect(),
            )
            .expect("commits"),
    );
    let root = vault.open_root(&file, &crypthix_core::root::LastAccepted::Nothing);
    let gone = |names: &[&str]| -> Vec<Change<'static>> {
        let mut changes: Vec<Change<'static>> = names
            .iter()
            .map(|name| Change::Remove(path(&format!("d/{name}"))))
            .collect();
        changes.push(Change::Remove(path("d")));
        changes
    };
    // Every entry removed first: the folder goes too.
    let file = committed(
        vault
            .commit_to(&backend, Base::After(&root), gone(&["a", "b", "c"]))
            .expect("a folder with nothing left below it is removed"),
    );
    let after = vault.open_root(
        &file,
        &crypthix_core::root::LastAccepted::Root(root.accepted()),
    );
    assert_eq!(vault.paths(&backend, &after), Vec::<String>::new());
    // One entry left, in the base: `Path`.
    let left = vault.commit_to(&backend, Base::After(&root), gone(&["a", "b"]));
    assert!(
        matches!(
            left,
            Err(WriteError::Format(
                crypthix_types::format_error::FormatError::Path
            ))
        ),
        "{:?}",
        left.map(|_| ())
    );
    // An entry put below it in the same commit: `Path` as well.
    let mut put_below = gone(&["a", "b", "c"]);
    put_below.insert(3, put_owned("d/new", ObjectClass::Ordinary, vec![2; 40]));
    let put = vault.commit_to(&backend, Base::After(&root), put_below);
    assert!(
        matches!(
            put,
            Err(WriteError::Format(
                crypthix_types::format_error::FormatError::Path
            ))
        ),
        "{:?}",
        put.map(|_| ())
    );
}

/// A file put at a path that an earlier change of the same commit put an entry below is refused
/// as the change is applied, before its source is read (FS-96 rule 6), not by the check at the
/// end of the commit.
#[test]
fn an_entry_put_below_a_path_in_the_same_commit_refuses_a_file_put_there_before_its_source_is_read()
{
    use std::io::Read;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Counting(Arc<AtomicUsize>);
    impl Read for Counting {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(0)
        }
    }
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let reads = Arc::new(AtomicUsize::new(0));
    let result = vault.commit_to(
        &backend,
        Base::Empty,
        vec![
            put_owned("d/x", ObjectClass::Ordinary, vec![1; 40]),
            Change::PutFile {
                path: vault::path("d"),
                class: ObjectClass::Ordinary,
                source: Box::new(Counting(Arc::clone(&reads))),
            },
        ],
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
    assert_eq!(reads.load(Ordering::SeqCst), 0, "the source was read");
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

    /// The inline records of the located refs of the table's own nodes are bounded by one rule for
    /// the reader and the writer: a table at the limit is written and read, one byte past it is
    /// neither, and a writer never puts a root that a reader with the same limit refuses.
    #[test]
    fn a_writer_and_a_reader_agree_on_the_inline_limit_at_the_limit_and_one_byte_past_it() {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, put("a"))
                .expect("commits"),
        );
        let first = vault.open_root(&file, &LastAccepted::Nothing);
        let read = |bytes: u64| {
            VaultReader::open_within(
                &backend,
                &vault.ring,
                TreeRoots::from(&first),
                ReadMode::Uncached,
                None,
                PackLimits {
                    inline_bytes: bytes,
                    ..PackLimits::FORMAT_0
                },
            )
        };
        let inline = read(u64::MAX).expect("opens").pack_table().inline_weight();
        assert!(inline >= 200, "{inline}");
        assert!(read(inline).is_ok(), "at the limit");
        assert_eq!(
            read(inline - 1).map(|_| ()),
            Err(ReadError::Format(FormatError::Limit)),
            "one byte past it"
        );
        let with = |bytes: u64| TestVault {
            limits: WriterLimits {
                pack_inline_bytes: bytes,
                ..WriterLimits::DEFAULT
            },
            ..TestVault::new()
        };
        assert!(
            with(inline)
                .commit_to(&MemoryBackend::new(), Base::Empty, put("a"))
                .is_ok(),
            "at the limit"
        );
        let tight = MemoryBackend::new();
        let stopped = with(inline - 1).commit_to(&tight, Base::Empty, put("a"));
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
    }

    /// The inline records the base table already carries count against the limit, taken as all
    /// kept: a limit equal to what the base carries leaves no room for a pack of the new table,
    /// and one that adds the commit's own packs on top of it passes.
    #[test]
    fn a_commit_on_a_base_counts_the_inline_records_the_base_table_carries() {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, put("a"))
                .expect("commits"),
        );
        let first = vault.open_root(&file, &LastAccepted::Nothing);
        let inline = |root: &crypthix_core::root::OpenedRoot, backend: &MemoryBackend| {
            VaultReader::open(
                backend,
                &vault.ring,
                TreeRoots::from(root),
                ReadMode::Uncached,
                None,
            )
            .expect("opens")
            .pack_table()
            .inline_weight()
        };
        let base_inline = inline(&first, &backend);
        let again = MemoryBackend::from_files(backend.files());
        let second = committed(
            vault
                .commit_to(&again, Base::After(&first), put("b"))
                .expect("commits"),
        );
        let second_root = vault.open_root(&second, &LastAccepted::Root(first.accepted()));
        let total = inline(&second_root, &again);
        let on = |bytes: u64| {
            let copy = MemoryBackend::from_files(backend.files());
            TestVault {
                limits: WriterLimits {
                    pack_inline_bytes: bytes,
                    ..WriterLimits::DEFAULT
                },
                ..TestVault::new()
            }
            .commit_to(&copy, Base::After(&first), put("b"))
            .map(|_| ())
        };
        assert!(
            matches!(on(base_inline), Err(WriteError::PackTableFull)),
            "the base's inline records leave no room"
        );
        assert!(on(base_inline + total).is_ok(), "room for both");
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

    /// The bytes the base table already takes count: a commit on a base ends with the limit's
    /// worth, exactly, and one byte less stops it before the pack that would pass it.
    #[test]
    fn a_commit_on_a_base_counts_the_bytes_the_base_table_already_takes() {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, put("a"))
                .expect("commits"),
        );
        let first = vault.open_root(&file, &LastAccepted::Nothing);
        let table_weight = |root: &crypthix_core::root::OpenedRoot, backend: &MemoryBackend| {
            VaultReader::open(
                backend,
                &vault.ring,
                TreeRoots::from(root),
                ReadMode::Uncached,
                None,
            )
            .expect("opens")
            .pack_table()
            .weight()
        };
        let base_weight = table_weight(&first, &backend);
        let again = MemoryBackend::from_files(backend.files());
        let second = committed(
            vault
                .commit_to(&again, Base::After(&first), put("b"))
                .expect("commits"),
        );
        let second_root = vault.open_root(&second, &LastAccepted::Root(first.accepted()));
        let total = table_weight(&second_root, &again);
        assert!(total > base_weight);
        let with = |bytes: u64| TestVault {
            limits: WriterLimits {
                pack_table_bytes: bytes,
                ..WriterLimits::DEFAULT
            },
            ..TestVault::new()
        };
        let on = |bytes: u64| {
            let copy = MemoryBackend::from_files(backend.files());
            with(bytes)
                .commit_to(&copy, Base::After(&first), put("b"))
                .map(|_| ())
        };
        assert!(on(total).is_ok(), "at the limit");
        assert!(
            matches!(on(total - 1), Err(WriteError::PackTableFull)),
            "one byte past it"
        );
    }

    /// A root whose table already takes the limit is refused before the commit reads a source:
    /// the refusal does not wait for the first pack it would store, and nothing of the change is
    /// read, for the count and for the bytes alike.
    #[test]
    fn a_full_table_is_refused_before_a_source_of_the_commit_is_read() {
        use std::io::Read;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Counting(Arc<AtomicUsize>);
        impl Read for Counting {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(0)
            }
        }
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, put("a"))
                .expect("commits"),
        );
        let first = vault.open_root(&file, &LastAccepted::Nothing);
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&first),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let listed = vault.pack_records(&backend, &first).len() as u64;
        let weight = reader.pack_table().weight();
        for limits in [
            WriterLimits {
                pack_records: listed,
                ..WriterLimits::DEFAULT
            },
            WriterLimits {
                pack_table_bytes: weight,
                ..WriterLimits::DEFAULT
            },
        ] {
            let reads = Arc::new(AtomicUsize::new(0));
            let writer = TestVault {
                limits,
                ..TestVault::new()
            };
            let result = writer.commit_to(
                &backend,
                Base::After(&first),
                vec![crypthix_core::write::Change::PutFile {
                    path: crate::vault::path("b"),
                    class: ObjectClass::Ordinary,
                    source: Box::new(Counting(Arc::clone(&reads))),
                }],
            );
            assert!(
                matches!(result, Err(WriteError::PackTableFull)),
                "{:?}",
                result.map(|_| ())
            );
            assert_eq!(reads.load(Ordering::SeqCst), 0, "a source was read");
        }
    }
}
