//! `fs_attrs` through the write path (format spec 11) and reading one chunk by its number.

mod vault;

use std::io::Cursor;

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::EntryKind;
use crypthix_core::manifest::{FsAttrs, ManifestSigner};
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::LastAccepted;
use crypthix_core::write::{Base, Change};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use vault::{TestVault, committed, noise, path, put};

fn put_with(name: &str, bytes: &[u8], attrs: Option<FsAttrs>) -> Change<'static> {
    Change::PutFile {
        path: path(name),
        class: ObjectClass::Ordinary,
        source: Box::new(Cursor::new(bytes.to_vec())),
        fs_attrs: attrs,
    }
}

#[test]
fn a_put_writes_the_attributes_it_was_given_and_a_new_version_changes_only_them() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let content = noise(3 * 1024 * 1024, 7);
    let attrs = FsAttrs::new(0o640, 1_700_000_000_000_000_001).expect("valid");
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![
                    put_with("f", &content, Some(attrs)),
                    put("plain", ObjectClass::Ordinary, b"x"),
                ],
            )
            .expect("commits"),
    );
    let root1 = vault.open_root(&first, &LastAccepted::Nothing);
    assert_eq!(
        vault.manifest_of(&backend, &root1, "f").fs_attrs,
        Some(attrs)
    );
    assert_eq!(vault.manifest_of(&backend, &root1, "plain").fs_attrs, None);
    // The same content with another mode and time: version 2, the same chunks.
    let newer = FsAttrs::new(0o600, 1_700_000_005_000_000_000).expect("valid");
    let second = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&root1),
                vec![put_with("f", &content, Some(newer))],
            )
            .expect("commits"),
    );
    let root2 = vault.open_root(&second, &LastAccepted::Nothing);
    let (v1, v2) = (
        vault.manifest_of(&backend, &root1, "f"),
        vault.manifest_of(&backend, &root2, "f"),
    );
    assert_eq!((v2.object_version, v2.fs_attrs), (2, Some(newer)));
    assert_eq!(
        v1.chunks.iter().map(|c| c.blob_id).collect::<Vec<_>>(),
        v2.chunks.iter().map(|c| c.blob_id).collect::<Vec<_>>()
    );
    assert_eq!(
        vault
            .read_file(&backend, &root2, "f", ReadMode::Cached, None)
            .expect("reads"),
        content
    );
}

#[test]
fn a_chunk_is_read_by_its_number_and_the_numbers_cover_the_file() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let content = noise(3 * 1024 * 1024 + 17, 9);
    let committed_root = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("f", ObjectClass::Secret, &content)],
            )
            .expect("commits"),
    );
    let root = vault.open_root(&committed_root, &LastAccepted::Nothing);
    let reader = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Cached,
        None,
    )
    .expect("opens");
    let entry = reader.entry(b"f").expect("reads").expect("there");
    let EntryKind::File(file) = entry.kind() else {
        panic!("not a file")
    };
    let verifying = vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
    let mut read = reader.open_file(file, &signers).expect("opens");
    let count = read.manifest().chunks.len();
    assert_eq!(count, 4, "3 MiB and a bit in 1 MiB steps");
    // Out of order, and one twice: each is the bytes of its place.
    for index in [2usize, 0, 3, 1, 2] {
        let chunk = read.chunk_at(index).expect("reads");
        let start = index * (1 << 20);
        let end = (start + (1 << 20)).min(content.len());
        assert_eq!(chunk.as_slice(), &content[start..end], "chunk {index}");
    }
    assert!(read.chunk_at(count).is_err(), "past the last chunk");
}
