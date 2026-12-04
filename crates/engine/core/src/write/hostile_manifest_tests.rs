//! A manifest that a device holding a signing key signed with chunk lengths the format does not
//! allow is refused when the file is opened, before any chunk is fetched, with the error of the
//! length that is wrong (FS-67, FS-93): a seam makes the writer sign one, and the commit reads
//! every new file through the real reader before it puts a root.

use crypthix_testkit::MemoryBackend;
use crypthix_types::format_error::FormatError;

use crate::blob::ObjectClass;
use crate::error::WriteError;
use crate::fault::{ManifestLie, lie_in_manifests};
use crate::limits::MAX_PLAIN_LEN;
use crate::read::{MAX_SEALED_CHUNK_LEN, MIN_SEALED_CHUNK_LEN};
use crate::test_vault::{TestVault, noise, put_owned, shard_count};
use crate::write::Base;

/// The error a commit of a file whose manifest carries `lie` ends with, and the shards it
/// stored (the data packs and meta packs of a commit that fails stay, named by no root).
fn commit_with(lie: ManifestLie) -> (Result<(), WriteError>, usize) {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let _lie = lie_in_manifests(lie);
    let outcome = vault.commit_to(
        &backend,
        Base::Empty,
        vec![put_owned("f", ObjectClass::Ordinary, noise(3 << 20, 5))],
    );
    (outcome.map(|_| ()), shard_count(&backend))
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_chunk_length_the_format_does_not_allow_is_refused_when_the_file_is_opened() {
    for (lie, error) in [
        (
            ManifestLie {
                plain_len: Some(MAX_PLAIN_LEN + 1),
                ..ManifestLie::default()
            },
            FormatError::Decompress,
        ),
        (
            ManifestLie {
                ct_len: Some(MAX_SEALED_CHUNK_LEN + 1),
                ..ManifestLie::default()
            },
            FormatError::Limit,
        ),
        (
            ManifestLie {
                ct_len: Some(MIN_SEALED_CHUNK_LEN - 1),
                ..ManifestLie::default()
            },
            FormatError::Truncated,
        ),
    ] {
        let (outcome, _) = commit_with(lie);
        assert_eq!(outcome, Err(WriteError::Format(error)));
    }
}

/// With no lie the same commit succeeds, so the refusals above are the lengths' and nothing
/// else's.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_same_commit_without_a_lie_succeeds() {
    let (outcome, shards) = commit_with(ManifestLie::default());
    assert_eq!(outcome, Ok(()));
    assert!(shards > 0);
}

/// The read-back of a manifest's pack compares what it opens with the manifest the writer made:
/// a manifest that differs (the seam changes what the writer expects, not what it sealed) is
/// refused as a failed read-back, and nothing is put as a root.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_manifest_that_reads_back_as_another_is_a_failed_read_back() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let _lie = crate::fault::lie_about_the_manifest_written();
    let outcome = vault.commit_to(
        &backend,
        Base::Empty,
        vec![put_owned("f", ObjectClass::Ordinary, noise(100_000, 3))],
    );
    assert_eq!(outcome.map(|_| ()), Err(WriteError::ReadBack));
}

/// A `plaintext_mac` that is not the source's (a writer that computed it from something else)
/// is found when the commit reads each new file to its end: `finish` compares it with the MAC of
/// what the chunks opened to. Without that last call every chunk would open and the commit
/// would sign a manifest no reader could finish (FS-88, FS-69).
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_plaintext_mac_that_is_not_the_sources_stops_the_commit_at_the_end_of_the_read() {
    let (outcome, _) = commit_with(ManifestLie {
        mac: true,
        ..ManifestLie::default()
    });
    assert_eq!(outcome, Err(WriteError::Format(FormatError::Signature)));
}

/// A chunk of the previous version is reused only if its stored blob has the hash its manifest
/// gives: with a hash that is not the blob's, the chunk is stored again and the commit still
/// goes through (a reused blob under a wrong hash would fail the commit's own read of the new
/// file).
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_chunk_whose_blob_is_not_the_hash_of_its_manifest_is_stored_again_and_not_reused() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let content = noise(3 << 20, 8);
    let root = vault.open_root(
        &crate::test_vault::committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    vec![put_owned("f", ObjectClass::Ordinary, content.clone())],
                )
                .expect("commits"),
        ),
        &crate::root::LastAccepted::Nothing,
    );
    let before = shard_count(&backend);
    // The same content again: the chunks are reused.
    let reused = vault
        .commit_to(
            &backend,
            Base::After(&root),
            vec![put_owned("f", ObjectClass::Ordinary, content.clone())],
        )
        .map(|_| shard_count(&backend))
        .expect("commits");
    let reuse_stored = reused - before;
    let backend = MemoryBackend::new();
    let root = vault.open_root(
        &crate::test_vault::committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    vec![put_owned("f", ObjectClass::Ordinary, content.clone())],
                )
                .expect("commits"),
        ),
        &crate::root::LastAccepted::Nothing,
    );
    let before = shard_count(&backend);
    let _lie = crate::fault::lie_about_the_previous_hash();
    let outcome = vault.commit_to(
        &backend,
        Base::After(&root),
        vec![put_owned("f", ObjectClass::Ordinary, content)],
    );
    assert!(outcome.is_ok(), "{outcome:?}");
    assert!(
        shard_count(&backend) - before > reuse_stored,
        "the chunks were reused under a hash that is not their blobs'"
    );
}
