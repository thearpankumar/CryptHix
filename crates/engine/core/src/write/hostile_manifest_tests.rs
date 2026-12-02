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
fn a_chunk_length_the_format_does_not_allow_is_refused_when_the_file_is_opened() {
    for (lie, error) in [
        (
            ManifestLie {
                plain_len: Some(MAX_PLAIN_LEN + 1),
                ct_len: None,
            },
            FormatError::Decompress,
        ),
        (
            ManifestLie {
                plain_len: None,
                ct_len: Some(MAX_SEALED_CHUNK_LEN + 1),
            },
            FormatError::Limit,
        ),
        (
            ManifestLie {
                plain_len: None,
                ct_len: Some(MIN_SEALED_CHUNK_LEN - 1),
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
fn the_same_commit_without_a_lie_succeeds() {
    let (outcome, shards) = commit_with(ManifestLie {
        plain_len: None,
        ct_len: None,
    });
    assert_eq!(outcome, Ok(()));
    assert!(shards > 0);
}
