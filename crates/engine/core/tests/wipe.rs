//! After a write or a read ends, whatever way, nothing of the object is left in zstd's working
//! memory: the compressor and decompressor are wiped (their contexts freed, each block wiped
//! before it is freed, which the crypto crate's tests show) on success, on an error and when a reader is dropped early (R-26).
#![cfg(all(target_os = "linux", not(miri)))]

mod vault;

use std::io::{self, Read};

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::WriteError;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::LastAccepted;
use crypthix_core::write::{Base, Change};
use crypthix_crypto::secure_mem::zstd_probe;
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use crypthix_types::store_key::StoreKey;
use vault::{TestVault, committed, path, put};

/// A source that fails after `ok` bytes.
struct Failing {
    left: usize,
}

impl Read for Failing {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Err(io::Error::other("the source failed"));
        }
        let n = buf.len().min(self.left).min(4096);
        buf[..n].fill(0x5a);
        self.left -= n;
        Ok(n)
    }
}

fn nothing_live(what: &str) {
    assert_eq!(
        zstd_probe::live_blocks().len(),
        0,
        "{what}: zstd memory is still live"
    );
}

#[test]
fn nothing_of_an_object_stays_in_zstds_memory_when_a_write_or_read_ends() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let compressible = b"marker-of-the-wipe-test ".repeat(60_000);
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("a", ObjectClass::Ordinary, &compressible)],
            )
            .expect("commits"),
    );
    nothing_live("after a successful write");
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    let read = vault
        .read_file(&backend, &root, "a", ReadMode::Cached, None)
        .expect("reads");
    assert_eq!(read, compressible);
    nothing_live("after a successful read");

    // A write whose source fails half way.
    let failed = vault.commit_to(
        &backend,
        Base::After(&root),
        vec![Change::PutFile {
            fs_attrs: None,
            path: path("b"),
            class: ObjectClass::Ordinary,
            source: Box::new(Failing { left: 700_000 }),
        }],
    );
    assert!(matches!(failed, Err(WriteError::Input(_))), "{failed:?}");
    nothing_live("after a failed write");

    // A reader dropped before the end, and one that fails on a damaged shard.
    let reader = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Cached,
        None,
    )
    .expect("opens");
    let entry = reader.entry(b"a").expect("reads").expect("there");
    let crypthix_core::index::EntryKind::File(file_entry) = entry.kind() else {
        panic!("a file");
    };
    let verifying = vault.signer.verifying_key();
    let signers = [crypthix_core::manifest::ManifestSigner::from_verified(
        &verifying,
        vault.device_id,
    )];
    let mut early = reader.open_file(file_entry, &signers).expect("opens");
    assert!(early.next_chunk().expect("a chunk").is_some());
    drop(early);
    nothing_live("after a reader dropped early");
    let mut stored = backend.files();
    for (key, bytes) in &mut stored {
        if matches!(key, StoreKey::Shard(_)) {
            let middle = bytes.len() / 2;
            bytes[middle] ^= 1;
        }
    }
    let damaged = MemoryBackend::from_files(stored);
    assert!(
        vault
            .read_file(&damaged, &root, "a", ReadMode::Uncached, None)
            .is_err()
    );
    nothing_live("after a failed read");
}
