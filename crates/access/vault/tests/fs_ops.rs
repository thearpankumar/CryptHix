//! What the mount needs of a held vault, on a real folder: entries, listings, ranged reads,
//! retags and commits of tree changes, each in one root.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty,
    reason = "tests"
)]

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, RealFs};
use crypthix_types::id::VaultId;
use crypthix_vault::fs::{FsChange, FsChild, FsKind};
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};

const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

fn make(name: &str) -> (PathBuf, VaultId) {
    use std::os::unix::fs::DirBuilderExt;
    let root =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fsops-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("folder");
    let staging = root.join("staging");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .expect("staging");
    let dir = crypthix_store::VaultDir::create(&staging).unwrap_or_else(|e| panic!("{e:?}"));
    let backend: LocalBackend<RealFs> = dir.backend();
    let made = init_into(
        &backend,
        &RealFs::new(staging.clone()),
        &InitParams {
            passphrase: &pass(),
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: NOW,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    drop((dir, backend));
    let id = root.join(crypthix_vault::session::hex(made.vault_id.as_bytes()));
    fs::rename(&staging, &id).expect("renames");
    (id, made.vault_id)
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ seed.wrapping_mul(0xff51_afd7_ed55_8ccd);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_be_bytes()[0]
        })
        .collect()
}

fn put(path: &str, secret: bool, mode: u16, mtime_ns: u64, bytes: Vec<u8>) -> FsChange<'static> {
    FsChange::Put {
        path: path.as_bytes().to_vec(),
        secret,
        mode,
        mtime_ns,
        source: Box::new(Cursor::new(bytes)),
    }
}

fn read_all(vault: &HeldVault, path: &str, len: usize) -> Vec<u8> {
    vault
        .fs_read(path.as_bytes(), 0, len)
        .unwrap()
        .as_slice()
        .to_vec()
}

#[test]
fn a_held_vault_serves_the_mount() {
    let (path, id) = make("serve");
    let mut vault = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let big = noise(2_500_000, 1);
    let secret = noise(2_300_000, 2);
    let seq = vault
        .fs_commit(
            vec![
                put(
                    "docs/big.bin",
                    false,
                    0o640,
                    1_800_000_000_000_000_001,
                    big.clone(),
                ),
                put("keys/.env", true, 0o600, 7, secret.clone()),
                put("docs/small.txt", false, 0o644, 9, b"hello".to_vec()),
                FsChange::Mkdir(b"empty".to_vec()),
                FsChange::Symlink {
                    path: b"docs/link".to_vec(),
                    target: b"../keys/.env".to_vec(),
                },
            ],
            NOW,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(seq, 2, "one root for the whole change");
    // Entries.
    let stat = vault.fs_stat(b"docs/big.bin").unwrap().expect("there");
    assert_eq!(
        (stat.kind, stat.size, stat.secret),
        (FsKind::File, 2_500_000, false)
    );
    assert_eq!(
        (stat.mode, stat.mtime_ns),
        (Some(0o640), Some(1_800_000_000_000_000_001))
    );
    let stat = vault.fs_stat(b"keys/.env").unwrap().expect("there");
    assert_eq!((stat.size, stat.secret), (2_300_000, true));
    assert_eq!(
        vault.fs_stat(b"docs").unwrap().expect("there").kind,
        FsKind::Dir
    );
    assert_eq!(
        vault.fs_stat(b"").unwrap().expect("the root").kind,
        FsKind::Dir
    );
    let link = vault.fs_stat(b"docs/link").unwrap().expect("there");
    assert_eq!((link.kind, link.size), (FsKind::Symlink, 12));
    assert_eq!(vault.fs_readlink(b"docs/link").unwrap(), b"../keys/.env");
    assert!(vault.fs_stat(b"missing").unwrap().is_none());
    assert!(vault.fs_stat(b"docs/big.bin/inside").unwrap().is_none());
    // Listings.
    let child = |name: &str, kind| FsChild {
        name: name.as_bytes().to_vec(),
        kind,
    };
    assert_eq!(
        vault.fs_children(b"", None, 10).unwrap(),
        [
            child("docs", FsKind::Dir),
            child("empty", FsKind::Dir),
            child("keys", FsKind::Dir)
        ]
    );
    assert_eq!(
        vault.fs_children(b"docs", Some(b"big.bin"), 10).unwrap(),
        [
            child("link", FsKind::Symlink),
            child("small.txt", FsKind::File)
        ]
    );
    assert_eq!(vault.fs_children(b"docs", None, 1).unwrap().len(), 1);
    // Ranged reads: inside a chunk, across chunk edges, at the end, past it.
    assert_eq!(read_all(&vault, "docs/small.txt", 100), b"hello");
    for (offset, len) in [
        (0u64, 10usize),
        (1_048_570, 20),
        (1_000_000, 1_200_000),
        (2_499_990, 100),
        (2_097_152, 4),
    ] {
        let got = vault.fs_read(b"docs/big.bin", offset, len).unwrap();
        let start = usize::try_from(offset).unwrap();
        let end = (start + len).min(big.len());
        assert_eq!(got.as_slice(), &big[start..end], "{offset}+{len}");
    }
    let got = vault.fs_read(b"keys/.env", 1_048_000, 2_000).unwrap();
    assert_eq!(got.as_slice(), &secret[1_048_000..1_050_000]);
    assert!(
        vault
            .fs_read(b"docs/big.bin", 2_500_000, 10)
            .unwrap()
            .as_slice()
            .is_empty()
    );
    assert!(
        vault
            .fs_read(b"docs/big.bin", 9_000_000, 10)
            .unwrap()
            .as_slice()
            .is_empty()
    );
    assert!(vault.fs_read(b"missing", 0, 10).is_err());
    assert!(
        vault.fs_read(b"docs", 0, 10).is_err(),
        "a directory has no bytes"
    );
    // A retag changes the mode and time and nothing else; the new version reuses the chunks.
    let seq = vault
        .fs_commit(
            vec![FsChange::Retag {
                path: b"docs/big.bin".to_vec(),
                mode: 0o600,
                mtime_ns: 42,
            }],
            NOW + 1,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(seq, 3);
    let stat = vault.fs_stat(b"docs/big.bin").unwrap().unwrap();
    assert_eq!(
        (stat.mode, stat.mtime_ns, stat.size),
        (Some(0o600), Some(42), 2_500_000)
    );
    assert_eq!(
        vault
            .fs_read(b"docs/big.bin", 0, 2_500_000)
            .unwrap()
            .as_slice(),
        &big[..]
    );
    // A retag keeps the class: a secret file is still secret afterwards.
    let seq = vault
        .fs_commit(
            vec![FsChange::Retag {
                path: b"keys/.env".to_vec(),
                mode: 0o400,
                mtime_ns: 77,
            }],
            NOW + 1,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(seq, 4);
    let stat = vault.fs_stat(b"keys/.env").unwrap().unwrap();
    assert_eq!(
        (stat.secret, stat.mode, stat.mtime_ns),
        (true, Some(0o400), Some(77))
    );
    // A file put again with other content is read back with the new content, not from what the
    // reads kept of the old version.
    assert_eq!(read_all(&vault, "docs/small.txt", 100), b"hello");
    let seq = vault
        .fs_commit(
            vec![put("docs/small.txt", false, 0o644, 11, b"goodbye".to_vec())],
            NOW + 1,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(seq, 5);
    assert_eq!(read_all(&vault, "docs/small.txt", 100), b"goodbye");
    // Rename and removal are one root each; a file put again is the next version.
    let seq = vault
        .fs_commit(
            vec![
                FsChange::Rename {
                    from: b"docs".to_vec(),
                    to: b"papers".to_vec(),
                },
                put(
                    "papers/small.txt",
                    false,
                    0o644,
                    10,
                    b"HELLO WORLD".to_vec(),
                ),
            ],
            NOW + 2,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(seq, 6);
    assert!(vault.fs_stat(b"docs").unwrap().is_none());
    assert_eq!(read_all(&vault, "papers/small.txt", 100), b"HELLO WORLD");
    let seq = vault
        .fs_commit(
            vec![FsChange::Remove(b"papers/small.txt".to_vec())],
            NOW + 3,
        )
        .unwrap();
    assert_eq!(seq, 7);
    assert!(vault.fs_stat(b"papers/small.txt").unwrap().is_none());
    // A change the vault refuses fails whole and changes nothing.
    assert!(
        vault
            .fs_commit(
                vec![FsChange::Rename {
                    from: b"nothing".to_vec(),
                    to: b"x".to_vec()
                }],
                NOW + 4
            )
            .is_err()
    );
    assert!(
        vault
            .fs_commit(
                vec![FsChange::Retag {
                    path: b"nothing".to_vec(),
                    mode: 0o600,
                    mtime_ns: 1
                }],
                NOW + 4
            )
            .is_err()
    );
    assert_eq!(vault.summary().root_seq, 7);
    assert!(!vault.is_behind());
    // The vault verifies end to end.
    vault.verify().unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn a_sequential_read_opens_the_manifest_once_for_each_chunk_it_crosses_into() {
    let (path, id) = make("opens");
    let mut vault = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap();
    // Secret class: fixed chunks of 1 MiB, so the chunk count is known.
    let data = noise(5 << 20, 7);
    vault
        .fs_commit(vec![put("big", true, 0o600, 1, data.clone())], NOW)
        .unwrap();
    let before = vault.fs_manifest_opens();
    let mut offset = 0usize;
    let mut got = Vec::new();
    while offset < data.len() {
        let part = vault.fs_read(b"big", offset as u64, 64 << 10).unwrap();
        assert!(!part.as_slice().is_empty());
        offset += part.as_slice().len();
        got.extend_from_slice(part.as_slice());
    }
    assert_eq!(got, data);
    // 5 chunks: one open to start the file and one for each of the 4 later chunks at most, and
    // not one for each of the 80 requests.
    let opens = vault.fs_manifest_opens() - before;
    assert!(opens <= 6, "{opens} manifest opens for 80 requests");
    // A request inside the chunk that was read last opens nothing.
    let before = vault.fs_manifest_opens();
    vault.fs_read(b"big", (4 << 20) + 5, 100).unwrap();
    vault.fs_read(b"big", (4 << 20) + 500, 100).unwrap();
    assert_eq!(vault.fs_manifest_opens(), before);
    // A commit of another file moves the root: the next read looks the file up again, finds
    // the same version and still reads right, from a chunk the cache does not hold.
    vault
        .fs_commit(vec![put("other", false, 0o600, 1, b"o".to_vec())], NOW)
        .unwrap();
    let again = vault.fs_read(b"big", 1 << 20, 16).unwrap();
    assert_eq!(again.as_slice(), &data[1 << 20..(1 << 20) + 16]);
    // A commit moves the root: the next read looks the file up again and sees the new version.
    vault
        .fs_commit(vec![put("big", true, 0o600, 2, b"new".to_vec())], NOW)
        .unwrap();
    assert_eq!(vault.fs_read(b"big", 0, 10).unwrap().as_slice(), b"new");
    assert!(vault.fs_read(b"big", 3, 10).unwrap().as_slice().is_empty());
}
