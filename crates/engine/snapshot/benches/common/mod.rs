//! What the two snapshot benchmarks share: a vault in a folder under the cargo target folder,
//! made by `init`, opened with the passphrase, written to in batches of files, and a backend
//! that counts the bytes written.
#![allow(dead_code, reason = "each benchmark uses part of the helpers")]

use std::fs::{self, DirBuilder};
use std::io::Cursor;
use std::ops::ControlFlow;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_core::write::Change;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, RealFs, VaultDir, WriterLock};
use crypthix_types::backend::{
    Backend, BackendError, ByteRange, Capabilities, DeleteOutcome, ListEntry, ObjectMeta, PutMode,
    PutOutcome, ReadMode,
};
use crypthix_types::id::VaultId;
use crypthix_types::store_key::{StoreKey, StorePrefix};
use crypthix_vault::flow;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::session::{Opened, Trust, hex, open_vault};

pub(crate) const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";
/// Files to a commit: far below the commit's limit, so a vault of 100,000 files is a few commits.
pub(crate) const BATCH: usize = 20_000;

pub(crate) fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

/// A vault, its folder and its ID.
pub(crate) struct Made {
    pub(crate) path: PathBuf,
    pub(crate) id: VaultId,
}

/// Makes a vault under `root` with the floor of the Argon2id parameters (FS-41), so each open
/// costs the least a real vault may ask for.
pub(crate) fn make(root: &Path) -> Made {
    let staging = root.join("staging");
    DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .expect("staging");
    let dir = VaultDir::create(&staging).expect("dir");
    let made = init_into(
        &dir.backend(),
        &RealFs::new(staging.clone()),
        &InitParams {
            passphrase: &pass(),
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: NOW,
        },
    )
    .expect("init");
    drop(dir);
    let path = root.join(hex(made.vault_id.as_bytes()));
    fs::rename(&staging, &path).expect("renames");
    Made {
        path,
        id: made.vault_id,
    }
}

/// A folder of its own for one benchmark run.
pub(crate) fn scratch(name: &str) -> PathBuf {
    let root =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("folder");
    root
}

/// A vault open for writing.
pub(crate) struct Session {
    pub(crate) backend: Counting,
    pub(crate) fs: RealFs,
    pub(crate) opened: Opened,
    pub(crate) lock: WriterLock,
    _dir: VaultDir,
}

impl Session {
    pub(crate) fn open(made: &Made) -> Self {
        let dir = VaultDir::open(&made.path).expect("dir");
        let backend = Counting::new(dir.backend());
        let fs = RealFs::new(made.path.clone());
        let lock = dir.lock_writer().expect("the writer lock");
        let opened = open_vault(
            &backend,
            &fs,
            &made.id,
            &Credential::Passphrase(&pass()),
            &Trust::Strict,
        )
        .expect("open");
        Self {
            backend,
            fs,
            opened,
            lock,
            _dir: dir,
        }
    }
}

/// Puts `count` files of `size` bytes, `f/<n>`, in commits of [`BATCH`] files, and returns when
/// the last has landed. The vault is opened again after each commit.
pub(crate) fn fill(made: &Made, count: usize, size: usize, now: u64) {
    let mut done = 0;
    while done < count {
        let take = BATCH.min(count - done);
        let session = Session::open(made);
        let changes: Vec<Change<'static>> = (done..done + take)
            .map(|n| Change::PutFile {
                fs_attrs: None,
                path: IndexPath::try_new(format!("f/{}/{n}", n % 256).as_bytes()).expect("path"),
                class: ObjectClass::Ordinary,
                source: Box::new(Cursor::new(content(n, size))),
            })
            .collect();
        flow::commit(
            &session.opened,
            &session.lock,
            &session.backend,
            &session.fs,
            changes,
            now,
        )
        .expect("commits");
        done += take;
    }
}

/// The bytes of file `n`: not compressible, and different from every other.
pub(crate) fn content(n: usize, size: usize) -> Vec<u8> {
    let mut state = (n as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..size)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            u8::try_from(state >> 56).expect("a byte")
        })
        .collect()
}

/// A backend that counts the bytes put and the puts.
pub(crate) struct Counting {
    inner: LocalBackend<RealFs>,
    written: AtomicU64,
    puts: AtomicU64,
}

impl Counting {
    fn new(inner: LocalBackend<RealFs>) -> Self {
        Self {
            inner,
            written: AtomicU64::new(0),
            puts: AtomicU64::new(0),
        }
    }

    /// Bytes put and number of puts so far.
    pub(crate) fn written(&self) -> (u64, u64) {
        (
            self.written.load(Ordering::Relaxed),
            self.puts.load(Ordering::Relaxed),
        )
    }
}

impl Backend for Counting {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        self.inner.get(key, range, read)
    }

    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        self.inner.stat(key)
    }

    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
        self.written
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        self.puts.fetch_add(1, Ordering::Relaxed);
        self.inner.put(key, bytes, mode)
    }

    fn list(
        &self,
        prefix: StorePrefix,
        visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
    ) -> Result<(), BackendError> {
        self.inner.list(prefix, visit)
    }

    fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
        self.inner.delete(key)
    }
}
