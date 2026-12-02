//! Helpers shared by the store tests.
#![allow(dead_code, reason = "each test file uses some of the helpers")]

pub(crate) mod sim_fs;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crypthix_types::id::{RootSeq, ShardId};
use crypthix_types::store_key::StoreKey;

/// A fresh empty folder under the cargo target folder (never `/tmp`, which is memory).
pub(crate) fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("makes the scratch folder");
    dir
}

pub(crate) fn shard(first: u8, rest: u8) -> StoreKey {
    let mut bytes = [rest; 32];
    bytes[0] = first;
    StoreKey::Shard(ShardId::try_from_bytes(bytes).expect("non-zero"))
}

pub(crate) fn slot(n: u8) -> StoreKey {
    StoreKey::Slot(crypthix_types::id::SlotId::try_from_bytes([n; 16]).expect("non-zero"))
}

pub(crate) fn root(seq: u64) -> StoreKey {
    StoreKey::Root(RootSeq::try_new(seq).expect("non-zero"))
}

/// Reads a vector file under `tests/test-vectors/`.
pub(crate) fn load<T: serde::de::DeserializeOwned>(relative: &str) -> T {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/test-vectors")
        .join(relative);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Decodes hex.
pub(crate) fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd-length hex: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// A generated set (format spec 20.2).
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VectorSet {
    pub(crate) number_of_tests: usize,
    pub(crate) test_groups: Vec<VectorGroup>,
}

#[derive(serde::Deserialize)]
pub(crate) struct VectorGroup {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) tests: Vec<serde_json::Value>,
}

impl VectorSet {
    /// Loads a set and checks it has exactly these groups and numbers of tests.
    pub(crate) fn load_exact(relative: &str, groups: &[(&str, usize)]) -> Self {
        let set: VectorSet = load(relative);
        let found: Vec<(&str, usize)> = set
            .test_groups
            .iter()
            .map(|group| (group.kind.as_str(), group.tests.len()))
            .collect();
        assert_eq!(found, groups, "{relative}: groups and test counts");
        let total: usize = groups.iter().map(|(_, count)| count).sum();
        assert_eq!(set.number_of_tests, total, "{relative}: numberOfTests");
        set
    }

    pub(crate) fn group(&self, kind: &str) -> &[serde_json::Value] {
        &self
            .test_groups
            .iter()
            .find(|group| group.kind == kind)
            .unwrap_or_else(|| panic!("group {kind}"))
            .tests
    }
}

pub(crate) fn input(test: &serde_json::Value, key: &str) -> Vec<u8> {
    hex(test["inputs"][key]
        .as_str()
        .unwrap_or_else(|| panic!("input {key}")))
}

pub(crate) fn input_text<'a>(test: &'a serde_json::Value, key: &str) -> &'a str {
    test["inputs"][key]
        .as_str()
        .unwrap_or_else(|| panic!("input {key}"))
}

pub(crate) fn int(test: &serde_json::Value, key: &str) -> u64 {
    test["inputs"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("integer input {key}"))
}

pub(crate) fn output(test: &serde_json::Value, key: &str) -> Vec<u8> {
    hex(test[key].as_str().unwrap_or_else(|| panic!("output {key}")))
}

pub(crate) fn expect(test: &serde_json::Value) -> &str {
    test["expect"].as_str().expect("expect")
}

pub(crate) fn comment(test: &serde_json::Value) -> &str {
    test["comment"].as_str().expect("comment")
}

/// A file system that counts the calls that matter and passes them on.
pub(crate) mod counting_fs {
    use std::io;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crypthix_store::{Fs, FsEntry, FsMeta};

    #[derive(Debug)]
    pub(crate) struct CountingFs<F: Fs> {
        pub(crate) inner: F,
        pub(crate) file_syncs: AtomicU64,
        pub(crate) dir_syncs: AtomicU64,
        pub(crate) lists: AtomicU64,
        pub(crate) opens: AtomicU64,
        pub(crate) uncached: AtomicU64,
        /// Nanoseconds spent in each kind of call: create, `sync_dir`, link, read, remove.
        pub(crate) nanos: [AtomicU64; 5],
    }

    impl<F: Fs> CountingFs<F> {
        pub(crate) fn new(inner: F) -> Self {
            Self {
                inner,
                file_syncs: AtomicU64::new(0),
                dir_syncs: AtomicU64::new(0),
                lists: AtomicU64::new(0),
                opens: AtomicU64::new(0),
                uncached: AtomicU64::new(0),
                nanos: [const { AtomicU64::new(0) }; 5],
            }
        }

        fn timed<T>(&self, slot: usize, call: impl FnOnce() -> T) -> T {
            let started = std::time::Instant::now();
            let out = call();
            let nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            self.nanos[slot].fetch_add(nanos, Ordering::Relaxed);
            out
        }

        pub(crate) fn syncs(&self) -> u64 {
            self.file_syncs.load(Ordering::Relaxed) + self.dir_syncs.load(Ordering::Relaxed)
        }
    }

    impl<F: Fs> Fs for CountingFs<F> {
        fn mkdir(&self, dir: &Path) -> io::Result<bool> {
            self.inner.mkdir(dir)
        }
        fn create_synced(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
            self.file_syncs.fetch_add(1, Ordering::Relaxed);
            self.timed(0, || self.inner.create_synced(path, bytes))
        }
        fn link_new(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.timed(2, || self.inner.link_new(from, to))
        }
        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.inner.rename(from, to)
        }
        fn sync_dir(&self, dir: &Path) -> io::Result<()> {
            self.dir_syncs.fetch_add(1, Ordering::Relaxed);
            self.timed(1, || self.inner.sync_dir(dir))
        }
        fn remove(&self, path: &Path) -> io::Result<bool> {
            self.timed(4, || self.inner.remove(path))
        }
        fn read_at(
            &self,
            path: &Path,
            start: u64,
            len: u64,
            uncached: bool,
        ) -> io::Result<Vec<u8>> {
            self.opens.fetch_add(1, Ordering::Relaxed);
            self.uncached
                .fetch_add(u64::from(uncached), Ordering::Relaxed);
            self.timed(3, || self.inner.read_at(path, start, len, uncached))
        }
        fn stat(&self, path: &Path) -> io::Result<Option<FsMeta>> {
            self.inner.stat(path)
        }
        fn list_dir(&self, dir: &Path, visit: &mut dyn FnMut(FsEntry) -> bool) -> io::Result<()> {
            self.lists.fetch_add(1, Ordering::Relaxed);
            self.inner.list_dir(dir, visit)
        }
    }
}

/// A file system whose fsync of a folder fails with `EIO` while `fail_sync` is set and whose path
/// ends with `suffix`: the fsyncgate case, a name that landed with nobody knowing it is durable.
pub(crate) mod failing_sync_fs {
    use std::io;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    use crypthix_store::{Fs, FsEntry, FsMeta};

    #[derive(Debug)]
    pub(crate) struct FailingSyncFs<F: Fs> {
        pub(crate) inner: F,
        pub(crate) suffix: &'static str,
        pub(crate) fail_sync: AtomicBool,
    }

    impl<F: Fs> FailingSyncFs<F> {
        pub(crate) fn new(inner: F, suffix: &'static str) -> Self {
            Self {
                inner,
                suffix,
                fail_sync: AtomicBool::new(true),
            }
        }
    }

    impl<F: Fs> Fs for FailingSyncFs<F> {
        fn mkdir(&self, dir: &Path) -> io::Result<bool> {
            self.inner.mkdir(dir)
        }
        fn create_synced(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
            self.inner.create_synced(path, bytes)
        }
        fn link_new(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.inner.link_new(from, to)
        }
        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.inner.rename(from, to)
        }
        fn sync_dir(&self, dir: &Path) -> io::Result<()> {
            if self.fail_sync.load(Ordering::Relaxed) && dir.ends_with(self.suffix) {
                return Err(io::Error::from_raw_os_error(5));
            }
            self.inner.sync_dir(dir)
        }
        fn remove(&self, path: &Path) -> io::Result<bool> {
            self.inner.remove(path)
        }
        fn read_at(
            &self,
            path: &Path,
            start: u64,
            len: u64,
            uncached: bool,
        ) -> io::Result<Vec<u8>> {
            self.inner.read_at(path, start, len, uncached)
        }
        fn stat(&self, path: &Path) -> io::Result<Option<FsMeta>> {
            self.inner.stat(path)
        }
        fn list_dir(&self, dir: &Path, visit: &mut dyn FnMut(FsEntry) -> bool) -> io::Result<()> {
            self.inner.list_dir(dir, visit)
        }
    }
}

/// Where the measurements run: `CRYPTHIX_PERF_DIR`, else the cargo target folder.
pub(crate) fn perf_dir(name: &str) -> PathBuf {
    let base = std::env::var_os("CRYPTHIX_PERF_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")), PathBuf::from);
    let dir = base.join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("makes the measurement folder");
    dir
}
