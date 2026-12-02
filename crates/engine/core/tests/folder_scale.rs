//! The memory and time of one removal or rename of a folder of many entries, in a release build
//! (`cargo test --release --test folder_scale -- --ignored --nocapture`, the sizes in the
//! environment): the resident memory the commit adds above the vault, and what it takes.
//!
//! `FOLDER_ENTRIES` entries, `FOLDER_MODE` one of `remove`, `rename` or `mkdir` (the commit of
//! one new directory, the baseline), `FOLDER_LARGE=1` for entries of about 4,000 bytes of path
//! and as many of target. With `FOLDER_DIR` the vault is kept in files there (a backend on disk,
//! whose bytes are not in this process: the vault is built by `FOLDER_PHASE=build` and changed by
//! `FOLDER_PHASE=change` in another process, so what the build left in the heap is not in the
//! baseline); without it the backend is in memory, and what the commit stores is counted and
//! taken off.

#![expect(
    clippy::print_stdout,
    clippy::cast_precision_loss,
    reason = "a measurement that prints its figures"
)]

mod vault;

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crypthix_core::index::SymlinkTarget;
use crypthix_core::root::LastAccepted;
use crypthix_core::write::{Base, Change};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{
    Backend, BackendError, ByteRange, Capabilities, DeleteOutcome, ListEntry, ObjectMeta, PutMode,
    PutOutcome, ReadMode,
};
use crypthix_types::store_key::{StoreKey, StorePrefix};
use vault::{TestVault, committed, path};

/// A backend of files in a folder, to keep the vault out of this process's memory.
struct DiskBackend {
    dir: PathBuf,
}

impl DiskBackend {
    fn file(&self, key: &StoreKey) -> PathBuf {
        self.dir.join(key.to_string())
    }

    fn walk(dir: &Path, base: &Path, into: &mut Vec<(String, u64)>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                Self::walk(&path, base, into);
            } else if let (Ok(meta), Ok(name)) = (entry.metadata(), path.strip_prefix(base)) {
                into.push((name.to_string_lossy().into_owned(), meta.len()));
            }
        }
    }
}

fn io(error: &std::io::Error) -> BackendError {
    if error.kind() == std::io::ErrorKind::NotFound {
        BackendError::NotFound
    } else {
        BackendError::Io(error.kind())
    }
}

impl Backend for DiskBackend {
    fn capabilities(&self) -> Capabilities {
        MemoryBackend::CAPABILITIES
    }

    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        _read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        let mut file = fs::File::open(self.file(key)).map_err(|e| io(&e))?;
        file.seek(SeekFrom::Start(range.start()))
            .map_err(|e| io(&e))?;
        let mut bytes = Vec::new();
        file.take(range.len())
            .read_to_end(&mut bytes)
            .map_err(|e| io(&e))?;
        range.check_response(&bytes)?;
        Ok(bytes)
    }

    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        match fs::metadata(self.file(key)) {
            Ok(meta) => Ok(Some(ObjectMeta::new(meta.len()))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(io(&error)),
        }
    }

    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
        let path = self.file(key);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| io(&e))?;
        }
        if mode == PutMode::IfAbsent {
            return match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    std::io::Write::write_all(&mut file, bytes).map_err(|e| io(&e))?;
                    Ok(PutOutcome::Created)
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    Ok(PutOutcome::AlreadyExists)
                }
                Err(error) => Err(io(&error)),
            };
        }
        fs::write(&path, bytes).map_err(|e| io(&e))?;
        Ok(PutOutcome::Created)
    }

    fn list(
        &self,
        prefix: StorePrefix,
        visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
    ) -> Result<(), BackendError> {
        let mut found = Vec::new();
        Self::walk(&self.dir, &self.dir, &mut found);
        for (name, len) in found {
            if let Ok(Some(key)) = StoreKey::parse(&name)
                && prefix.contains(&key)
                && visit(ListEntry::File {
                    key,
                    meta: ObjectMeta::new(len),
                })
                .is_break()
            {
                break;
            }
        }
        Ok(())
    }

    fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
        match fs::remove_file(self.file(key)) {
            Ok(()) => Ok(DeleteOutcome::Deleted),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(DeleteOutcome::NotFound)
            }
            Err(error) => Err(io(&error)),
        }
    }
}

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

/// A field of `/proc/self/status` in MiB.
fn status_mib(field: &str) -> f64 {
    let text = std::fs::read_to_string("/proc/self/status").expect("procfs");
    let kib: f64 = text
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
        .expect("a field");
    kib / 1024.0
}

/// Forgets the peak, so `VmHWM` is the peak from now on.
fn reset_peak() {
    std::fs::write("/proc/self/clear_refs", "5").expect("clear_refs");
}

fn stored_bytes(backend: &MemoryBackend) -> usize {
    backend.files().values().map(Vec::len).sum()
}

fn entry(i: usize, large: bool) -> Change<'static> {
    if large {
        // 15 folders of 255 bytes (shared) and a last name of 250 bytes: about 4,075 bytes.
        let mut text = String::from("d");
        for _ in 0..15 {
            text.push('/');
            text.push_str(&"x".repeat(255));
        }
        let name = format!("{i:07}{}", "y".repeat(243));
        text.push('/');
        text.push_str(&name);
        Change::PutSymlink {
            path: path(&text),
            target: SymlinkTarget::try_new(&vec![b't'; 4000]).expect("a target"),
        }
    } else {
        Change::PutSymlink {
            path: path(&format!("d/s{i:07}")),
            target: SymlinkTarget::try_new(b"t").expect("a target"),
        }
    }
}

/// The latest root of the vault in `dir`.
fn latest_root(backend: &DiskBackend, vault: &TestVault) -> crypthix_core::root::OpenedRoot {
    let mut best: Option<StoreKey> = None;
    backend
        .list(StorePrefix::Roots, &mut |entry| {
            if let ListEntry::File { key, .. } = entry
                && best.is_none_or(|known| key > known)
            {
                best = Some(key);
            }
            ControlFlow::Continue(())
        })
        .expect("lists the roots");
    let key = best.expect("a root");
    let bytes = backend
        .get(&key, ByteRange::prefix(1 << 24), ReadMode::Uncached)
        .expect("reads the root");
    vault.open_root(&bytes, &LastAccepted::Nothing)
}

fn build(
    backend: &dyn Backend,
    vault: &TestVault,
    entries: usize,
    large: bool,
) -> crypthix_core::root::OpenedRoot {
    let mut root: Option<crypthix_core::root::OpenedRoot> = None;
    let mut built = 0;
    while built < entries {
        let to = (built + 100_000).min(entries);
        let changes: Vec<Change<'static>> = (built..to).map(|i| entry(i, large)).collect();
        let base = root.as_ref().map_or(Base::Empty, Base::After);
        let file = committed(
            vault
                .commit_to(backend, base, changes)
                .expect("a commit of the folder"),
        );
        let last = root.as_ref().map_or(LastAccepted::Nothing, |root| {
            LastAccepted::Root(root.accepted())
        });
        root = Some(vault.open_root(&file, &last));
        built = to;
    }
    root.expect("a root")
}

/// The vault with the cache sizes of the environment, for finding what the peak is made of:
/// `FOLDER_PACK_CACHE_MIB` for each of a commit's caches of packs, `FOLDER_NODE_CACHE_MIB` for
/// each cache of verified nodes (0 turns it off).
fn tuned(mut vault: TestVault) -> TestVault {
    let mib = |name: &str| {
        std::env::var(name)
            .ok()
            .map(|v| v.parse::<usize>().expect("a number") << 20)
    };
    if let Some(bytes) = mib("FOLDER_PACK_CACHE_MIB") {
        vault.limits.pack_cache_bytes = bytes;
    }
    if let Some(bytes) = mib("FOLDER_NODE_CACHE_MIB") {
        vault.limits.node_cache_bytes = bytes;
    }
    vault
}

fn the_change(mode: &str) -> Change<'static> {
    match mode {
        "remove" => Change::RemoveTree(path("d")),
        "rename" => Change::Rename {
            from: path("d"),
            to: path("e"),
        },
        _ => Change::MakeDirectory(path("m")),
    }
}

#[test]
#[ignore = "slow: builds a folder of up to 500,000 entries and changes it, in a release build"]
fn one_change_of_a_folder() {
    let entries: usize = env("FOLDER_ENTRIES", "65000").parse().expect("a number");
    let mode = env("FOLDER_MODE", "remove");
    let large = env("FOLDER_LARGE", "0") == "1";
    let phase = env("FOLDER_PHASE", "both");
    let vault = tuned(TestVault::new());
    if let Ok(dir) = std::env::var("FOLDER_DIR") {
        let backend = DiskBackend {
            dir: PathBuf::from(dir),
        };
        if phase == "build" {
            let started = Instant::now();
            build(&backend, &vault, entries, large);
            println!(
                "BUILT entries={entries} large={large} secs={:.0}",
                started.elapsed().as_secs_f64()
            );
            return;
        }
        let root = latest_root(&backend, &vault);
        let rss_before = status_mib("VmRSS");
        reset_peak();
        let started = Instant::now();
        let outcome = vault
            .commit_to(&backend, Base::After(&root), vec![the_change(&mode)])
            .expect("the commit works");
        let secs = started.elapsed().as_secs_f64();
        let _ = committed(outcome);
        let peak = status_mib("VmHWM");
        println!(
            "MEASURE backend=disk mode={mode} entries={entries} large={large} secs={secs:.2} \
             rss_before_mib={rss_before:.0} peak_mib={peak:.0} above_mib={:.0}",
            peak - rss_before
        );
        return;
    }
    let backend = MemoryBackend::new();
    let started = Instant::now();
    let root = build(&backend, &vault, entries, large);
    let build_secs = started.elapsed().as_secs_f64();
    let change = the_change(&mode);
    // Whatever the build left that can be returned is returned before the baseline is taken.
    let rss_before = status_mib("VmRSS");
    let stored_before = stored_bytes(&backend);
    reset_peak();
    let started = Instant::now();
    let outcome = vault
        .commit_to(&backend, Base::After(&root), vec![change])
        .expect("the commit works");
    let secs = started.elapsed().as_secs_f64();
    let _ = committed(outcome);
    let peak = status_mib("VmHWM");
    let added = (stored_bytes(&backend) - stored_before) as f64 / (1024.0 * 1024.0);
    println!(
        "MEASURE backend=memory mode={mode} entries={entries} large={large} secs={secs:.2} build_secs={build_secs:.0} \
         rss_before_mib={rss_before:.0} peak_mib={peak:.0} backend_added_mib={added:.0} \
         above_mib={:.0}",
        peak - rss_before - added
    );
}
