//! Resolving a caller from a pidfd and `/proc` (M-2, M-3, M-17, T-03, T-04, T-63).
//!
//! The order is what makes PID reuse harmless. A pidfd is taken first; the process's `/proc`
//! directory is opened second and checked against the pidfd (a pidfd that has not signalled is a
//! process that has not exited, so its PID has not been given to another and the directory is
//! its own); every read goes through that directory descriptor; the start time, the parent, the
//! executable's device and inode, where `exec` placed the image, the tracer, the user IDs, the
//! command line, the environment and the pidfd are checked again at the end, for the caller and
//! for each parent, so a new `exec` of the same file is seen too. One thing the
//! kernel cannot give: a PID that was already recycled before `pidfd_open` is the new process,
//! and the caller of this function, which took the PID from a request that was being served,
//! must have taken it while the caller waited (the FUSE request blocks its sender).

use std::fs::{File, Metadata};
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustix::event::{self, PollFd, PollFlags, Timespec};
use rustix::fs::{self, Mode, OFlags};
use rustix::process::{self, Pid, PidfdFlags};

use crypthix_crypto::hash::Hasher;
use crypthix_crypto::label::HashLabel;
use crypthix_hardening::bpf::exec_check::{ExecRecords, RecordVerdict};
pub use crypthix_hardening::proc_inspect::ProcFile;

mod revalidate;

use revalidate::LiveCache;

use crate::identity::{
    AgentEvidence, Ancestor, Ancestry, BinaryIntegrity, ExeHash, ExeStat, FileId, HardeningMode,
    HashCache, IdentityError, LaunchFlag, LaunchFlags, MAX_CGROUP_LEN, MAX_CMDLINE_LEN,
    MAX_ENVIRON_LEN, MAX_STAT_LEN, MAX_STATUS_LEN, NamespaceIds, Placement, ProcStat, ProcStatus,
    ProcessIdentity, ProgramId, env_markers, parse_cgroup, script_args,
};

/// The longest chain of parents followed.
pub const MAX_ANCESTORS: usize = 16;

/// The largest executable hashed, in bytes.
pub const MAX_EXE_BYTES: u64 = 1 << 30;

/// The most executable bytes one [`Resolver::resolve`] hashes from the files themselves, over
/// the caller and every ancestor, so a chain of large files that change between lookups cannot
/// make one request read gigabytes (T-63 residual). A parent that does not fit makes the chain
/// [`Ancestry::Unreadable`]; the caller that does not fit is [`IdentityError::Limit`].
pub const MAX_HASH_BYTES_PER_RESOLVE: u64 = MAX_EXE_BYTES;

/// Counts of what the resolver did, for tests and for `status`.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct ResolverStats {
    /// Executables hashed from their bytes.
    pub cold_hashes: u64,
    /// Hashes taken from the cache.
    pub cache_hits: u64,
    /// Callers answered from the cache of resolved callers after their descriptors were checked
    /// again.
    pub live_hits: u64,
}

/// Resolves callers. It holds the daemon's own namespaces and the cache of executable hashes.
#[derive(Debug)]
pub struct Resolver {
    cache: HashCache,
    homes: HomeCache,
    search: SearchCache,
    stats: ResolverStats,
    live: LiveCache,
    own: NamespaceIds,
    /// What the kernel's IMA does, read when the resolver is made.
    ima: crypthix_hardening::verity::Ima,
    /// What one resolution may hash, and what is left of it in the one that runs.
    allowance: u64,
    remaining: u64,
    /// Where the root helper's exec-time records are read (M-20), if there is a helper.
    records: Option<Records>,
    /// Who opens the files the ptrace check guards.
    opener: Opener,
}

/// The source of exec-time records, in a type that can be printed.
#[derive(Clone)]
struct Records(Arc<dyn ExecRecords + Send + Sync>);

impl std::fmt::Debug for Records {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Records")
    }
}

/// The home directories of users in `/etc/passwd`, read again when the file changes, so a lookup
/// reads the file only after a change and otherwise costs one `stat` (M-17).
#[derive(Debug, Default)]
struct HomeCache {
    stamp: Option<(u64, u64, i64, i64, i64, i64, u64)>,
    homes: std::collections::HashMap<u32, Option<Vec<u8>>>,
}

impl HomeCache {
    /// The most users kept before the cache starts again.
    const MAX_USERS: usize = 1024;

    fn home(&mut self, uid: u32) -> Option<Vec<u8>> {
        let stamp = std::fs::metadata("/etc/passwd").ok().map(|meta| {
            (
                meta.dev(),
                meta.ino(),
                meta.mtime(),
                meta.mtime_nsec(),
                meta.ctime(),
                meta.ctime_nsec(),
                meta.size(),
            )
        });
        if stamp.is_none() || stamp != self.stamp || self.homes.len() >= Self::MAX_USERS {
            self.homes.clear();
            self.stamp = stamp;
        }
        self.homes
            .entry(uid)
            .or_insert_with(|| crate::identity::passwd_home(uid))
            .clone()
    }
}

/// What was found about the folders of search paths, kept for two seconds: the folders that
/// matter are root's, which only root changes, and a user-writable folder stays one until root
/// acts, so a stale answer can only be too strict for a moment. One resolution would
/// otherwise cost a dozen `stat` calls for each folder and its parents.
#[derive(Debug, Default)]
struct SearchCache {
    seen: std::collections::HashMap<Vec<u8>, (std::time::Instant, bool)>,
}

impl SearchCache {
    /// The most folders kept before the cache starts again.
    const MAX_DIRS: usize = 256;
    const LIFETIME: Duration = Duration::from_secs(2);

    fn protected(&mut self, dir: &[u8]) -> bool {
        let now = std::time::Instant::now();
        if let Some((at, answer)) = self.seen.get(dir)
            && now.duration_since(*at) < Self::LIFETIME
        {
            return *answer;
        }
        if self.seen.len() >= Self::MAX_DIRS {
            self.seen.clear();
        }
        let answer = crate::rules::search_dir_is_protected(dir);
        self.seen.insert(dir.to_vec(), (now, answer));
        answer
    }
}

/// Opens the `/proc` files of a process that the kernel guards with the ptrace check
/// ([`ProcFile`]): the program file, the environment, the namespaces and the input's place.
///
/// The resolver reads everything else through the process's directory itself. A process that
/// Landlock confines cannot pass the check for another process's files, whatever its
/// capabilities, so the daemon's decider has the descriptors opened by the inspector
/// ([`crypthix_hardening::proc_inspect`]) and every other caller opens them itself
/// ([`DirectOpener`]). Whoever opens, the resolver checks the process is still running after the
/// open, so a PID that was reused in between is never read as the process.
pub trait ProcOpener: Send + Sync {
    /// Opens `file` of the process `pid`, whose `/proc` directory is `dir`.
    ///
    /// # Errors
    ///
    /// The error the open gave, `ENOENT` for a process that is gone.
    fn open(&self, dir: BorrowedFd<'_>, pid: u32, file: ProcFile) -> std::io::Result<OwnedFd>;
}

/// Opens the file through the process's directory, as the calling process.
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectOpener;

impl ProcOpener for DirectOpener {
    fn open(&self, dir: BorrowedFd<'_>, _pid: u32, file: ProcFile) -> std::io::Result<OwnedFd> {
        Ok(fs::openat(dir, file.name(), file.flags(), Mode::empty())?)
    }
}

/// The opener a resolver and the processes it holds share, in a type that can be printed.
#[derive(Clone)]
struct Opener(Arc<dyn ProcOpener>);

impl std::fmt::Debug for Opener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Opener")
    }
}

/// A process held by its pidfd, with its `/proc` directory opened after it.
struct Target {
    pid: u32,
    pidfd: OwnedFd,
    dir: OwnedFd,
    opener: Opener,
}

/// What was read of a process the first time, and is read again at the end.
struct Held {
    target: Target,
    stat: ProcStat,
    status: ProcStatus,
    exe: FileId,
    exe_stat: ExeStat,
    program: ProgramId,
    cgroup_raw: Option<Vec<u8>>,
    namespaces: Option<NamespaceIds>,
    environ: Option<Vec<u8>>,
    cmdline: Option<Vec<u8>>,
}

/// What one process shows, read alike for the caller and for each parent.
struct Inspected {
    held: Held,
    program: ProgramId,
    exe_path: Vec<u8>,
    exe_protected: bool,
    integrity: BinaryIntegrity,
    launch: LaunchFlags,
    placement: Placement,
    evidence: AgentEvidence,
    cached: bool,
    exec_record: RecordVerdict,
}

impl Target {
    fn open(pid: u32, opener: &Opener) -> Result<Self, IdentityError> {
        let raw = i32::try_from(pid).map_err(|_| IdentityError::NoSuchProcess)?;
        let process = Pid::from_raw(raw).ok_or(IdentityError::NoSuchProcess)?;
        let pidfd = process::pidfd_open(process, PidfdFlags::empty()).map_err(no_such_process)?;
        let dir = fs::open(
            format!("/proc/{pid}"),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(no_such_process)?;
        let target = Self {
            pid,
            pidfd,
            dir,
            opener: opener.clone(),
        };
        // The directory was opened after the pidfd: if the process has not exited, nothing else
        // can have been given its PID, so the directory is this process's.
        target.ensure_running()?;
        Ok(target)
    }

    fn ensure_running(&self) -> Result<(), IdentityError> {
        let mut fds = [PollFd::new(&self.pidfd, PollFlags::IN)];
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let ready = event::poll(&mut fds, Some(&zero)).map_err(|e| io_error(e.raw_os_error()))?;
        if ready == 0 {
            Ok(())
        } else {
            Err(IdentityError::Exited)
        }
    }

    /// Reads `name` in the process's directory, at most `max` bytes. A longer file is a
    /// [`IdentityError::Limit`].
    fn read(&self, name: &str, max: usize) -> Result<Vec<u8>, IdentityError> {
        read_at(&self.dir, name, max)
    }

    fn stat(&self) -> Result<ProcStat, IdentityError> {
        ProcStat::parse(&self.read("stat", MAX_STAT_LEN)?)
    }

    /// Opens `file` of the process through the opener, and fails unless the process is still
    /// running afterwards: the pidfd has not signalled, so the PID was not given to another and
    /// whoever opened by PID opened this process's file.
    fn open_file(&self, file: ProcFile) -> Result<OwnedFd, IdentityError> {
        let fd = self
            .opener
            .0
            .open(self.dir.as_fd(), self.pid, file)
            .map_err(|e| match e.raw_os_error() {
                Some(3 | 2) => IdentityError::NoSuchProcess,
                Some(other) => io_error(other),
                None => IdentityError::Denied,
            });
        self.ensure_running()?;
        fd
    }

    /// Reads `file` of the process, at most `max` bytes. A longer file is a
    /// [`IdentityError::Limit`].
    fn read_file(&self, file: ProcFile, max: usize) -> Result<Vec<u8>, IdentityError> {
        let mut bytes = Vec::new();
        File::from(self.open_file(file)?)
            .take(max as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > max {
            return Err(IdentityError::Limit);
        }
        Ok(bytes)
    }

    /// The program file as a place only (`O_PATH`): it can be measured and its link read, and no
    /// `open` of its file system has run, which a file system that a user serves can hold for as
    /// long as it likes. [`readable`] gives the file to read from it.
    fn open_exe(&self) -> Result<File, IdentityError> {
        self.open_file(ProcFile::Exe).map(File::from)
    }

    fn exe_file_id(&self) -> Result<FileId, IdentityError> {
        Ok(file_id(&self.open_exe()?.metadata()?))
    }

    /// The device and inode of a namespace, from the descriptor of its file.
    fn namespace(&self, file: ProcFile) -> Option<FileId> {
        let stat = fs::fstat(self.open_file(file).ok()?).ok()?;
        Some(FileId {
            dev: stat.st_dev,
            ino: stat.st_ino,
        })
    }

    fn namespaces(&self) -> Option<NamespaceIds> {
        Some(NamespaceIds {
            mnt: self.namespace(ProcFile::NsMnt)?,
            pid: self.namespace(ProcFile::NsPid)?,
            user: self.namespace(ProcFile::NsUser)?,
        })
    }

    /// Whether the process's standard input is a terminal: the link of its place, read from the
    /// descriptor that stands for it. An input that cannot be read is not a terminal.
    fn input_is_terminal(&self) -> bool {
        self.open_file(ProcFile::Fd0)
            .and_then(|fd| path_of(fd.as_fd()))
            .is_ok_and(|link| link.starts_with(b"/dev/pts/") || link.starts_with(b"/dev/tty"))
    }
}

/// The file a place (`O_PATH`) stands for, opened for reading by this process, through the link of
/// its own descriptor. The open runs on this thread: where the file's file system stalls, only the
/// request that asked for it waits. It is the same file, or an error.
fn readable(place: &File) -> Result<File, IdentityError> {
    let file = File::from(
        fs::open(
            format!("/proc/self/fd/{}", place.as_raw_fd()),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| io_error(e.raw_os_error()))?,
    );
    if file_id(&file.metadata()?) == file_id(&place.metadata()?) {
        Ok(file)
    } else {
        Err(IdentityError::Changed)
    }
}

/// The namespaces of the running process, read by itself.
///
/// # Errors
///
/// [`IdentityError`] when they cannot be read.
pub fn own_namespaces() -> Result<NamespaceIds, IdentityError> {
    Target::open(std::process::id(), &Opener(Arc::new(DirectOpener)))?
        .namespaces()
        .ok_or(IdentityError::Denied)
}

/// Where the open file `fd` is, as `/proc/self/fd/N` says: the link the process's own `exe` or
/// `fd/0` would give, read through a descriptor of this process, which needs no ptrace check.
fn path_of(fd: BorrowedFd<'_>) -> Result<Vec<u8>, IdentityError> {
    fs::readlink(format!("/proc/self/fd/{}", fd.as_raw_fd()), Vec::new())
        .map(std::ffi::CString::into_bytes)
        .map_err(|e| io_error(e.raw_os_error()))
}

/// Reads `name` in the directory `dir`, at most `max` bytes.
fn read_at(dir: &OwnedFd, name: &str, max: usize) -> Result<Vec<u8>, IdentityError> {
    // A task that ended between the directory's open and this one has no files left.
    let fd = fs::openat(dir, name, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
        .map_err(no_such_process)?;
    let mut bytes = Vec::new();
    File::from(fd)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(IdentityError::Limit);
    }
    Ok(bytes)
}

/// The thread group of the task `id` (M-2, T-03): the FUSE request carries the TID of the
/// calling thread, which is not a PID for any thread but the leader and cannot be given to
/// `pidfd_open`. For a task that is not its group's leader, the task's `/proc` directory is held
/// open and returned; reading it again at the end proves the thread is still alive and still in
/// that group, since a descriptor of a task never turns into another task's.
fn thread_group(id: u32) -> Result<(u32, Option<OwnedFd>), IdentityError> {
    let dir = fs::open(
        format!("/proc/{id}"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(no_such_process)?;
    let status = ProcStatus::parse(&read_at(&dir, "status", MAX_STATUS_LEN)?)?;
    Ok((status.tgid, (status.tgid != id).then_some(dir)))
}

/// Fails unless the thread whose directory is `dir` still belongs to the group `tgid`.
fn ensure_thread_in(dir: &OwnedFd, tgid: u32) -> Result<(), IdentityError> {
    let status = ProcStatus::parse(&read_at(dir, "status", MAX_STATUS_LEN)?)?;
    if status.tgid == tgid {
        Ok(())
    } else {
        Err(IdentityError::Changed)
    }
}

fn no_such_process(error: rustix::io::Errno) -> IdentityError {
    match error.raw_os_error() {
        3 | 2 => IdentityError::NoSuchProcess,
        other => io_error(other),
    }
}

fn io_error(errno: i32) -> IdentityError {
    IdentityError::from(std::io::Error::from_raw_os_error(errno))
}

fn file_id(meta: &Metadata) -> FileId {
    FileId {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

fn stat_of(file: &File) -> Result<ExeStat, IdentityError> {
    let meta = file.metadata()?;
    let nanos = |secs: i64, nsec: i64| i128::from(secs) * 1_000_000_000 + i128::from(nsec);
    Ok(ExeStat {
        file: file_id(&meta),
        size: meta.size(),
        mtime_nanos: nanos(meta.mtime(), meta.mtime_nsec()),
        ctime_nanos: nanos(meta.ctime(), meta.ctime_nsec()),
    })
}

/// What to do after `collected` ancestors, when the last one has the parent `ppid`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Hop {
    /// The chain ends: no parent.
    Done,
    /// The chain is as long as it may be and has more.
    Cut,
    /// Hold the parent too.
    Follow,
}

fn next_hop(collected: usize, ppid: u32) -> Hop {
    if ppid == 0 {
        Hop::Done
    } else if collected >= MAX_ANCESTORS {
        Hop::Cut
    } else {
        Hop::Follow
    }
}

/// File system types (`statfs` magic numbers) whose files the kernel keeps itself, so their
/// owner, mode and bytes are what runs: ext2 to ext4, XFS, Btrfs, tmpfs, ramfs, F2FS, squashfs,
/// EROFS, ZFS and bcachefs. Any other type (FUSE, NFS, CIFS and SMB, 9P, Ceph, AFS and any not
/// known) is served by a process or a host that can show the daemon something else. Overlayfs is
/// not trusted either: `fstatfs` names the overlay, not the layer the bytes come from, and that
/// layer can be any of these, also in an overlay a user namespace mounted.
const TRUSTED_FILE_SYSTEMS: [u64; 10] = [
    0xEF53,
    0x5846_5342,
    0x9123_683E,
    0x0102_1994,
    0x8584_58F6,
    0xF2F5_2010,
    0x7371_7368,
    0xE0F5_E1E2,
    0x2FC1_2FC1,
    0xCA45_1A4E,
];

fn is_trusted_file_system(magic: u64) -> bool {
    TRUSTED_FILE_SYSTEMS.contains(&magic)
}

/// Whether `file` lives on a file system of [`TRUSTED_FILE_SYSTEMS`]; a failed `fstatfs` is not.
fn on_trusted_file_system(file: &File) -> bool {
    fs::fstatfs(file).is_ok_and(|stat| {
        // shortcut: a 32-bit target with a signed f_type sees high magics as negative and so
        // untrusted (fails closed); widen with a mask if such a target is supported.
        u64::try_from(stat.f_type).is_ok_and(is_trusted_file_system)
    })
}

fn ensure_same_start(first: u64, second: u64) -> Result<(), IdentityError> {
    if first == second {
        Ok(())
    } else {
        Err(IdentityError::StartTimeChanged)
    }
}

#[cfg(test)]
mod hook {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
    }

    pub(super) fn set(hook: Box<dyn FnMut()>) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(hook));
    }

    pub(super) fn clear() {
        HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    /// Runs the test's hook between the reads and the final checks.
    pub(super) fn run() {
        if let Some(mut hook) = HOOK.with(|slot| slot.borrow_mut().take()) {
            hook();
        }
    }
}

/// The hash of the executable `file`, as a rule pins it (`hash:` and its 64 hex digits): `H(File,
/// bytes)`. It fails with [`IdentityError::Changed`] if the file changes while it is read and
/// with [`IdentityError::Limit`] over [`MAX_EXE_BYTES`].
///
/// # Errors
///
/// As above, or the error of a failed read.
pub fn hash_executable(file: File) -> Result<ExeHash, IdentityError> {
    let before = stat_of(&file)?;
    hash_file(file, &before)
}

/// Hashes the executable `file`, which was seen with `before`: the bytes read must be as many
/// as `before` says and the file must still show the same size and times afterwards, or it
/// changed while it was read ([`IdentityError::Changed`]). The result is `H(File, bytes)`.
fn hash_file(mut file: File, before: &ExeStat) -> Result<ExeHash, IdentityError> {
    if before.size > MAX_EXE_BYTES {
        return Err(IdentityError::Limit);
    }
    let mut hasher = Hasher::new(HashLabel::File);
    let mut buffer = vec![0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > before.size {
            return Err(IdentityError::Changed);
        }
        hasher.update(&buffer[..read]);
    }
    if total != before.size || stat_of(&file)? != *before {
        return Err(IdentityError::Changed);
    }
    Ok(ExeHash::from_hash(&hasher.finalize()))
}

impl Resolver {
    /// A resolver for the running process.
    ///
    /// # Errors
    ///
    /// [`IdentityError`] when the daemon's own namespaces cannot be read.
    pub fn new() -> Result<Self, IdentityError> {
        Ok(Self::with_opener(Arc::new(DirectOpener), own_namespaces()?))
    }

    /// A resolver for the running process that has the files the ptrace check guards opened by
    /// `opener` (the daemon's decider, which Landlock confines), and `own` as this process's
    /// namespaces, read before the confinement by [`own_namespaces`]: a confined process cannot
    /// open its own namespace files either.
    #[must_use]
    pub fn with_opener(opener: Arc<dyn ProcOpener>, own: NamespaceIds) -> Self {
        let opener = Opener(opener);
        Self {
            cache: HashCache::new(),
            homes: HomeCache::default(),
            search: SearchCache::default(),
            stats: ResolverStats::default(),
            live: LiveCache::default(),
            own,
            ima: crypthix_hardening::verity::system_ima(),
            allowance: MAX_HASH_BYTES_PER_RESOLVE,
            remaining: MAX_HASH_BYTES_PER_RESOLVE,
            records: None,
            opener,
        }
    }

    /// Reads the root helper's exec-time record of each caller from `source` (M-20): an identity
    /// is [`HardeningMode::Full`] only when the record of the process, made after it started,
    /// names the file its pinned executable is. A source that cannot be asked, a missing record,
    /// a stale one and one for another file all leave the identity `Degraded`.
    #[must_use]
    pub fn with_exec_records(mut self, source: Arc<dyn ExecRecords + Send + Sync>) -> Self {
        self.records = Some(Records(source));
        self
    }

    /// What the resolver has done so far.
    #[must_use]
    pub const fn stats(&self) -> ResolverStats {
        self.stats
    }

    /// As [`resolve`](Self::resolve), answered from the cache of resolved callers when the
    /// caller and every parent are as they were when they were resolved: each is checked again
    /// through the pidfd and `/proc` descriptors held since then (still running, same start
    /// time, parent, image layout, executable file, users, tracer and control group, and for
    /// the caller its namespaces), and an entry is kept for a bounded time. A caller that
    /// changed in any way is resolved afresh. Only a complete, fully readable chain is kept.
    ///
    /// # Errors
    ///
    /// As [`resolve`](Self::resolve).
    pub fn resolve_shared(&mut self, id: u32) -> Result<Arc<ProcessIdentity>, IdentityError> {
        if let Some(identity) = self.live.hit(id) {
            self.stats.live_hits += 1;
            return Ok(identity);
        }
        let (identity, held, thread) = self.resolve_holding(id)?;
        let identity = Arc::new(identity);
        self.live.insert(id, &identity, held, thread);
        Ok(identity)
    }

    /// Forgets every cached caller: the policy, an approval, a scope or the vault's lock state
    /// changed.
    pub fn invalidate(&mut self) {
        self.live.clear();
    }

    /// Sets the bounds of the cache of resolved callers: the processes it holds descriptors
    /// for and how old an entry may be.
    #[must_use]
    pub fn with_live_limits(mut self, max_procs: usize, max_age: Duration) -> Self {
        self.live = LiveCache::with_limits(max_procs, max_age);
        self
    }

    /// Sets the most resolved callers the cache holds, by request ID (default 1,024): each
    /// thread that makes a request is one, and holds its `/proc` directory open.
    #[must_use]
    pub fn with_live_entries(mut self, max_entries: usize) -> Self {
        self.live.set_max_entries(max_entries);
        self
    }

    /// How many resolved callers the cache holds.
    #[must_use]
    pub fn live_entries(&self) -> usize {
        self.live.entries()
    }

    /// Sets how often a cached process is read in full, a parent included (default 250 ms).
    #[must_use]
    pub fn with_full_recheck(mut self, every: Duration) -> Self {
        self.live.set_full_recheck(every);
        self
    }

    /// How many processes the cache of resolved callers holds descriptors for.
    #[must_use]
    pub fn live_procs(&self) -> usize {
        self.live.procs()
    }

    /// The hardening mode for the verdict on an identity's exec-time record: `Full` only for a
    /// verified one (M-13, M-20).
    #[must_use]
    pub const fn mode_of(verdict: &RecordVerdict) -> HardeningMode {
        match verdict {
            RecordVerdict::Verified { .. } => HardeningMode::Full,
            _ => HardeningMode::Degraded,
        }
    }

    /// The verdict of the helper's record for the process `tgid` that started at `start_ticks`
    /// and runs the file `meta` describes, read through the pinned descriptor and never by path.
    fn judge_record(&self, tgid: u32, start_ticks: u64, meta: &Metadata) -> RecordVerdict {
        let Some(Records(source)) = &self.records else {
            return RecordVerdict::Missing;
        };
        // A helper that cannot be asked gives no record: the identity stays degraded, is told as
        // unavailable and not as missing, and the daemon keeps serving.
        let Ok(record) = source.record(tgid, start_ticks) else {
            return RecordVerdict::Unavailable;
        };
        crypthix_hardening::bpf::exec_check::judge(record, start_ticks, meta.dev(), meta.ino())
    }

    /// Resolves the caller `id`, a PID or the TID of any thread (the FUSE request carries the
    /// calling thread's, M-2, T-03): its program (device, inode and content hash of the file it
    /// runs), user, cgroup, launch environment, namespaces and parents. Every read goes through
    /// the pidfd's process; a process that exits, execs or is replaced by another with the same
    /// PID while it is read is an error, never a half answer.
    ///
    /// # Errors
    ///
    /// Any [`IdentityError`]; the caller must refuse the request.
    pub fn resolve(&mut self, id: u32) -> Result<ProcessIdentity, IdentityError> {
        self.resolve_holding(id).map(|(identity, _, _)| identity)
    }

    /// Resolves `id` and returns what was held for the final check, for the cache.
    fn resolve_holding(
        &mut self,
        id: u32,
    ) -> Result<(ProcessIdentity, Vec<Held>, Option<OwnedFd>), IdentityError> {
        self.remaining = self.allowance;
        let (pid, thread) = thread_group(id)?;
        let target = Target::open(pid, &self.opener)?;
        let watcher = target
            .pidfd
            .try_clone()
            .map_err(|_| IdentityError::Denied)?;
        self.resolve_held(pid, thread, target).map_err(|error| {
            // A read that failed because the process was gone says so, whatever the kernel's
            // error for the missing file was.
            let mut fds = [PollFd::new(&watcher, PollFlags::IN)];
            let zero = Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            match event::poll(&mut fds, Some(&zero)) {
                Ok(1..) => IdentityError::Exited,
                _ => error,
            }
        })
    }

    fn resolve_held(
        &mut self,
        pid: u32,
        thread: Option<OwnedFd>,
        target: Target,
    ) -> Result<(ProcessIdentity, Vec<Held>, Option<OwnedFd>), IdentityError> {
        let inspected = self.inspect(target, true)?;
        if inspected.cached {
            self.stats.cache_hits += 1;
        } else {
            self.stats.cold_hashes += 1;
        }
        // The caller's own cgroup must be readable: a request of a process that cannot be placed
        // is refused (a parent's unreadable cgroup is recorded and read as unknown instead).
        if inspected.evidence.cgroup_unreadable {
            return Err(IdentityError::Malformed);
        }
        let Inspected {
            held: first,
            program,
            exe_path,
            exe_protected,
            integrity,
            mut launch,
            placement,
            evidence,
            exec_record,
            ..
        } = inspected;
        let (stat, uids) = (first.stat, first.status.uids);
        let mut held = vec![first];
        let (ancestors, mut ancestry) = self.walk_ancestors(&mut held)?;
        // An ancestor whose environment or command line could not be read may carry what steers
        // the caller (a loader variable, an agent's marker): it is unknown, as an ancestor that
        // could not be held is, and the caller's launch is untrusted as when its own cannot be
        // read. No ancestor is let off: a process that exited is already an unreadable chain and
        // a kernel thread's empty environment reads without error.
        if ancestors
            .iter()
            .any(|a| a.launch.contains(LaunchFlag::EnvironmentUnreadable))
        {
            launch.insert(LaunchFlag::EnvironmentUnreadable);
            if ancestry == Ancestry::Complete {
                ancestry = Ancestry::Unreadable;
            }
        }

        #[cfg(test)]
        hook::run();

        if let Some(thread) = &thread {
            ensure_thread_in(thread, pid)?;
        }
        for link in &held {
            Self::recheck(link)?;
        }
        let identity = ProcessIdentity {
            pid,
            start_ticks: stat.start_ticks,
            program,
            exe_path,
            exe_protected,
            integrity,
            uids,
            cgroup: evidence.cgroup.clone(),
            ancestors,
            ancestry,
            launch,
            has_tty: stat.tty_nr != 0,
            placement,
            mode: Self::mode_of(&exec_record),
            exec_record,
            evidence,
        };
        Ok((identity, held, thread))
    }

    /// Reads what identifies the process `target` and how it was launched (M-3, M-17): its
    /// program, the launch flags, its namespaces, and what the final check compares.
    ///
    /// The helper is asked for the exec-time record of the caller only (`caller`): nothing reads an
    /// ancestor's, and a question for each of up to 16 parents would be a round trip each.
    fn inspect(&mut self, target: Target, caller: bool) -> Result<Inspected, IdentityError> {
        let stat = target.stat()?;
        let status = ProcStatus::parse(&target.read("status", MAX_STATUS_LEN)?)?;
        if stat.state == b'Z' || stat.state == b'X' {
            return Err(IdentityError::Exited);
        }
        let exe_file = target.open_exe()?;
        let exe_meta = exe_file.metadata()?;
        let exe_id = file_id(&exe_meta);
        let trusted_fs = on_trusted_file_system(&exe_file);
        // The link of the descriptor just opened: the file the kernel runs, not a path read
        // again that an `exec` could have changed.
        let exe_path = path_of(exe_file.as_fd())?;
        let exe_stat = stat_of(&exe_file)?;
        // Through the descriptor the hash is read from, and only where the kernel keeps the file
        // system itself: a FUSE or network file system answers any `ioctl` (O5, R-34 (12)).
        let integrity = if trusted_fs {
            BinaryIntegrity::read(readable(&exe_file)?.as_fd(), &self.ima)
        } else {
            BinaryIntegrity::NONE
        };
        // The same process instance, with the same file and the same image, was hashed when it
        // was first held: its image cannot change while it runs, so it is not hashed again
        // whatever file system it lives on (the file-system rule below is for another file).
        let (hash, cached) = match self.live.known_hash(target.pid, &stat, &exe_stat) {
            Some(hash) => (hash, true),
            None => self.exe_hash(&exe_file, exe_stat, trusted_fs)?,
        };

        let mut launch = LaunchFlags::none();
        launch.add_exe_path(&exe_path);
        launch.add_tracer(status.tracer_pid);
        if !trusted_fs {
            launch.insert(LaunchFlag::UntrustedFileSystem);
        }
        let uid = status.uids[0];
        let environ = target.read_file(ProcFile::Environ, MAX_ENVIRON_LEN).ok();
        match &environ {
            Some(environ) => {
                launch.add_environ(environ, uid, || self.homes.home(uid));
                launch.add_search_path(environ, |dir| self.search.protected(dir));
            }
            None => launch.insert(LaunchFlag::EnvironmentUnreadable),
        }
        let cmdline = target.read("cmdline", MAX_CMDLINE_LEN).ok();
        match &cmdline {
            Some(cmdline) => {
                launch.add_cmdline(&exe_path, cmdline, || target.input_is_terminal());
            }
            None => launch.insert(LaunchFlag::EnvironmentUnreadable),
        }
        let cgroup_raw = target.read("cgroup", MAX_CGROUP_LEN).ok();
        let (cgroup, cgroup_unreadable) = match cgroup_raw.as_deref().map(parse_cgroup) {
            Some(Ok(cgroup)) => (cgroup, false),
            _ => (None, true),
        };
        let cgroup_scopes = cgroup.as_deref().map_or_else(Vec::new, |path| {
            crate::agent::launcher_scopes(path, crate::agent::cgroup_dir_id)
        });
        let evidence = AgentEvidence {
            cgroup,
            cgroup_unreadable,
            script_args: cmdline
                .as_deref()
                .map_or_else(Vec::new, |line| script_args(&exe_path, line)),
            cmdline_unreadable: cmdline.is_none(),
            markers: environ.as_deref().map_or_else(Vec::new, env_markers),
            scopes: cgroup_scopes,
            registered: false,
        };
        let namespaces = target.namespaces();
        let placement = Placement::of(&self.own, namespaces.as_ref(), status.nspid_depth);
        let mode_bits = exe_meta.mode();
        let exec_record = if caller {
            self.judge_record(target.pid, stat.start_ticks, &exe_meta)
        } else {
            RecordVerdict::Missing
        };
        let program = ProgramId { file: exe_id, hash };
        Ok(Inspected {
            held: Held {
                target,
                stat,
                status,
                exe: exe_id,
                exe_stat,
                program,
                cgroup_raw,
                namespaces,
                environ,
                cmdline,
            },
            program,
            exe_path,
            exe_protected: trusted_fs && exe_meta.uid() == 0 && mode_bits & 0o022 == 0,
            integrity,
            launch,
            placement,
            evidence,
            cached,
            exec_record,
        })
    }

    /// The hash of the executable `file`, from the cache when the file is as it was and lives
    /// on a file system the kernel keeps (`trusted_fs`); any other is hashed each time and never
    /// cached.
    fn exe_hash(
        &mut self,
        place: &File,
        stat: ExeStat,
        trusted_fs: bool,
    ) -> Result<(ExeHash, bool), IdentityError> {
        if trusted_fs && let Some(hash) = self.cache.get(&stat) {
            return Ok((hash, true));
        }
        if stat.size > self.remaining {
            return Err(IdentityError::Limit);
        }
        let hash = hash_file(readable(place)?, &stat)?;
        self.remaining -= stat.size;
        if !trusted_fs {
            return Ok((hash, false));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        self.cache
            .insert(stat, hash, i128::try_from(now).unwrap_or(i128::MAX));
        Ok((hash, false))
    }

    /// Follows the parents of `held[0]`, each through its own pidfd, and keeps them held for the
    /// final check.
    fn walk_ancestors(
        &mut self,
        held: &mut Vec<Held>,
    ) -> Result<(Vec<Ancestor>, Ancestry), IdentityError> {
        let mut ancestors = Vec::new();
        loop {
            let ppid = match held.last() {
                Some(last) => last.stat.ppid,
                None => return Err(IdentityError::Malformed),
            };
            match next_hop(ancestors.len(), ppid) {
                Hop::Done => return Ok((ancestors, Ancestry::Complete)),
                Hop::Cut => return Ok((ancestors, Ancestry::TooDeep)),
                Hop::Follow => {}
            }
            let Ok(link) =
                Target::open(ppid, &self.opener).and_then(|target| self.inspect(target, false))
            else {
                return Ok((ancestors, Ancestry::Unreadable));
            };
            ancestors.push(Ancestor {
                pid: ppid,
                start_ticks: link.held.stat.start_ticks,
                program: link.program,
                exe_path: link.exe_path,
                launch: link.launch,
                placement: link.placement,
                evidence: link.evidence,
            });
            let top = ppid == 1;
            held.push(link.held);
            if top {
                return Ok((ancestors, Ancestry::Complete));
            }
        }
    }

    /// The final checks of one held process: still running, same start time, same parent, same
    /// image (a new `exec`, of the same file too, places it anew), same executable file, same
    /// tracer and user IDs, same command line and environment. Any difference is a changed
    /// process.
    fn recheck(link: &Held) -> Result<(), IdentityError> {
        link.target.ensure_running()?;
        let again = link.target.stat()?;
        ensure_same_start(link.stat.start_ticks, again.start_ticks)?;
        let status = ProcStatus::parse(&link.target.read("status", MAX_STATUS_LEN)?)?;
        let same = again.ppid == link.stat.ppid
            && again.exec_layout == link.stat.exec_layout
            && link.target.exe_file_id()? == link.exe
            && status.tracer_pid == link.status.tracer_pid
            && status.uids == link.status.uids
            && link
                .target
                .read_file(ProcFile::Environ, MAX_ENVIRON_LEN)
                .ok()
                == link.environ
            && link.target.read("cmdline", MAX_CMDLINE_LEN).ok() == link.cmdline;
        if same {
            Ok(())
        } else {
            Err(IdentityError::Changed)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};

    use crypthix_crypto::hash;
    use crypthix_crypto::label::HashLabel;

    use super::*;
    use crate::identity::{Ancestry, FileId, HardeningMode, LaunchFlag, Placement};
    use crypthix_hardening::bpf::exec_check::{ExecRecords, NS_PER_TICK, RecordVerdict};
    use crypthix_hardening::bpf::layout::{ExecRecord, kernel_dev};

    fn direct() -> Opener {
        Opener(Arc::new(DirectOpener))
    }

    struct Reaped(Child);
    impl Drop for Reaped {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A command without the loader variable cargo sets for tests, which would be flagged.
    fn command(program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut command = Command::new(program);
        // Null streams, so a grandchild that outlives its parent cannot hold the test harness's pipes.
        // A known environment, so the runner's own variables do not flag the launch.
        command
            .env_clear()
            .env("PATH", "/usr/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }

    /// Only one test forks at a time: a child forked while another thread has a file open for
    /// writing holds that descriptor until its own `exec`, and executing the file then fails
    /// with ETXTBSY.
    static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        SPAWN
            .lock()
            .expect("no test panics while it holds the spawn lock")
    }

    /// Starts `command` and waits until its process has become the new program: `spawn` can
    /// return while the kernel is still in the middle of `exec`, when `/proc/<pid>/exe` still
    /// names the old image, which a resolution rightly refuses as a changed program.
    fn start_locked(command: &mut Command, _guard: &std::sync::MutexGuard<'static, ()>) -> Reaped {
        let child = command.spawn().expect("starts");
        let own = std::fs::read_link("/proc/self/exe").expect("own exe");
        for _ in 0..2000 {
            let link = std::fs::read_link(format!("/proc/{}/exe", child.id())).ok();
            if link.is_some_and(|link| link != own) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        settle(child.id());
        Reaped(child)
    }

    /// Waits until the process `pid` has finished its `exec`: the kernel names the new
    /// executable before it sets the command line and the image layout, which the final check
    /// compares, so a process seen in that window would be refused as changed.
    fn settle(pid: u32) {
        let read = || {
            let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
            let layout = ProcStat::parse(&stat).ok()?.exec_layout;
            let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
            (layout.iter().all(|field| *field != 0) && !cmdline.is_empty())
                .then_some((layout, cmdline))
        };
        let mut last = None;
        for _ in 0..2000 {
            let now = read();
            if now.is_some() && now == last {
                return;
            }
            last = now;
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    fn start(command: &mut Command) -> Reaped {
        let guard = lock();
        start_locked(command, &guard)
    }

    fn sleeper() -> Reaped {
        start(command("sleep").arg("30"))
    }

    fn sleep_path() -> std::path::PathBuf {
        let output = Command::new("which").arg("sleep").output().expect("which");
        let text = String::from_utf8(output.stdout).expect("utf8");
        std::fs::canonicalize(text.trim()).expect("sleep exists")
    }

    fn independent_hash(path: &std::path::Path) -> ExeHash {
        let bytes = std::fs::read(path).expect("reads the binary");
        ExeHash::from_hash(&hash::hash(HashLabel::File, &bytes))
    }

    /// A source of records that answers with one chosen reply and counts its questions.
    struct Source {
        reply: Result<Option<ExecRecord>, String>,
        asked: std::sync::Mutex<Vec<(u32, u64)>>,
    }

    impl ExecRecords for Source {
        fn record(&self, tgid: u32, start_ticks: u64) -> Result<Option<ExecRecord>, String> {
            self.asked.lock().expect("lock").push((tgid, start_ticks));
            self.reply.clone()
        }
    }

    /// The record the helper would hold for `identity`'s process: its file, `after` ticks past
    /// its start.
    fn record_for(identity: &ProcessIdentity, after: i64) -> ExecRecord {
        let at = identity
            .start_ticks
            .checked_add_signed(after)
            .expect("in range");
        ExecRecord {
            dev: kernel_dev(identity.program.file.dev).expect("a device the kernel's numbers hold"),
            kind: 1,
            ino: identity.program.file.ino,
            cgroup: 1,
            uid: 0,
            at_ns: at * NS_PER_TICK,
        }
    }

    fn mode_with(
        child: u32,
        reply: impl FnOnce(&ProcessIdentity) -> Result<Option<ExecRecord>, String>,
    ) -> (ProcessIdentity, Vec<(u32, u64)>) {
        let plain = Resolver::new()
            .expect("resolver")
            .resolve(child)
            .expect("resolves");
        let source = std::sync::Arc::new(Source {
            reply: reply(&plain),
            asked: std::sync::Mutex::new(Vec::new()),
        });
        let mut resolver = Resolver::new()
            .expect("resolver")
            .with_exec_records(source.clone());
        let identity = resolver.resolve(child).expect("resolves");
        let asked = source.asked.lock().expect("lock").clone();
        (identity, asked)
    }

    #[test]
    fn a_record_of_this_file_made_after_the_start_makes_the_identity_full() {
        let child = sleeper();
        let (identity, asked) = mode_with(child.0.id(), |p| Ok(Some(record_for(p, 1))));
        assert_eq!(identity.mode, HardeningMode::Full);
        assert_eq!(identity.exec_record, RecordVerdict::Verified { kind: 1 });
        assert!(
            asked.contains(&(child.0.id(), identity.start_ticks)),
            "{asked:?}"
        );
        assert_eq!(
            asked.len(),
            1,
            "the caller only, one round trip and not one for each ancestor: {asked:?}"
        );
    }

    #[test]
    fn a_missing_stale_or_foreign_record_or_a_source_that_fails_leaves_it_degraded() {
        let child = sleeper();
        for (name, expected) in [
            ("missing", RecordVerdict::Missing),
            ("stale", RecordVerdict::Stale),
            ("another file", RecordVerdict::Mismatch),
            ("source down", RecordVerdict::Unavailable),
        ] {
            let (identity, _) = mode_with(child.0.id(), |p| match name {
                "missing" => Ok(None),
                "stale" => Ok(Some(record_for(p, -1))),
                "another file" => {
                    let mut r = record_for(p, 1);
                    r.ino += 1;
                    Ok(Some(r))
                }
                _ => Err("the helper is not there".to_owned()),
            });
            assert_eq!(identity.mode, HardeningMode::Degraded, "{name}");
            assert_eq!(identity.exec_record, expected, "{name}");
        }
    }

    #[test]
    fn with_no_source_the_mode_is_degraded_and_nothing_is_asked() {
        let child = sleeper();
        let identity = Resolver::new()
            .expect("resolver")
            .resolve(child.0.id())
            .expect("resolves");
        assert_eq!(identity.mode, HardeningMode::Degraded);
        assert_eq!(identity.exec_record, RecordVerdict::Missing);
    }

    #[test]
    fn a_child_is_resolved_to_its_file_hash_parent_and_user() {
        let child = sleeper();
        let mut resolver = Resolver::new().expect("resolver");
        let identity = resolver.resolve(child.0.id()).expect("resolves");
        let path = sleep_path();
        let meta = std::fs::metadata(&path).expect("metadata");
        assert_eq!(
            identity.program.file,
            FileId {
                dev: meta.dev(),
                ino: meta.ino()
            }
        );
        assert_eq!(identity.program.hash, independent_hash(&path));
        assert_eq!(identity.pid, child.0.id());
        assert_eq!(identity.uids[0], rustix::process::getuid().as_raw());
        assert_eq!(identity.ancestors[0].pid, std::process::id());
        assert_eq!(identity.placement, Placement::Host);
        assert_eq!(identity.mode, HardeningMode::Degraded);
        assert!(
            identity
                .cgroup
                .as_deref()
                .is_none_or(|path| path.starts_with('/'))
        );
        assert!(identity.exe_path.ends_with(b"sleep"));
        // `sleep 30`: an operand of a program the check has no parser for, and nothing else.
        let mut operands = LaunchFlags::none();
        operands.insert(LaunchFlag::UnparsedArguments);
        assert_eq!(identity.launch, operands);
    }

    #[test]
    fn the_identity_records_the_verity_state_of_the_file_the_kernel_runs() {
        use std::os::fd::AsFd;
        let child = sleeper();
        let mut resolver = Resolver::new().expect("resolver");
        let identity = resolver.resolve(child.0.id()).expect("resolves");
        // The same question asked of the file itself, by another descriptor: the answer is the
        // file's, whatever its path.
        let file = File::open(sleep_path()).expect("opens");
        let direct = crypthix_hardening::verity::measure(file.as_fd()).expect("measures");
        assert_eq!(identity.integrity.verity_protected(), direct.protected());
        if let crypthix_hardening::verity::VerityState::Enabled(digest) = direct {
            assert_eq!(identity.integrity.verity, Some(digest));
        } else {
            assert_eq!(identity.integrity.verity, None);
        }
    }

    /// A copy of `sleep` with fs-verity on, in the folder `CRYPTHIX_VERITY_DIR` names (ext4 or
    /// btrfs with the feature, in the virtual machine at phase end; the `fsverity` tool enables
    /// it), is recorded as verity-protected with the digest the kernel measures, and the same
    /// bytes in another file are not.
    #[test]
    #[ignore = "slow: run at phase end; needs a verity file system"]
    fn a_verity_executable_is_recorded_with_its_digest_and_a_plain_copy_is_not() {
        use std::os::fd::AsFd;
        use std::os::unix::fs::PermissionsExt;
        let dir = std::path::PathBuf::from(
            std::env::var("CRYPTHIX_VERITY_DIR")
                .expect("CRYPTHIX_VERITY_DIR names a verity file system"),
        );
        let sealed = dir.join(format!("sleep-verity-{}", std::process::id()));
        let plain = dir.join(format!("sleep-plain-{}", std::process::id()));
        for path in [&sealed, &plain] {
            std::fs::copy(sleep_path(), path).expect("copies");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let status = Command::new("fsverity")
            .arg("enable")
            .arg(&sealed)
            .status()
            .expect("fsverity tool");
        assert!(status.success(), "fsverity enable failed");
        let mut resolver = Resolver::new().expect("resolver");
        for (path, protected) in [(&sealed, true), (&plain, false)] {
            let child = start(command(path).arg("30"));
            let identity = resolver.resolve(child.0.id()).expect("resolves");
            assert_eq!(identity.integrity.verity_protected(), protected, "{path:?}");
            let file = File::open(path).expect("opens");
            let direct = crypthix_hardening::verity::measure(file.as_fd()).expect("measures");
            if protected {
                assert_eq!(
                    Some(direct),
                    identity
                        .integrity
                        .verity
                        .map(crypthix_hardening::verity::VerityState::Enabled)
                );
            }
        }
        let _ = std::fs::remove_file(&plain);
        let _ = std::fs::remove_file(&sealed);
    }

    #[test]
    fn an_input_that_is_not_a_terminal_is_read_as_one() {
        // `cat` with no operand reads its standard input, a pipe here.
        let child = start(command("cat").stdin(Stdio::piped()));
        let mut resolver = Resolver::new().expect("resolver");
        let launch = resolver.resolve(child.0.id()).expect("resolves").launch;
        assert!(launch.contains(LaunchFlag::UnparsedArguments), "{launch:?}");
        assert!(
            !launch.any_except(&[LaunchFlag::UnparsedArguments]),
            "{launch:?}"
        );
    }

    #[test]
    fn a_forged_name_or_argv0_gives_the_same_identity() {
        let honest = sleeper();
        let liar = start(command("sleep").arg0("sshd").arg("30"));
        let mut resolver = Resolver::new().expect("resolver");
        let (a, b) = (
            resolver.resolve(honest.0.id()).expect("resolves"),
            resolver.resolve(liar.0.id()).expect("resolves"),
        );
        assert_eq!(a.program, b.program, "argv[0] is not an identity (M-3)");
    }

    #[test]
    fn a_second_lookup_of_an_old_binary_comes_from_the_cache() {
        let first = sleeper();
        let second = sleeper();
        let mut resolver = Resolver::new().expect("resolver");
        resolver.resolve(first.0.id()).expect("resolves");
        resolver.resolve(second.0.id()).expect("resolves");
        let stats = resolver.stats();
        assert_eq!(stats.cold_hashes, 1, "{stats:?}");
        assert!(stats.cache_hits >= 1, "{stats:?}");
    }

    #[test]
    fn a_process_that_is_gone_fails_closed() {
        let mut child = sleeper();
        let pid = child.0.id();
        child.0.kill().expect("kill");
        for _ in 0..2000 {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("stat");
            if stat
                .rsplit(") ")
                .next()
                .is_some_and(|rest| rest.starts_with('Z'))
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // A zombie: still in /proc, but its pidfd says it exited.
        let mut resolver = Resolver::new().expect("resolver");
        assert_eq!(
            resolver.resolve(pid).map(|_| ()),
            Err(IdentityError::Exited)
        );
        child.0.wait().expect("reaped");
        let gone = resolver.resolve(pid).map(|_| ());
        assert!(
            matches!(
                gone,
                Err(IdentityError::NoSuchProcess | IdentityError::Exited)
            ),
            "{gone:?}"
        );
        assert_eq!(
            resolver.resolve(0).map(|_| ()),
            Err(IdentityError::NoSuchProcess)
        );
        assert_eq!(
            resolver.resolve(u32::MAX).map(|_| ()),
            Err(IdentityError::NoSuchProcess)
        );
    }

    #[test]
    fn an_exec_during_resolution_fails_closed() {
        let mut child = start(
            command("sh")
                .args(["-c", "read line; exec sleep 30"])
                .stdin(Stdio::piped()),
        );
        let pid = child.0.id();
        let mut stdin = child.0.stdin.take().expect("piped");
        let link = format!("/proc/{pid}/exe");
        let before = std::fs::read_link(&link).expect("exe");
        let mut resolver = Resolver::new().expect("resolver");
        super::hook::set(Box::new(move || {
            stdin.write_all(b"go\n").expect("write");
            stdin.flush().expect("flush");
            for _ in 0..2000 {
                if std::fs::read_link(&link).ok().as_ref() != Some(&before) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            panic!("the child never exec'd");
        }));
        let result = resolver.resolve(pid).map(|_| ());
        super::hook::clear();
        assert_eq!(result, Err(IdentityError::Changed));
    }

    #[test]
    fn a_re_exec_of_the_same_binary_during_resolution_fails_closed() {
        // The program file, the start time and the parent stay the same; the command line does not.
        let mut child = start(
            command("sh")
                .args(["-c", "read line; exec sh -c 'read again'"])
                .stdin(Stdio::piped()),
        );
        let pid = child.0.id();
        // Held open here, so the new image waits in its own read after the hook drops its copy.
        let pipe = File::from(OwnedFd::from(child.0.stdin.take().expect("piped")));
        let mut stdin = pipe.try_clone().expect("clone");
        let cmdline = format!("/proc/{pid}/cmdline");
        let mut resolver = Resolver::new().expect("resolver");
        super::hook::set(Box::new(move || {
            stdin.write_all(b"go\n").expect("write");
            stdin.flush().expect("flush");
            for _ in 0..2000 {
                if std::fs::read(&cmdline).is_ok_and(|now| now == b"sh\0-c\0read again\0") {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            panic!("the child never exec'd");
        }));
        let result = resolver.resolve(pid).map(|_| ());
        super::hook::clear();
        drop(pipe);
        assert_eq!(result, Err(IdentityError::Changed));
    }

    // The resolver asks the file system about every folder of the child's `PATH`.
    #[test]
    fn a_search_path_folder_that_users_can_write_is_flagged() {
        for (path, unsafe_path) in [
            ("/usr/bin", false),
            ("/usr/bin:/bin", false),
            // `/tmp` is a folder everyone may write in, on every system.
            ("/usr/bin:/tmp", true),
            ("/tmp:/usr/bin", true),
            ("/usr/bin:", true),
            ("/usr/bin:relative", true),
            // A folder that is not there can be made by whoever may write above it.
            ("/usr/bin:/nonexistent-crypthix-folder", true),
        ] {
            let child = start(command("sleep").arg("30").env("PATH", path));
            let mut resolver = Resolver::new().expect("resolver");
            let identity = resolver.resolve(child.0.id()).expect("resolves");
            assert_eq!(
                identity.launch.contains(LaunchFlag::UnsafeSearchPath),
                unsafe_path,
                "{path}"
            );
        }
    }

    #[test]
    fn the_agent_evidence_of_a_caller_and_its_parents_is_read() {
        // M-4: the cgroup of every process in the chain, the script of an interpreter and the
        // environment markers are read for the caller and for each parent.
        let own = parse_cgroup(&std::fs::read("/proc/self/cgroup").expect("cgroup file"))
            .expect("parses");
        let child = start(command("sleep").arg("30").env("CLAUDECODE", "1"));
        let mut resolver = Resolver::new().expect("resolver");
        let identity = resolver.resolve(child.0.id()).expect("resolves");
        assert_eq!(identity.evidence.markers, vec!["CLAUDECODE"]);
        assert!(
            identity.evidence.script_args.is_empty(),
            "sleep runs no script"
        );
        assert!(!identity.evidence.cgroup_unreadable);
        assert_eq!(identity.cgroup, identity.evidence.cgroup);
        // The parent is this test process: its cgroup is the one the file shows.
        assert_eq!(identity.ancestors[0].evidence.cgroup, own);
        assert!(!identity.ancestors[0].evidence.cgroup_unreadable);
    }

    #[test]
    fn an_interpreters_script_is_read_for_the_caller() {
        let child = start(command("sh").args(["-c", "sleep 30"]));
        std::thread::sleep(std::time::Duration::from_millis(100));
        let mut resolver = Resolver::new().expect("resolver");
        let identity = resolver.resolve(child.0.id()).expect("resolves");
        if identity.exe_path.ends_with(b"sh") {
            assert_eq!(
                identity.evidence.script_args,
                vec![b"-c".to_vec(), b"sleep 30".to_vec()]
            );
        }
    }

    #[test]
    fn the_launch_environment_and_the_parent_chain_are_read() {
        let child = start(
            command("sh")
                .args(["-c", "sh -c 'sleep 30; true'; true"])
                .env("LD_PRELOAD", "/nonexistent.so"),
        );
        // Let the shells start their children.
        std::thread::sleep(std::time::Duration::from_millis(300));
        let sleep_pid = children_of(child.0.id())
            .into_iter()
            .flat_map(children_of)
            .next()
            .expect("a grandchild");
        settle(sleep_pid);
        let mut resolver = Resolver::new().expect("resolver");
        let identity = resolver.resolve(sleep_pid).expect("resolves");
        assert!(identity.launch.contains(LaunchFlag::LoaderEnvironment));
        // Above the test's own parents lie processes this user may not inspect (a sandbox, a login
        // manager), which the chain says by ending as Unreadable, never as Complete.
        assert_ne!(identity.ancestry, Ancestry::TooDeep);
        assert!(identity.ancestors.len() >= 3, "{:?}", identity.ancestors);
        assert_eq!(identity.ancestors[1].pid, child.0.id());
    }

    /// An opener that gives the program file as a place only, as the inspector does, and that
    /// refuses the environment of the process `blind_to`, as a reader without
    /// `CAP_DAC_READ_SEARCH` is refused.
    struct Chosen {
        blind_to: Option<u32>,
    }

    impl ProcOpener for Chosen {
        fn open(&self, dir: BorrowedFd<'_>, pid: u32, file: ProcFile) -> std::io::Result<OwnedFd> {
            if file == ProcFile::Environ && self.blind_to == Some(pid) {
                return Err(std::io::Error::from_raw_os_error(13));
            }
            let flags = if file == ProcFile::Exe {
                OFlags::PATH | OFlags::CLOEXEC
            } else {
                file.flags()
            };
            Ok(fs::openat(dir, file.name(), flags, Mode::empty())?)
        }
    }

    fn resolver_with(opener: Chosen) -> Resolver {
        Resolver::with_opener(Arc::new(opener), own_namespaces().expect("namespaces"))
    }

    #[test]
    fn a_program_file_that_is_a_place_only_is_read_by_the_resolver_itself() {
        let child = sleeper();
        settle(child.0.id());
        let identity = resolver_with(Chosen { blind_to: None })
            .resolve(child.0.id())
            .expect("resolves through a place");
        assert_eq!(identity.program.hash, independent_hash(&sleep_path()));
        assert!(identity.exe_path.ends_with(b"sleep"));
        assert!(!identity.launch.contains(LaunchFlag::EnvironmentUnreadable));
    }

    #[test]
    fn an_ancestor_whose_environment_cannot_be_read_makes_the_launch_untrusted() {
        let child = sleeper();
        settle(child.0.id());
        // The test process is the sleeper's parent.
        let identity = resolver_with(Chosen {
            blind_to: Some(std::process::id()),
        })
        .resolve(child.0.id())
        .expect("resolves");
        assert_eq!(identity.ancestors[0].pid, std::process::id());
        assert!(
            identity.launch.contains(LaunchFlag::EnvironmentUnreadable),
            "the caller's launch is read as clean: {:?}",
            identity.launch
        );
        assert_eq!(
            identity.ancestry,
            Ancestry::Unreadable,
            "the chain is read as complete"
        );
    }

    fn children_of(pid: u32) -> Vec<u32> {
        let text =
            std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap_or_default();
        text.split_whitespace()
            .filter_map(|part| part.parse().ok())
            .collect()
    }

    #[test]
    fn a_rewritten_or_replaced_binary_is_hashed_again() {
        let dir = std::env::temp_dir().join(format!("chx-policy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let guard = lock();
        let copy = dir.join("tool");
        std::fs::copy(sleep_path(), &copy).expect("copy");
        let run = |path: &std::path::Path| start_locked(command(path).arg("30"), &guard);
        let mut resolver = Resolver::new().expect("resolver");
        resolver.cache = HashCache::with_racy_nanos(0);
        let original = resolver.resolve(run(&copy).0.id()).expect("resolves");
        assert_eq!(resolver.stats().cold_hashes, 1);

        // Same inode, new content: the size and the times change.
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&copy)
            .expect("open");
        file.write_all(b"\0tail").expect("append");
        drop(file);
        let rewritten = resolver.resolve(run(&copy).0.id()).expect("resolves");
        assert_eq!(rewritten.program.file, original.program.file);
        assert_ne!(rewritten.program.hash, original.program.hash);
        assert_eq!(resolver.stats().cold_hashes, 2);

        // Same path, new inode.
        let replacement = dir.join("replacement");
        std::fs::copy(sleep_path(), &replacement).expect("copy");
        std::fs::rename(&replacement, &copy).expect("rename");
        let replaced = resolver.resolve(run(&copy).0.id()).expect("resolves");
        assert_ne!(replaced.program.file, original.program.file);
        assert_eq!(replaced.program.hash, original.program.hash);
        assert_eq!(resolver.stats().cold_hashes, 3);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn a_fresh_binary_is_never_trusted_from_the_cache() {
        let dir = std::env::temp_dir().join(format!("chx-policy-fresh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let guard = lock();
        let copy = dir.join("fresh");
        std::fs::copy(sleep_path(), &copy).expect("copy");
        let mut resolver = Resolver::new().expect("resolver");
        for _ in 0..2 {
            let child = start_locked(command(&copy).arg("30"), &guard);
            resolver.resolve(child.0.id()).expect("resolves");
        }
        assert_eq!(
            resolver.stats().cold_hashes,
            2,
            "changed within the racy window"
        );
        assert_eq!(resolver.stats().cache_hits, 0);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn hashing_refuses_an_executable_that_changed_under_it() {
        let dir = std::env::temp_dir().join(format!("chx-policy-hash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("f");
        std::fs::write(&path, b"abc").expect("write");
        let stat_of = |file: &File| super::stat_of(file).expect("fstat");
        let file = File::open(&path).expect("open");
        let before = stat_of(&file);
        let hash = hash_file(file, &before).expect("hashes");
        assert_eq!(hash, independent_hash(&path));
        std::fs::write(&path, b"abcd").expect("rewrite");
        let file = File::open(&path).expect("open");
        assert_eq!(hash_file(file, &before), Err(IdentityError::Changed));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn the_same_start_time_is_required_before_and_after() {
        assert_eq!(super::ensure_same_start(5, 5), Ok(()));
        assert_eq!(
            super::ensure_same_start(5, 6),
            Err(IdentityError::StartTimeChanged)
        );
    }

    #[test]
    #[expect(clippy::print_stderr, reason = "a skipped check says so")]
    fn a_caller_in_a_user_namespace_is_foreign() {
        let probe = Command::new("unshare")
            .args(["--user", "--map-root-user", "true"])
            .status();
        if !probe.is_ok_and(|status| status.success()) {
            eprintln!(
                "skipped: this host does not let an unprivileged user create a user namespace"
            );
            return;
        }
        let child = start(command("unshare").args(["--user", "--map-root-user", "sleep", "30"]));
        std::thread::sleep(std::time::Duration::from_millis(300));
        let target = children_of(child.0.id())
            .first()
            .copied()
            .unwrap_or(child.0.id());
        let mut resolver = Resolver::new().expect("resolver");
        let identity = resolver.resolve(target).expect("resolves");
        assert_eq!(identity.placement, Placement::Foreign);
    }

    #[test]
    fn the_terminal_flag_is_the_stat_field() {
        let mut resolver = Resolver::new().expect("resolver");
        let identity = resolver
            .resolve(std::process::id())
            .expect("resolves itself");
        let stat = std::fs::read_to_string("/proc/self/stat").expect("stat");
        let fields: Vec<&str> = stat.rsplit_once(") ").expect("name").1.split(' ').collect();
        // Field 7 of the file is tty_nr, the fifth after the name.
        let tty: i64 = fields[4].parse().expect("number");
        assert_eq!(identity.has_tty, tty != 0);
    }

    #[test]
    fn the_public_hash_of_an_executable_is_the_pinned_form() {
        let path = sleep_path();
        let hash = hash_executable(File::open(&path).expect("open")).expect("hashes");
        assert_eq!(hash, independent_hash(&path));
    }

    #[test]
    fn the_final_check_refuses_a_forged_start_time_parent_or_executable() {
        let child = sleeper();
        let mut resolver = Resolver::new().expect("resolver");
        let first = resolver
            .inspect(Target::open(child.0.id(), &direct()).expect("opens"), true)
            .expect("inspects")
            .held;
        let (stat, exe) = (first.stat, first.exe);
        let held = |stat: ProcStat, exe: FileId| Held {
            target: Target::open(child.0.id(), &direct()).expect("opens"),
            stat,
            status: first.status,
            exe,
            exe_stat: first.exe_stat,
            program: first.program,
            cgroup_raw: first.cgroup_raw.clone(),
            namespaces: first.namespaces,
            environ: first.environ.clone(),
            cmdline: first.cmdline.clone(),
        };
        assert_eq!(Resolver::recheck(&held(stat, exe)), Ok(()));
        let reused = ProcStat {
            start_ticks: stat.start_ticks + 1,
            ..stat
        };
        assert_eq!(
            Resolver::recheck(&held(reused, exe)),
            Err(IdentityError::StartTimeChanged)
        );
        let reparented = ProcStat {
            ppid: stat.ppid + 1,
            ..stat
        };
        assert_eq!(
            Resolver::recheck(&held(reparented, exe)),
            Err(IdentityError::Changed)
        );
        let other = FileId {
            ino: exe.ino + 1,
            ..exe
        };
        assert_eq!(
            Resolver::recheck(&held(stat, other)),
            Err(IdentityError::Changed)
        );
        let mut relaid = stat;
        relaid.exec_layout[3] += 1;
        assert_eq!(
            Resolver::recheck(&held(relaid, exe)),
            Err(IdentityError::Changed)
        );
        for change in [
            |held: &mut Held| held.status.tracer_pid += 1,
            |held: &mut Held| held.status.uids[1] += 1,
            |held: &mut Held| held.environ = None,
            |held: &mut Held| held.cmdline = Some(b"other\0".to_vec()),
        ] {
            let mut link = held(stat, exe);
            change(&mut link);
            assert_eq!(Resolver::recheck(&link), Err(IdentityError::Changed));
        }
    }

    #[test]
    fn each_parent_is_checked_like_the_caller() {
        // The shell is started with a loader variable and starts the sleeper without it.
        let child = start(
            command("sh")
                .args(["-c", "env -u LD_PRELOAD sleep 30; true"])
                .env("LD_PRELOAD", "/nonexistent.so"),
        );
        let mut sleep_pid = None;
        for _ in 0..2000 {
            sleep_pid = children_of(child.0.id()).first().copied();
            let exe = sleep_pid.and_then(|pid| std::fs::read_link(format!("/proc/{pid}/exe")).ok());
            if exe.is_some_and(|exe| exe.ends_with("sleep")) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let sleep_pid = sleep_pid.expect("a child");
        settle(sleep_pid);
        let mut resolver = Resolver::new().expect("resolver");
        let identity = resolver.resolve(sleep_pid).expect("resolves");
        let harmless = [LaunchFlag::UnparsedArguments];
        assert!(
            !identity.launch.any_except(&harmless),
            "{:?}",
            identity.launch
        );
        let parent = identity.ancestors[0].clone();
        assert_eq!(parent.pid, child.0.id());
        assert!(
            parent.launch.contains(LaunchFlag::LoaderEnvironment),
            "{parent:?}"
        );
        assert_eq!(parent.placement, Placement::Host);
    }

    #[test]
    fn only_file_systems_the_kernel_keeps_are_trusted() {
        for local in [0xEF53, 0x9123_683E, 0x5846_5342, 0x0102_1994] {
            assert!(is_trusted_file_system(local), "{local:#x}");
        }
        // FUSE, NFS, CIFS, SMB, SMB2, 9P, Ceph, AFS, kAFS, overlayfs (its lower layer can be
        // any of these, and a user namespace can mount one), and an unknown type.
        for served in [
            0x794C_7630,
            0x6573_5546,
            0x6969,
            0xFF53_4D42,
            0x517B,
            0xFE53_4D42,
            0x0102_1997,
            0x00C3_6400,
            0x5346_414F,
            0x6B41_4653,
            0,
        ] {
            assert!(!is_trusted_file_system(served), "{served:#x}");
        }
        assert!(on_trusted_file_system(
            &File::open(sleep_path()).expect("open")
        ));
        assert!(!on_trusted_file_system(
            &File::open("/proc/self/stat").expect("open")
        ));
    }

    #[test]
    fn an_executable_on_an_untrusted_file_system_is_never_cached() {
        let path = sleep_path();
        let mut resolver = Resolver::new().expect("resolver");
        resolver.cache = HashCache::with_racy_nanos(0);
        resolver.remaining = MAX_HASH_BYTES_PER_RESOLVE;
        let file = || File::open(&path).expect("open");
        let stat = stat_of(&file()).expect("fstat");
        for _ in 0..2 {
            let (hash, cached) = resolver.exe_hash(&file(), stat, false).expect("hashes");
            assert_eq!(hash, independent_hash(&path));
            assert!(!cached);
        }
        assert!(resolver.cache.get(&stat).is_none());
        resolver.exe_hash(&file(), stat, true).expect("hashes");
        assert!(resolver.exe_hash(&file(), stat, true).expect("hashes").1);
    }

    #[test]
    fn a_pidfd_that_has_signalled_is_refused_at_open() {
        let mut child = sleeper();
        let pid = child.0.id();
        child.0.kill().expect("kill");
        for _ in 0..2000 {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("stat");
            if stat
                .rsplit(") ")
                .next()
                .is_some_and(|rest| rest.starts_with('Z'))
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            Target::open(pid, &direct()).map(|_| ()),
            Err(IdentityError::Exited)
        );
    }

    #[test]
    fn hashing_refuses_a_rewrite_of_the_same_size() {
        let dir = std::env::temp_dir().join(format!("chx-policy-same-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("f");
        std::fs::write(&path, b"abc").expect("write");
        let before = stat_of(&File::open(&path).expect("open")).expect("fstat");
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&path, b"abd").expect("rewrite");
        let result = hash_file(File::open(&path).expect("open"), &before);
        assert_eq!(
            result,
            Err(IdentityError::Changed),
            "the times say it changed"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn a_worker_thread_is_resolved_to_its_process() {
        use std::sync::mpsc;

        // M-2, T-03: the FUSE request carries the TID of the calling thread.
        let (tid_sender, tid_receiver) = mpsc::channel();
        let (stop_sender, stop_receiver) = mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            let link = std::fs::read_link("/proc/thread-self").expect("thread-self");
            let tid: u32 = link
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.parse().ok())
                .expect("a TID");
            tid_sender.send(tid).expect("sent");
            let _ = stop_receiver.recv();
        });
        let tid = tid_receiver.recv().expect("a TID");
        let process = std::process::id();
        assert_ne!(tid, process, "the worker is not the group leader");
        let mut resolver = Resolver::new().expect("resolver");
        let thread = resolver.resolve(tid).expect("a thread resolves");
        let leader = resolver.resolve(process).expect("the process resolves");
        assert_eq!(thread.pid, process);
        assert_eq!(thread.program, leader.program);
        assert_eq!(thread.start_ticks, leader.start_ticks);
        let task_start = |id: u32| {
            let stat = std::fs::read_to_string(format!("/proc/{id}/stat")).ok()?;
            let (_, after_name) = stat.rsplit_once(')')?;
            after_name.split_whitespace().nth(19).map(str::to_owned)
        };
        let worker_start = task_start(tid).expect("the worker's start time");
        drop(stop_sender);
        worker.join().expect("worker ends");
        // `join` returns when the thread has left user space, before the kernel has released
        // the task, whose directory still names this process until then.
        for _ in 0..2000 {
            if std::fs::metadata(format!("/proc/{process}/task/{tid}")).is_err() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // The task's directory can outlive the thread for a moment, and then it says the task
        // exited; either way a thread that has ended is not a caller. The kernel may give its TID
        // to a new task at once, and that task is resolved as itself: never the ended thread.
        let gone = resolver.resolve(tid).map(|_| ());
        let reused = task_start(tid).is_some_and(|start| start != worker_start);
        assert!(
            reused
                || matches!(
                    gone,
                    Err(IdentityError::NoSuchProcess | IdentityError::Exited)
                ),
            "{gone:?}"
        );
    }

    #[test]
    fn a_thread_that_left_its_group_fails_closed() {
        // The thread's directory is read again at the end: a group that is not the one found
        // first is a changed caller.
        let own = Target::open(std::process::id(), &direct()).expect("opens");
        let dir = fs::open(
            "/proc/self",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("opens");
        assert_eq!(super::ensure_thread_in(&dir, std::process::id()), Ok(()));
        assert_eq!(
            super::ensure_thread_in(&dir, std::process::id() + 1),
            Err(IdentityError::Changed)
        );
        drop(own);
    }

    #[test]
    fn the_chain_of_parents_stops_at_its_bound() {
        assert_eq!(next_hop(0, 0), Hop::Done);
        assert_eq!(next_hop(MAX_ANCESTORS, 0), Hop::Done);
        assert_eq!(next_hop(0, 7), Hop::Follow);
        assert_eq!(next_hop(MAX_ANCESTORS - 1, 7), Hop::Follow);
        assert_eq!(next_hop(MAX_ANCESTORS, 7), Hop::Cut);
        assert_eq!(next_hop(MAX_ANCESTORS + 1, 7), Hop::Cut);
    }

    #[test]
    fn a_chain_longer_than_the_bound_is_cut_there() {
        let dir = std::env::temp_dir().join(format!("chx-policy-chain-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let marker = dir.join("pid");
        // Twenty subshells, one inside the other, and a sleeper in the innermost, which first
        // writes its own PID.
        let script = format!(
            "f() {{ if [ $1 -gt 0 ]; then ( f $(($1 - 1)); : ); \
             else read pid _ < /proc/self/stat; echo $pid > {m}.tmp; mv {m}.tmp {m}; sleep 20; fi; }}; f 20",
            m = marker.display()
        );
        let child = start(command("sh").args(["-c", &script]));
        let mut pid = None;
        for _ in 0..2000 {
            if let Ok(text) = std::fs::read_to_string(&marker) {
                pid = text.trim().parse::<u32>().ok();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let pid = pid.expect("the innermost shell started");
        settle(pid);
        let mut resolver = Resolver::new().expect("resolver");
        let identity = resolver.resolve(pid).expect("resolves");
        assert_eq!(identity.ancestors.len(), MAX_ANCESTORS);
        assert_eq!(identity.ancestry, Ancestry::TooDeep);
        drop(child);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn the_size_of_a_hashed_executable_is_bounded_exactly() {
        let at = |size| ExeStat {
            file: FileId { dev: 0, ino: 0 },
            size,
            mtime_nanos: 0,
            ctime_nanos: 0,
        };
        let null = || File::open("/dev/null").expect("open");
        // At the bound the size is allowed, and the read of an empty file then disagrees with it.
        assert_eq!(
            hash_file(null(), &at(MAX_EXE_BYTES)),
            Err(IdentityError::Changed)
        );
        assert_eq!(
            hash_file(null(), &at(MAX_EXE_BYTES + 1)),
            Err(IdentityError::Limit)
        );
    }

    #[test]
    fn one_resolution_hashes_a_bounded_number_of_bytes() {
        let size = std::fs::metadata(sleep_path()).expect("metadata").len();
        let child = sleeper();
        // Room for the caller and nothing else: the parent does not fit, so the chain is cut.
        let mut resolver = Resolver::new().expect("resolver");
        resolver.allowance = size;
        let identity = resolver.resolve(child.0.id()).expect("the caller fits");
        assert_eq!(identity.ancestry, Ancestry::Unreadable);
        assert_eq!(identity.ancestors.len(), 0);
        // Room for less than the caller: refused.
        let mut resolver = Resolver::new().expect("resolver");
        resolver.allowance = size - 1;
        assert_eq!(
            resolver.resolve(child.0.id()).map(|_| ()),
            Err(IdentityError::Limit)
        );
        // The allowance is for each resolution, not for the resolver's life.
        let mut resolver = Resolver::new().expect("resolver");
        resolver.allowance = size;
        resolver.resolve(child.0.id()).expect("the first");
        resolver
            .resolve(child.0.id())
            .expect("the second, from the cache");
    }

    #[test]
    fn a_command_line_is_read_to_its_bound_by_the_resolver() {
        let base = b"sh\0-c\0sleep 30; true\0sh\0";
        let with_len = |total: usize| {
            let filler = "a".repeat(total - base.len() - 1);
            let child = start(command("sh").args(["-c", "sleep 30; true", "sh", &filler]));
            let mut resolver = Resolver::new().expect("resolver");
            resolver.resolve(child.0.id()).expect("resolves").launch
        };
        let exact = with_len(MAX_CMDLINE_LEN);
        assert!(
            !exact.contains(LaunchFlag::EnvironmentUnreadable),
            "{exact:?}"
        );
        let over = with_len(MAX_CMDLINE_LEN + 1);
        assert!(over.contains(LaunchFlag::EnvironmentUnreadable), "{over:?}");
    }
}
