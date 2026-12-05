//! The kernel's file-system protocol over [`FsCore`]: a thin layer from `fuser`'s requests to
//! the handlers and from their answers to `fuser`'s replies.
//!
//! What it decides, and the handlers do not, is how the kernel may cache: every entry and
//! attribute answer has a lifetime of zero, so a lookup or a `stat` of one program is never
//! answered to another from the kernel's cache (M-23, T-01); a file is opened with direct I/O
//! when it is secret (M-1) and never with `FOPEN_KEEP_CACHE`, so the kernel drops a file's
//! cached pages at every open; the capabilities for write-back caching, shared mappings of
//! direct I/O files, ACLs and pass-through are never asked for (M-1: pass-through needs a
//! plaintext file), and a directory is never cached. Requests without a caller's user (an
//! idmapped mount) are refused.
//!
//! This layer holds no rule of its own about who may do what: the first thing every handler
//! does is check the caller (`FsCore::gate`). It needs a kernel mount to run, and is tested in a virtual machine
//! (`tests/kernel_mount.rs`, run at the end of a phase).

use std::ffi::OsStr;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    Config, Errno as KernelErrno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags,
    Generation, INodeNo, KernelConfig, LockOwner, Notifier, OpenFlags as KernelOpenFlags,
    RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry,
    ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr, Request, Session, SessionACL, TimeOrNow,
    WriteFlags,
};

use rustix::fs::OFlags;

use crate::attr::{Attr, SetAttr};
use crate::backend::{FsBackend, NodeKind};
use crate::decision::{Caller, Decision};
use crate::errno::Errno;
use crate::handlers::{Existing, FsCore, OpenFlags};

/// How long the kernel may keep an entry or attributes: not at all.
pub const TTL: Duration = Duration::ZERO;
/// The most a read or a write carries.
pub const MAX_WRITE: u32 = 1 << 20;
/// How many entries one `readdir` asks the handlers for.
const DIR_PAGE: usize = 1024;

/// The attributes as the kernel's structure.
#[must_use]
pub fn file_attr(attr: &Attr) -> FileAttr {
    let time = UNIX_EPOCH + Duration::from_nanos(attr.mtime_ns);
    let (kind, nlink) = match attr.kind {
        NodeKind::Dir => (FileType::Directory, 2),
        NodeKind::Symlink => (FileType::Symlink, 1),
        _ => (FileType::RegularFile, 1),
    };
    FileAttr {
        ino: INodeNo(attr.ino),
        size: attr.size,
        blocks: attr.size.div_ceil(512),
        atime: time,
        mtime: time,
        ctime: time,
        crtime: time,
        kind,
        perm: attr.mode,
        nlink,
        uid: attr.uid,
        gid: attr.gid,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

/// The access mode bits of an open, and the truncation bit.
fn oflags(flags: i32) -> OFlags {
    OFlags::from_bits_retain(u32::try_from(flags).unwrap_or(0))
}

/// What a kernel open asks for.
#[must_use]
pub fn open_request(flags: i32) -> OpenFlags {
    let flags = oflags(flags);
    OpenFlags {
        write: flags.intersection(OFlags::ACCMODE) != OFlags::RDONLY,
        truncate: flags.contains(OFlags::TRUNC),
    }
}

/// The kernel's open reply flags for a file: direct I/O for a secret file, and never a kept
/// cache.
#[must_use]
pub fn reply_flags(direct_io: bool) -> FopenFlags {
    if direct_io {
        FopenFlags::FOPEN_DIRECT_IO
    } else {
        FopenFlags::empty()
    }
}

/// A modification time the kernel gave, in nanoseconds since the Unix epoch; `None` for "now".
#[must_use]
pub fn mtime_ns(time: TimeOrNow) -> Option<u64> {
    match time {
        TimeOrNow::Now => None,
        TimeOrNow::SpecificTime(at) => Some(
            at.duration_since(UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)),
        ),
    }
}

fn error(errno: Errno) -> KernelErrno {
    KernelErrno::from_i32(errno.0)
}

/// The mount, as the kernel's file-system protocol.
pub struct FuseFs<B, D>(Arc<FsCore<B, D>>);

impl<B: FsBackend, D: Decision> FuseFs<B, D> {
    /// Serves `core`.
    pub fn new(core: FsCore<B, D>) -> Self {
        Self(Arc::new(core))
    }

    /// The handlers.
    #[must_use]
    pub fn core(&self) -> &FsCore<B, D> {
        &self.0
    }
}

/// The caller of a request; `None` when the kernel sent no user, which is never the owner's.
fn caller_of(req: &Request) -> Option<Caller> {
    Some(Caller {
        pid: req.pid(),
        uid: req.uid()?,
        gid: req.gid()?,
    })
}

/// The threads that read the kernel's requests of one mount.
pub const SESSION_THREADS: usize = 4;

/// Wraps an existing `/dev/fuse` descriptor, handed over by the helper that mounted, in a
/// session. Every user is let through to the handlers (the kernel already keeps all but the
/// mount's owner out, and the handlers check again): `SessionACL::All` is not `allow_other`
/// here, since this process does not mount.
///
/// # Errors
///
/// The kernel's answer to the opening handshake.
pub fn session<B: FsBackend + 'static, D: Decision + 'static>(
    fs: FuseFs<B, D>,
    device: OwnedFd,
) -> std::io::Result<Session<FuseFs<B, D>>> {
    // More than one thread, so an open that waits for the user's answer (A3) does not hold up
    // the other requests of the mount: the handlers keep their state behind one lock that a
    // waiting open does not hold.
    let mut config = Config::default();
    config.n_threads = Some(SESSION_THREADS);
    drop(start_timer(&fs)?);
    Session::from_fd(fs, device, SessionACL::All, config)
}

/// With grouped commits, a thread that commits the group when its oldest file has waited the
/// window, so a file never waits longer than the window (and the commit's own time) while the
/// mount is quiet. It sleeps until the group is due, and looks again after a quarter window
/// when nothing waits. It holds the handlers only weakly and ends soon after the mount does.
/// A commit that fails is counted (`failed_commits`) and told once on standard error, as a
/// number and never a path.
///
/// # Errors
///
/// The thread could not be started.
pub fn start_timer<B: FsBackend + 'static, D: Decision + 'static>(
    fs: &FuseFs<B, D>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    let window = fs.0.config.group.window_ns;
    // No window, no waiting file: the thread has nothing to do and ends at once.
    let weak = if window == 0 {
        Weak::new()
    } else {
        Arc::downgrade(&fs.0)
    };
    let idle = Duration::from_nanos(window / 4).max(Duration::from_millis(5));
    std::thread::Builder::new()
        .name("fuse-group".to_owned())
        .spawn(move || {
            let mut told = 0;
            loop {
                let Some(core) = weak.upgrade() else {
                    return;
                };
                let wait = match core.due_in() {
                    None => idle,
                    Some(0) => {
                        // A failed commit leaves the files staged; `fsync` and `flush` of
                        // them report it.
                        let _ = core.tick();
                        let failed = core.failed_commits();
                        if failed > told {
                            told = failed;
                            let _ = writeln!(
                                std::io::stderr(),
                                "crypthix-fs: {failed} file(s) could not be committed so far; \
                                 they stay staged"
                            );
                        }
                        Duration::from_millis(1)
                    }
                    Some(ns) => Duration::from_nanos(ns).max(Duration::from_millis(1)),
                };
                drop(core);
                std::thread::sleep(wait);
            }
        })
}

/// Tells the kernel to drop what it holds of the inodes the policy's change touches: their
/// cached pages and attributes (M-1).
///
/// # Errors
///
/// The first notification the kernel refused.
pub fn invalidate<B: FsBackend, D: Decision>(
    fs: &FuseFs<B, D>,
    notifier: &Notifier,
) -> std::io::Result<()> {
    for ino in fs.0.policy_changed() {
        notifier.inval_inode(INodeNo(ino), 0, -1)?;
    }
    Ok(())
}

/// The caller of a read or a write: a request that no process asked for (write-back of a
/// mapped page, read-ahead) has user 0 or no user, whatever process the kernel was running in
/// (measured in a kernel: user 0 and the process that called `msync`), and is the opener's,
/// which the handlers check against the handle (M-1, T-03).
fn io_caller(req: &Request) -> Option<Caller> {
    match caller_of(req) {
        Some(caller) if caller.is_kernel() => Some(Caller::kernel()),
        Some(caller) => Some(caller),
        None => req.uid().is_none().then(Caller::kernel),
    }
}

macro_rules! io_caller_or_refuse {
    ($req:expr, $reply:expr) => {
        match io_caller($req) {
            Some(caller) => caller,
            None => {
                $reply.error(KernelErrno::EACCES);
                return;
            }
        }
    };
}

macro_rules! caller_or_refuse {
    ($req:expr, $reply:expr) => {
        match caller_of($req) {
            Some(caller) => caller,
            None => {
                $reply.error(KernelErrno::EACCES);
                return;
            }
        }
    };
}

impl<B: FsBackend + 'static, D: Decision + 'static> Filesystem for FuseFs<B, D> {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> std::io::Result<()> {
        // No capability is added: not write-back caching, shared mappings of direct I/O files,
        // ACLs or pass-through.
        let _ = config.set_max_write(MAX_WRITE);
        Ok(())
    }

    fn destroy(&mut self) {
        // What was written and not committed gets its last try. A file whose commit fails loses
        // its changes with the mount: the count is told, never a path.
        let lost = self.0.flush_all();
        if lost > 0 {
            let _ = writeln!(
                std::io::stderr(),
                "crypthix-fs: {lost} file(s) could not be committed when the mount ended"
            );
        }
    }

    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.lookup(&caller, parent.0, name.as_bytes()) {
            Ok(entry) => reply.entry(&TTL, &file_attr(&entry.attr), Generation(0)),
            Err(e) => reply.error(error(e)),
        }
    }

    fn forget(&self, _req: &Request, ino: INodeNo, nlookup: u64) {
        self.0.forget(ino.0, nlookup);
    }

    fn getattr(&self, req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.getattr(&caller, ino.0) {
            Ok(attr) => reply.attr(&TTL, &file_attr(&attr)),
            Err(e) => reply.error(error(e)),
        }
    }

    fn setattr(
        &self,
        req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let caller = caller_or_refuse!(req, reply);
        // Every entry belongs to the owner: a change of owner is not possible.
        if uid.is_some_and(|u| u != caller.uid) || gid.is_some_and(|g| g != caller.gid) {
            reply.error(KernelErrno::EPERM);
            return;
        }
        let set = SetAttr {
            mode: mode.map(|m| u16::try_from(m & 0o7777).unwrap_or(0)),
            size,
            mtime_ns: mtime.map(mtime_ns),
        };
        match self.0.setattr(&caller, ino.0, &set) {
            Ok(attr) => reply.attr(&TTL, &file_attr(&attr)),
            Err(e) => reply.error(error(e)),
        }
    }

    fn readlink(&self, req: &Request, ino: INodeNo, reply: ReplyData) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.readlink(&caller, ino.0) {
            Ok(target) => reply.data(&target),
            Err(e) => reply.error(error(e)),
        }
    }

    fn mknod(
        &self,
        req: &Request,
        _parent: INodeNo,
        _name: &OsStr,
        _mode: u32,
        _umask: u32,
        _rdev: u32,
        _owner: fuser::Owner,
        reply: ReplyEntry,
    ) {
        // No device, pipe or socket nodes: a file is made with `create`.
        let _ = req;
        reply.error(KernelErrno::EPERM);
    }

    fn mkdir(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _owner: fuser::Owner,
        reply: ReplyEntry,
    ) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.mkdir(&caller, parent.0, name.as_bytes()) {
            Ok(entry) => reply.entry(&TTL, &file_attr(&entry.attr), Generation(0)),
            Err(e) => reply.error(error(e)),
        }
    }

    fn unlink(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.unlink(&caller, parent.0, name.as_bytes()) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(error(e)),
        }
    }

    fn rmdir(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.rmdir(&caller, parent.0, name.as_bytes()) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(error(e)),
        }
    }

    fn symlink(
        &self,
        req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        _owner: fuser::Owner,
        reply: ReplyEntry,
    ) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.symlink(
            &caller,
            parent.0,
            link_name.as_bytes(),
            target.as_os_str().as_bytes(),
        ) {
            Ok(entry) => reply.entry(&TTL, &file_attr(&entry.attr), Generation(0)),
            Err(e) => reply.error(error(e)),
        }
    }

    fn rename(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _owner: Option<fuser::Owner>,
        reply: ReplyEmpty,
    ) {
        let caller = caller_or_refuse!(req, reply);
        let done = self.0.rename(
            &caller,
            parent.0,
            name.as_bytes(),
            newparent.0,
            newname.as_bytes(),
            flags.bits(),
        );
        match done {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(error(e)),
        }
    }

    fn link(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _newparent: INodeNo,
        _newname: &OsStr,
        reply: ReplyEntry,
    ) {
        // One path for each file: no hard links (T-09).
        reply.error(KernelErrno::EPERM);
    }

    fn open(
        &self,
        req: &Request,
        ino: INodeNo,
        flags: KernelOpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.open(&caller, ino.0, open_request(flags.0)) {
            Ok(opened) => reply.opened(FileHandle(opened.fh), reply_flags(opened.direct_io)),
            Err(e) => reply.error(error(e)),
        }
    }

    fn read(
        &self,
        req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: KernelOpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let caller = io_caller_or_refuse!(req, reply);
        match self.0.read(&caller, fh.0, offset, size) {
            Ok(bytes) => reply.data(bytes.as_slice()),
            Err(e) => reply.error(error(e)),
        }
    }

    fn write(
        &self,
        req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: KernelOpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let caller = io_caller_or_refuse!(req, reply);
        match self.0.write(&caller, fh.0, offset, data) {
            Ok(n) => reply.written(u32::try_from(n).unwrap_or(0)),
            Err(e) => reply.error(error(e)),
        }
    }

    /// A server-side copy is refused (`ENOSYS`): the kernel then copies through `read` and
    /// `write`, so the policy is asked about the source and again about the destination, each
    /// with the caller's identity, and the class of the destination is its own (M-1, T-09).
    fn copy_file_range(
        &self,
        _req: &Request,
        _ino_in: INodeNo,
        _fh_in: FileHandle,
        _offset_in: u64,
        _ino_out: INodeNo,
        _fh_out: FileHandle,
        _offset_out: u64,
        _len: u64,
        _flags: fuser::CopyFileRangeFlags,
        reply: ReplyWrite,
    ) {
        reply.error(KernelErrno::ENOSYS);
    }

    fn flush(
        &self,
        req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.flush(&caller, fh.0) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(error(e)),
        }
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: KernelOpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        match self.0.release(fh.0) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(error(e)),
        }
    }

    fn fsync(
        &self,
        req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        // `fsync` and `fdatasync` alike commit before they return: a root holds the data and
        // its length together, so there is no cheaper commit of data alone.
        let caller = caller_or_refuse!(req, reply);
        match self.0.fsync(&caller, fh.0) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(error(e)),
        }
    }

    fn fsyncdir(
        &self,
        req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        // The entry of a file that waits is made durable with its directory (fsync(2)).
        let caller = caller_or_refuse!(req, reply);
        match self.0.sync_all(&caller) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(error(e)),
        }
    }

    fn syncfs(&self, req: &Request, _ino: INodeNo, reply: ReplyEmpty) {
        // The kernel sends this only on `fuseblk` and virtiofs connections, so `syncfs(2)` of
        // this mount normally never arrives (the window ends the wait then); where it does,
        // it commits.
        let caller = caller_or_refuse!(req, reply);
        match self.0.sync_all(&caller) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(error(e)),
        }
    }

    fn opendir(&self, req: &Request, ino: INodeNo, _flags: KernelOpenFlags, reply: ReplyOpen) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.opendir(&caller, ino.0) {
            // No FOPEN_CACHE_DIR: the kernel caches no listing.
            Ok(fh) => reply.opened(FileHandle(fh), FopenFlags::empty()),
            Err(e) => reply.error(error(e)),
        }
    }

    fn readdir(
        &self,
        req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let caller = caller_or_refuse!(req, reply);
        let items = match self.0.readdir(&caller, fh.0, offset, DIR_PAGE) {
            Ok(items) => items,
            Err(e) => {
                reply.error(error(e));
                return;
            }
        };
        for item in items {
            let kind = match item.kind {
                NodeKind::Dir => FileType::Directory,
                NodeKind::Symlink => FileType::Symlink,
                _ => FileType::RegularFile,
            };
            if reply.add(
                INodeNo(item.ino),
                item.next,
                kind,
                OsStr::from_bytes(&item.name),
            ) {
                break;
            }
        }
        reply.ok();
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: KernelOpenFlags,
        reply: ReplyEmpty,
    ) {
        self.0.releasedir(fh.0);
        reply.ok();
    }

    fn statfs(&self, req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.statfs(&caller) {
            Ok(stat) => reply.statfs(
                0,
                0,
                0,
                0,
                0,
                stat.block_size,
                stat.name_max,
                stat.block_size,
            ),
            Err(e) => reply.error(error(e)),
        }
    }

    fn setxattr(
        &self,
        req: &Request,
        ino: INodeNo,
        name: &OsStr,
        _value: &[u8],
        _flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.setxattr(&caller, ino.0, name.as_bytes()) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(error(e)),
        }
    }

    fn getxattr(&self, req: &Request, ino: INodeNo, name: &OsStr, _size: u32, reply: ReplyXattr) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.getxattr(&caller, ino.0, name.as_bytes()) {
            Ok(value) => reply.data(&value),
            Err(e) => reply.error(error(e)),
        }
    }

    fn listxattr(&self, req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.listxattr(&caller, ino.0) {
            Ok(list) if size == 0 => reply.size(u32::try_from(list.len()).unwrap_or(0)),
            Ok(list) => reply.data(&list),
            Err(e) => reply.error(error(e)),
        }
    }

    fn removexattr(&self, req: &Request, ino: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let caller = caller_or_refuse!(req, reply);
        match self.0.setxattr(&caller, ino.0, name.as_bytes()) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(error(e)),
        }
    }

    fn create(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        _kill_suid_gid: bool,
        _owner: fuser::Owner,
        reply: ReplyCreate,
    ) {
        let caller = caller_or_refuse!(req, reply);
        let mode = u16::try_from(mode & !umask & 0o777).unwrap_or(0o600);
        match self.0.create(
            &caller,
            parent.0,
            name.as_bytes(),
            mode,
            if oflags(flags).contains(OFlags::EXCL) {
                Existing::Refuse
            } else {
                Existing::Open
            },
        ) {
            Ok((entry, opened)) => reply.created(
                &TTL,
                &file_attr(&entry.attr),
                Generation(0),
                FileHandle(opened.fh),
                reply_flags(opened.direct_io),
            ),
            Err(e) => reply.error(error(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: NodeKind, mode: u16, size: u64) -> Attr {
        Attr {
            ino: 7,
            kind,
            size,
            mode,
            mtime_ns: 1_800_000_000_123_456_789,
            uid: 1000,
            gid: 100,
        }
    }

    #[test]
    fn attributes_map_to_the_kernels_structure() {
        let file = file_attr(&attr(NodeKind::File, 0o640, 1025));
        assert_eq!(
            (file.ino, file.size, file.blocks, file.perm),
            (INodeNo(7), 1025, 3, 0o640)
        );
        assert_eq!(
            (file.kind, file.nlink, file.uid, file.gid),
            (FileType::RegularFile, 1, 1000, 100)
        );
        assert_eq!(
            file.mtime,
            UNIX_EPOCH + Duration::new(1_800_000_000, 123_456_789)
        );
        assert_eq!(file.blksize, 4096);
        let dir = file_attr(&attr(NodeKind::Dir, 0o755, 0));
        assert_eq!(
            (dir.kind, dir.nlink, dir.blocks),
            (FileType::Directory, 2, 0)
        );
        assert_eq!(
            file_attr(&attr(NodeKind::Symlink, 0o777, 5)).kind,
            FileType::Symlink
        );
    }

    #[test]
    fn an_open_is_a_write_only_with_a_write_mode_and_truncates_only_on_request() {
        assert_eq!(
            open_request(libc_flags::O_RDONLY),
            OpenFlags {
                write: false,
                truncate: false
            }
        );
        assert_eq!(
            open_request(libc_flags::O_WRONLY),
            OpenFlags {
                write: true,
                truncate: false
            }
        );
        assert_eq!(
            open_request(libc_flags::O_RDWR),
            OpenFlags {
                write: true,
                truncate: false
            }
        );
        assert_eq!(
            open_request(libc_flags::O_RDWR | libc_flags::O_TRUNC),
            OpenFlags {
                write: true,
                truncate: true
            }
        );
        // Other bits (append, nonblock, large file) change nothing here.
        assert_eq!(
            open_request(libc_flags::O_RDONLY | 0o2000 | 0o4000),
            OpenFlags::default()
        );
    }

    #[test]
    fn only_direct_io_is_ever_asked_of_the_kernel_and_the_cache_is_never_kept() {
        assert_eq!(reply_flags(true), FopenFlags::FOPEN_DIRECT_IO);
        assert_eq!(reply_flags(false), FopenFlags::empty());
        assert!(!reply_flags(true).contains(FopenFlags::FOPEN_KEEP_CACHE));
        assert!(!reply_flags(false).contains(FopenFlags::FOPEN_KEEP_CACHE));
    }

    #[test]
    fn times_are_nanoseconds_and_now_is_none() {
        assert_eq!(mtime_ns(TimeOrNow::Now), None);
        let at = UNIX_EPOCH + Duration::new(5, 7);
        assert_eq!(mtime_ns(TimeOrNow::SpecificTime(at)), Some(5_000_000_007));
        // Before the epoch is not a time the vault stores.
        assert_eq!(
            mtime_ns(TimeOrNow::SpecificTime(UNIX_EPOCH - Duration::from_secs(1))),
            Some(0)
        );
    }

    #[test]
    fn the_kernel_never_caches_an_entry() {
        assert_eq!(TTL, Duration::ZERO);
    }

    /// The open flag values of Linux, written out so that the test does not rest on a library.
    mod libc_flags {
        pub(super) const O_RDONLY: i32 = 0;
        pub(super) const O_WRONLY: i32 = 1;
        pub(super) const O_RDWR: i32 = 2;
        pub(super) const O_TRUNC: i32 = 0o1000;
    }
}
