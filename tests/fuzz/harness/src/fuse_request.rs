//! The requests of the kernel's file-system protocol (M-29, T-39, M-23, M-15): a script of
//! requests, each with names, sizes, offsets and a caller chosen by the input, run against the
//! handlers over an in-memory vault. No input panics or allocates past a bound; a name, path,
//! size or offset that breaks a limit never reaches the vault or the policy; a caller that is not
//! the owner is refused before the policy or the vault is touched; a read never returns more than
//! was asked.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crypthix_core::index::IndexPath;
use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_fs::attr::SetAttr;
use crypthix_fs::backend::{Change, Child, FsBackend, NodeKind, Stat};
use crypthix_fs::decision::{Caller, Decision, Operation, PathClass, Verdict};
use crypthix_fs::errno::Errno;
use crypthix_fs::handlers::{Existing, FsConfig, FsCore, OpenFlags};

const OWNER: u32 = 1000;
const BLOCK: usize = 4096;
/// The most requests one input runs.
const MAX_REQUESTS: usize = 96;

struct Script<'a>(&'a [u8]);

impl<'a> Script<'a> {
    fn done(&self) -> bool {
        self.0.is_empty()
    }

    fn u8(&mut self) -> u8 {
        let Some((first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *first
    }

    fn u64(&mut self) -> u64 {
        (0..8).fold(0, |n, _| (n << 8) | u64::from(self.u8()))
    }

    /// Up to `max` bytes, the length from the input: names with `/`, NUL and dots included.
    fn bytes(&mut self, max: usize) -> &'a [u8] {
        let n = (usize::from(self.u8()) << 8 | usize::from(self.u8())) % (max + 1);
        let n = n.min(self.0.len());
        let (taken, rest) = self.0.split_at(n);
        self.0 = rest;
        taken
    }
}

fn valid_path(path: &[u8]) -> bool {
    path.is_empty() || IndexPath::try_new(path).is_ok()
}

type Nodes = BTreeMap<Vec<u8>, (NodeKind, Vec<u8>)>;

#[derive(Default)]
struct Vault {
    nodes: Mutex<Nodes>,
    touched: AtomicUsize,
}

impl Vault {
    fn touch(&self, path: &[u8]) {
        assert!(valid_path(path), "a path the vault refuses reached it");
        self.touched.fetch_add(1, Ordering::SeqCst);
    }
}

fn parent(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|b| *b == b'/')
        .map_or(&b""[..], |i| &path[..i])
}

impl FsBackend for &Vault {
    fn stat(&self, path: &[u8]) -> Result<Option<Stat>, Errno> {
        self.touch(path);
        let nodes = self.nodes.lock().map_err(|_| Errno::EIO)?;
        if path.is_empty() {
            return Ok(Some(Stat {
                kind: NodeKind::Dir,
                size: 0,
                secret: false,
                mode: None,
                mtime_ns: None,
            }));
        }
        Ok(nodes.get(path).map(|(kind, data)| Stat {
            kind: *kind,
            size: data.len() as u64,
            secret: false,
            mode: Some(0o644),
            mtime_ns: Some(1),
        }))
    }

    fn children(&self, dir: &[u8], after: Option<&[u8]>, max: usize) -> Result<Vec<Child>, Errno> {
        self.touch(dir);
        let nodes = self.nodes.lock().map_err(|_| Errno::EIO)?;
        let mut out: Vec<Child> = nodes
            .iter()
            .filter(|(p, _)| parent(p) == dir && p.as_slice() != dir)
            .map(|(p, (kind, _))| Child {
                name: p[if dir.is_empty() { 0 } else { dir.len() + 1 }..].to_vec(),
                kind: *kind,
            })
            .filter(|c| after.is_none_or(|a| c.name.as_slice() > a))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out.truncate(max);
        Ok(out)
    }

    fn read(&self, path: &[u8], offset: u64, len: usize) -> Result<SecretBuf, Errno> {
        self.touch(path);
        let nodes = self.nodes.lock().map_err(|_| Errno::EIO)?;
        let (_, data) = nodes.get(path).ok_or(Errno::ENOENT)?;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let end = start.saturating_add(len).min(data.len());
        SecretBuf::try_copy_from(&data[start..end]).map_err(|_| Errno::ENOMEM)
    }

    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        self.touch(path);
        match self.nodes.lock().map_err(|_| Errno::EIO)?.get(path) {
            Some((NodeKind::Symlink, target)) => Ok(target.clone()),
            _ => Err(Errno::EINVAL),
        }
    }

    fn commit(&self, changes: Vec<Change<'_>>) -> Result<(), Errno> {
        use std::io::Read;
        let mut nodes = self.nodes.lock().map_err(|_| Errno::EIO)?;
        let mut staged = nodes.clone();
        for change in changes {
            match change {
                Change::Put {
                    path, mut content, ..
                } => {
                    self.touch(&path);
                    let mut data = Vec::new();
                    content.read_to_end(&mut data).map_err(|_| Errno::EIO)?;
                    staged.insert(path, (NodeKind::File, data));
                }
                Change::Retag { path, .. } => {
                    self.touch(&path);
                    if !staged.contains_key(&path) {
                        return Err(Errno::ENOENT);
                    }
                }
                Change::Mkdir(path) => {
                    self.touch(&path);
                    staged.insert(path, (NodeKind::Dir, Vec::new()));
                }
                Change::Symlink { path, target } => {
                    self.touch(&path);
                    staged.insert(path, (NodeKind::Symlink, target));
                }
                Change::Remove(path) => {
                    self.touch(&path);
                    staged.remove(&path).ok_or(Errno::ENOENT)?;
                }
                Change::Rename { from, to } => {
                    self.touch(&from);
                    self.touch(&to);
                    let below = [from.as_slice(), b"/"].concat();
                    let moved: Vec<Vec<u8>> = staged
                        .keys()
                        .filter(|k| **k == from || k.starts_with(&below))
                        .cloned()
                        .collect();
                    if moved.is_empty() || staged.contains_key(&to) {
                        return Err(Errno::EEXIST);
                    }
                    for key in moved {
                        let node = staged.remove(&key).ok_or(Errno::EIO)?;
                        staged.insert([to.as_slice(), &key[from.len()..]].concat(), node);
                    }
                }
                _ => return Err(Errno::EINVAL),
            }
        }
        *nodes = staged;
        Ok(())
    }
}

/// Every question is recorded; a policy decided by the path's first byte.
#[derive(Default)]
struct Policy {
    asked: Mutex<Vec<(Vec<u8>, u32)>>,
}

impl Decision for &Policy {
    fn decide(&self, caller: &Caller, path: &[u8], _operation: Operation) -> Verdict {
        assert_eq!(
            caller.uid, OWNER,
            "the policy was asked for a caller that is not the owner"
        );
        assert!(
            valid_path(path),
            "a path the vault refuses reached the policy"
        );
        if let Ok(mut asked) = self.asked.lock() {
            asked.push((path.to_vec(), caller.uid));
        }
        match path.first().copied().unwrap_or(b'a') % 5 {
            0 => Verdict::Deny,
            1 => Verdict::Ask,
            _ => Verdict::Allow,
        }
    }

    fn class_of(&self, path: &[u8]) -> PathClass {
        if path.first() == Some(&b'.') {
            PathClass::Secret
        } else {
            PathClass::Ordinary
        }
    }
}

fn clock() -> u64 {
    1_800_000_000_000_000_000
}

/// Runs the script.
///
/// # Panics
///
/// When a property fails: that is the finding.
#[allow(clippy::too_many_lines, reason = "one table of requests")]
pub fn fuse_request(data: &[u8]) {
    let vault = Vault::default();
    let policy = Policy::default();
    let fs = FsCore::new(
        &vault,
        &policy,
        FsConfig {
            owner_uid: OWNER,
            owner_gid: OWNER,
            block: BLOCK,
            staging_bytes: 16 * BLOCK as u64,
            max_file: 1 << 20,
            clock,
            group: crypthix_fs::handlers::GroupCommit::OFF,
        },
    );
    let mut script = Script(data);
    let mut inos: Vec<u64> = vec![1];
    let mut files: Vec<u64> = Vec::new();
    let mut dirs: Vec<u64> = Vec::new();
    for _ in 0..MAX_REQUESTS {
        if script.done() {
            break;
        }
        let op = script.u8() % 17;
        let who_byte = script.u8();
        let foreign = who_byte.is_multiple_of(6);
        let caller = Caller {
            pid: if who_byte.is_multiple_of(11) { 0 } else { 7 },
            uid: if foreign { OWNER + 1 } else { OWNER },
            gid: OWNER,
        };
        let refused_for_caller = foreign || caller.pid == 0;
        let calls = (
            vault.touched.load(Ordering::SeqCst),
            policy.asked.lock().map_or(0, |a| a.len()),
        );
        let pick = |list: &[u64], selector: u8| -> u64 {
            if selector.is_multiple_of(8) || list.is_empty() {
                u64::from(selector)
            } else {
                list[usize::from(selector) % list.len()]
            }
        };
        let (ino_sel, other_sel) = (script.u8(), script.u8());
        let ino = pick(&inos, ino_sel);
        let outcome: Result<(), Errno> = match op {
            0 => fs
                .lookup(&caller, ino, script.bytes(300))
                .map(|e| inos.push(e.ino)),
            1 => fs.getattr(&caller, ino).map(|_| ()),
            2 => fs
                .create(
                    &caller,
                    ino,
                    script.bytes(300),
                    0o600,
                    if other_sel.is_multiple_of(2) {
                        Existing::Refuse
                    } else {
                        Existing::Open
                    },
                )
                .map(|(e, o)| {
                    inos.push(e.ino);
                    files.push(o.fh);
                }),
            3 => fs
                .mkdir(&caller, ino, script.bytes(300))
                .map(|e| inos.push(e.ino)),
            4 => fs.unlink(&caller, ino, script.bytes(300)),
            5 => fs.rmdir(&caller, ino, script.bytes(300)),
            6 => {
                let (name, new_name) = (script.bytes(40), script.bytes(40));
                fs.rename(
                    &caller,
                    ino,
                    name,
                    pick(&inos, other_sel),
                    new_name,
                    u32::from(script.u8() % 8),
                )
            }
            7 => fs
                .open(
                    &caller,
                    ino,
                    OpenFlags {
                        write: other_sel.is_multiple_of(2),
                        truncate: other_sel.is_multiple_of(5),
                    },
                )
                .map(|o| files.push(o.fh)),
            8 => {
                let (offset, size) = (
                    script.u64(),
                    u32::from_be_bytes([script.u8(), script.u8(), script.u8(), script.u8()]),
                );
                fs.read(&caller, pick(&files, other_sel), offset, size)
                    .map(|bytes| {
                        assert!(
                            bytes.as_slice().len() <= size as usize,
                            "a read returned more than was asked"
                        );
                        assert!(
                            bytes.as_slice().len() <= 1 << 20,
                            "a read returned more than the limit"
                        );
                    })
            }
            9 => {
                let offset = script.u64();
                let payload = script.bytes(255);
                fs.write(&caller, pick(&files, other_sel), offset, payload)
                    .map(|n| assert_eq!(n, payload.len()))
            }
            10 => fs.flush(&caller, pick(&files, other_sel)),
            11 => fs.release(pick(&files, other_sel)),
            12 => fs
                .setattr(
                    &caller,
                    ino,
                    &SetAttr {
                        mode: Some(u16::from(other_sel) * 41),
                        size: (other_sel.is_multiple_of(3)).then(|| script.u64()),
                        mtime_ns: None,
                    },
                )
                .map(|_| ()),
            13 => fs.opendir(&caller, ino).and_then(|fh| {
                let items = fs.readdir(&caller, fh, u64::from(other_sel), 64)?;
                for item in &items {
                    assert!(
                        !item.name.contains(&b'/') && !item.name.contains(&0),
                        "a listed name with / or NUL"
                    );
                }
                fs.releasedir(fh);
                dirs.push(fh);
                Ok(())
            }),
            14 => fs
                .symlink(&caller, ino, script.bytes(300), script.bytes(255))
                .map(|e| inos.push(e.ino)),
            15 => fs.getxattr(&caller, ino, script.bytes(300)).map(|_| ()),
            _ => fs.listxattr(&caller, ino).map(|_| ()),
        };
        if refused_for_caller {
            // Refused before the policy or the vault was touched.
            assert_eq!(
                outcome.err(),
                Some(Errno::EACCES),
                "a foreign caller was served"
            );
            assert_eq!(
                (
                    vault.touched.load(Ordering::SeqCst),
                    policy.asked.lock().map_or(0, |a| a.len())
                ),
                calls,
                "a foreign caller reached the policy or the vault"
            );
        }
    }
    // The last act of a mount: nothing written is lost, nothing panics.
    let _ = fs.flush_all();
    let _ = fs.readlink(
        &Caller {
            pid: 1,
            uid: OWNER,
            gid: OWNER,
        },
        2,
    );
}
