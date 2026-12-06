//! Test doubles for the handlers: an in-memory vault that follows the engine's rules for
//! commits, and a policy the tests steer. Neither is production code.
#![allow(dead_code, reason = "each test file uses some of the helpers")]
#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::type_complexity,
    reason = "a test double"
)]

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_fs::attr::Attr;
use crypthix_fs::backend::{Change, Child, FsBackend, NodeKind, Stat};
use crypthix_fs::decision::{Caller, Decision, Operation, PathClass, Verdict};
use crypthix_fs::errno::Errno;
use crypthix_fs::handlers::{FsConfig, FsCore, OpenFlags};

pub(crate) const OWNER: u32 = 1000;
pub(crate) const NOW: u64 = 1_800_000_000_000_000_000;

pub(crate) fn owner() -> Caller {
    Caller {
        pid: 4242,
        uid: OWNER,
        gid: OWNER,
    }
}

pub(crate) fn stranger() -> Caller {
    Caller {
        pid: 4243,
        uid: OWNER + 1,
        gid: OWNER,
    }
}

#[derive(Clone)]
pub(crate) enum Node {
    File {
        data: Vec<u8>,
        secret: bool,
        mode: u16,
        mtime_ns: u64,
    },
    Dir,
    Link(Vec<u8>),
}

#[derive(Default)]
pub(crate) struct MemBackend {
    nodes: Mutex<BTreeMap<Vec<u8>, Node>>,
    pub(crate) commits: Mutex<Vec<Vec<String>>>,
    pub(crate) fail_next: AtomicBool,
    /// Set: every commit fails, as when the vault is behind or gone.
    pub(crate) down: AtomicBool,
    /// How many commits were asked for, landed or not.
    pub(crate) attempts: AtomicUsize,
    /// A path the vault refuses: a commit that puts it fails whole.
    pub(crate) poison: Mutex<Option<Vec<u8>>>,
    /// The most changes one commit may hold, like the channel's limit; 0 is no limit.
    pub(crate) max_changes: AtomicUsize,
    pub(crate) stats: AtomicUsize,
    pub(crate) reads: AtomicUsize,
    pub(crate) lists: AtomicUsize,
    /// Bumped by every change to the nodes, like the vault's root sequence.
    pub(crate) generation: AtomicU64,
}

fn parent_of(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|b| *b == b'/')
        .map_or(&b""[..], |i| &path[..i])
}

fn name_of(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|b| *b == b'/')
        .map_or(path, |i| &path[i + 1..])
}

impl MemBackend {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn put_file(&self, path: &str, data: &[u8], secret: bool) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.ensure_parents(path.as_bytes());
        self.nodes.lock().unwrap().insert(
            path.as_bytes().to_vec(),
            Node::File {
                data: data.to_vec(),
                secret,
                mode: 0o640,
                mtime_ns: 5,
            },
        );
    }

    pub(crate) fn put_dir(&self, path: &str) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.ensure_parents(path.as_bytes());
        self.nodes
            .lock()
            .unwrap()
            .insert(path.as_bytes().to_vec(), Node::Dir);
    }

    fn ensure_parents(&self, path: &[u8]) {
        let mut nodes = self.nodes.lock().unwrap();
        let mut at = 0;
        while let Some(i) = path[at..].iter().position(|b| *b == b'/') {
            nodes.entry(path[..at + i].to_vec()).or_insert(Node::Dir);
            at += i + 1;
        }
    }

    pub(crate) fn file(&self, path: &str) -> Option<Vec<u8>> {
        match self.nodes.lock().unwrap().get(path.as_bytes()) {
            Some(Node::File { data, .. }) => Some(data.clone()),
            _ => None,
        }
    }

    pub(crate) fn node(&self, path: &str) -> Option<Node> {
        self.nodes.lock().unwrap().get(path.as_bytes()).cloned()
    }

    pub(crate) fn remove_for_test(&self, path: &str) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.nodes.lock().unwrap().remove(path.as_bytes());
    }

    pub(crate) fn exists(&self, path: &str) -> bool {
        self.nodes.lock().unwrap().contains_key(path.as_bytes())
    }

    pub(crate) fn commit_count(&self) -> usize {
        self.commits.lock().unwrap().len()
    }

    pub(crate) fn last_commit(&self) -> Vec<String> {
        self.commits
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn backend_calls(&self) -> usize {
        self.stats.load(Ordering::SeqCst)
            + self.reads.load(Ordering::SeqCst)
            + self.lists.load(Ordering::SeqCst)
            + self.commit_count()
    }
}

fn apply(nodes: &mut BTreeMap<Vec<u8>, Node>, change: Change<'_>) -> Result<String, Errno> {
    fn parents(nodes: &mut BTreeMap<Vec<u8>, Node>, path: &[u8]) -> Result<(), Errno> {
        let mut at = 0;
        while let Some(i) = path[at..].iter().position(|b| *b == b'/') {
            match nodes.entry(path[..at + i].to_vec()).or_insert(Node::Dir) {
                Node::Dir => {}
                _ => return Err(Errno::ENOTDIR),
            }
            at += i + 1;
        }
        Ok(())
    }
    match change {
        Change::Put {
            path,
            secret,
            mode,
            mtime_ns,
            mut content,
        } => {
            parents(nodes, &path)?;
            match nodes.get(&path) {
                Some(Node::Dir) => return Err(Errno::EISDIR),
                Some(Node::Link(_)) => return Err(Errno::EEXIST),
                Some(Node::File { secret: was, .. }) if *was != secret => {
                    return Err(Errno::EINVAL);
                }
                _ => {}
            }
            let mut data = Vec::new();
            content.read_to_end(&mut data).map_err(|_| Errno::EIO)?;
            let label = format!(
                "put:{}:{}:{:o}:{}:{}",
                String::from_utf8_lossy(&path),
                if secret { "secret" } else { "ordinary" },
                mode,
                mtime_ns,
                data.len()
            );
            nodes.insert(
                path,
                Node::File {
                    data,
                    secret,
                    mode,
                    mtime_ns,
                },
            );
            Ok(label)
        }
        Change::Mkdir(path) => {
            parents(nodes, &path)?;
            if nodes.contains_key(&path) {
                return Err(Errno::EEXIST);
            }
            let label = format!("mkdir:{}", String::from_utf8_lossy(&path));
            nodes.insert(path, Node::Dir);
            Ok(label)
        }
        Change::Symlink { path, target } => {
            parents(nodes, &path)?;
            if nodes.contains_key(&path) {
                return Err(Errno::EEXIST);
            }
            let label = format!("symlink:{}", String::from_utf8_lossy(&path));
            nodes.insert(path, Node::Link(target));
            Ok(label)
        }
        Change::Remove(path) => {
            let label = format!("remove:{}", String::from_utf8_lossy(&path));
            let prefix = [path.as_slice(), b"/"].concat();
            match nodes.get(&path) {
                None => return Err(Errno::ENOENT),
                Some(Node::Dir) if nodes.keys().any(|k| k.starts_with(&prefix)) => {
                    return Err(Errno::ENOTEMPTY);
                }
                _ => {}
            }
            nodes.remove(&path);
            Ok(label)
        }
        Change::Rename { from, to } => {
            let label = format!(
                "rename:{}:{}",
                String::from_utf8_lossy(&from),
                String::from_utf8_lossy(&to)
            );
            if !nodes.contains_key(&from) {
                return Err(Errno::ENOENT);
            }
            if nodes.contains_key(&to) {
                return Err(Errno::EEXIST);
            }
            let prefix = [to.as_slice(), b"/"].concat();
            if prefix.starts_with(&[from.as_slice(), b"/"].concat()) {
                return Err(Errno::EINVAL);
            }
            parents(nodes, &to)?;
            let below = [from.as_slice(), b"/"].concat();
            let moved: Vec<Vec<u8>> = nodes
                .keys()
                .filter(|k| **k == from || k.starts_with(&below))
                .cloned()
                .collect();
            for key in moved {
                let node = nodes.remove(&key).unwrap();
                let mut new = to.clone();
                new.extend_from_slice(&key[from.len()..]);
                nodes.insert(new, node);
            }
            Ok(label)
        }
        Change::Retag {
            path,
            mode,
            mtime_ns,
        } => match nodes.get_mut(&path) {
            Some(Node::File {
                mode: m,
                mtime_ns: t,
                ..
            }) => {
                *m = mode;
                *t = mtime_ns;
                Ok(format!(
                    "retag:{}:{:o}:{}",
                    String::from_utf8_lossy(&path),
                    mode,
                    mtime_ns
                ))
            }
            Some(_) => Err(Errno::EINVAL),
            None => Err(Errno::ENOENT),
        },
        _ => Err(Errno::ENOSYS),
    }
}

/// The backend the handlers get: a handle to the shared in-memory vault.
pub(crate) struct Shared(pub Arc<MemBackend>);

impl std::ops::Deref for Shared {
    type Target = MemBackend;
    fn deref(&self) -> &MemBackend {
        &self.0
    }
}

impl FsBackend for Shared {
    fn generation(&self) -> Option<u64> {
        Some(self.generation.load(Ordering::SeqCst))
    }

    fn stat(&self, path: &[u8]) -> Result<Option<Stat>, Errno> {
        self.stats.fetch_add(1, Ordering::SeqCst);
        if path.is_empty() {
            return Ok(Some(Stat {
                kind: NodeKind::Dir,
                size: 0,
                secret: false,
                mode: None,
                mtime_ns: None,
            }));
        }
        Ok(self.nodes.lock().unwrap().get(path).map(|node| match node {
            Node::File {
                data,
                secret,
                mode,
                mtime_ns,
            } => Stat {
                kind: NodeKind::File,
                size: data.len() as u64,
                secret: *secret,
                mode: Some(*mode),
                mtime_ns: Some(*mtime_ns),
            },
            Node::Dir => Stat {
                kind: NodeKind::Dir,
                size: 0,
                secret: false,
                mode: None,
                mtime_ns: None,
            },
            Node::Link(target) => Stat {
                kind: NodeKind::Symlink,
                size: target.len() as u64,
                secret: false,
                mode: None,
                mtime_ns: None,
            },
        }))
    }

    fn children(&self, dir: &[u8], after: Option<&[u8]>, max: usize) -> Result<Vec<Child>, Errno> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        let nodes = self.nodes.lock().unwrap();
        let mut out: Vec<Child> = nodes
            .iter()
            .filter(|(path, _)| {
                !path.is_empty() && parent_of(path) == dir && path.as_slice() != dir
            })
            .map(|(path, node)| Child {
                name: name_of(path).to_vec(),
                kind: match node {
                    Node::File { .. } => NodeKind::File,
                    Node::Dir => NodeKind::Dir,
                    Node::Link(_) => NodeKind::Symlink,
                },
            })
            .filter(|child| after.is_none_or(|a| child.name.as_slice() > a))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out.truncate(max);
        Ok(out)
    }

    fn read(&self, path: &[u8], offset: u64, len: usize) -> Result<SecretBuf, Errno> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        match self.nodes.lock().unwrap().get(path) {
            Some(Node::File { data, .. }) => {
                let start = usize::try_from(offset)
                    .unwrap_or(usize::MAX)
                    .min(data.len());
                let end = (start + len).min(data.len());
                SecretBuf::try_copy_from(&data[start..end]).map_err(|_| Errno::ENOMEM)
            }
            Some(_) => Err(Errno::EINVAL),
            None => Err(Errno::ENOENT),
        }
    }

    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        match self.nodes.lock().unwrap().get(path) {
            Some(Node::Link(target)) => Ok(target.clone()),
            Some(_) => Err(Errno::EINVAL),
            None => Err(Errno::ENOENT),
        }
    }

    fn commit(&self, changes: Vec<Change<'_>>) -> Result<(), Errno> {
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(Errno::EIO);
        }
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(Errno::EIO);
        }
        let limit = self.max_changes.load(Ordering::SeqCst);
        if limit > 0 && changes.len() > limit {
            return Err(Errno::EIO);
        }
        if let Some(poison) = self.poison.lock().unwrap().as_ref()
            && changes
                .iter()
                .any(|c| matches!(c, Change::Put { path, .. } if path == poison))
        {
            return Err(Errno::EIO);
        }
        let mut nodes = self.nodes.lock().unwrap();
        let mut staged = nodes.clone();
        let mut labels = Vec::new();
        for change in changes {
            labels.push(apply(&mut staged, change)?);
        }
        *nodes = staged;
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.commits.lock().unwrap().push(labels);
        Ok(())
    }
}

/// A policy the tests steer: it records every question and answers from its rules.
#[derive(Default)]
pub(crate) struct Policy {
    /// Paths (prefixes) a verdict applies to, for the operations listed (empty: all).
    rules: Mutex<Vec<(Vec<u8>, Vec<Operation>, Verdict)>>,
    pub(crate) log: Mutex<Vec<(Vec<u8>, Operation, u32)>>,
    pub(crate) changed: AtomicUsize,
    /// The questions a request held open for the user's answer asked.
    pub(crate) waited: Mutex<Vec<(Vec<u8>, Operation)>>,
    /// What a held-open question ends with, by path; a path not listed gets the rules' answer.
    pub(crate) answers: Mutex<Vec<(Vec<u8>, Verdict)>>,
    /// When set, a held-open question parks until something is sent: the user has not answered.
    pub(crate) gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    /// Set while a held-open question is parked.
    pub(crate) parked: AtomicUsize,
    /// What the mount told the policy about writes: path, offset, data, the first bytes the
    /// file had.
    #[allow(clippy::type_complexity, reason = "a test record")]
    pub(crate) observed: Mutex<Vec<(Vec<u8>, u64, Vec<u8>, u8)>>,
}

impl Policy {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn rule(&self, prefix: &str, ops: &[Operation], verdict: Verdict) {
        self.rules
            .lock()
            .unwrap()
            .push((prefix.as_bytes().to_vec(), ops.to_vec(), verdict));
    }

    pub(crate) fn clear_log(&self) {
        self.log.lock().unwrap().clear();
    }

    pub(crate) fn asked(&self) -> Vec<(String, Operation)> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .map(|(p, o, _)| (String::from_utf8_lossy(p).into_owned(), *o))
            .collect()
    }
}

/// The policy the handlers get: a handle to the shared test policy.
pub(crate) struct Steered(pub Arc<Policy>);

impl std::ops::Deref for Steered {
    type Target = Policy;
    fn deref(&self) -> &Policy {
        &self.0
    }
}

impl Decision for Steered {
    fn decide(&self, caller: &Caller, path: &[u8], operation: Operation) -> Verdict {
        self.log
            .lock()
            .unwrap()
            .push((path.to_vec(), operation, caller.uid));
        for (prefix, ops, verdict) in self.rules.lock().unwrap().iter() {
            let covers = path == prefix.as_slice()
                || path.starts_with(&[prefix.as_slice(), b"/"].concat())
                || prefix.is_empty();
            if covers && (ops.is_empty() || ops.contains(&operation)) {
                return *verdict;
            }
        }
        Verdict::Allow
    }

    fn decide_waiting(&self, caller: &Caller, path: &[u8], operation: Operation) -> Verdict {
        self.waited.lock().unwrap().push((path.to_vec(), operation));
        self.parked
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(gate) = self.gate.lock().unwrap().as_ref() {
            let _ = gate.recv();
        }
        let answer = self
            .answers
            .lock()
            .unwrap()
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, v)| *v);
        answer.unwrap_or_else(|| self.decide(caller, path, operation))
    }

    /// The code of a start is its first byte, so a test can tell what a file started as.
    fn format_of(&self, head: &[u8]) -> u8 {
        head.first().copied().unwrap_or(0)
    }

    fn observe_write(&self, _: &Caller, path: &[u8], offset: u64, data: &[u8], old_format: u8) {
        self.observed
            .lock()
            .unwrap()
            .push((path.to_vec(), offset, data.to_vec(), old_format));
    }

    fn class_of(&self, path: &[u8]) -> PathClass {
        let name = name_of(path);
        if name.starts_with(b".env") || name.ends_with(b".pem") {
            PathClass::Secret
        } else {
            PathClass::Ordinary
        }
    }
}

pub(crate) fn clock() -> u64 {
    NOW
}

pub(crate) const BLOCK: usize = 4096;

pub(crate) fn config() -> FsConfig {
    FsConfig {
        owner_uid: OWNER,
        owner_gid: OWNER,
        block: BLOCK,
        staging_bytes: 64 * BLOCK as u64,
        max_file: 1 << 30,
        clock,
        group: crypthix_fs::handlers::GroupCommit::OFF,
    }
}

pub(crate) type Fs = FsCore<Shared, Steered>;

pub(crate) struct Rig {
    pub(crate) fs: Fs,
    pub(crate) backend: Arc<MemBackend>,
    pub(crate) policy: Arc<Policy>,
}

pub(crate) fn rig() -> Rig {
    rig_with(config())
}

pub(crate) fn rig_with(config: FsConfig) -> Rig {
    let backend = MemBackend::new();
    let policy = Policy::new();
    let fs = FsCore::new(Shared(backend.clone()), Steered(policy.clone()), config);
    Rig {
        fs,
        backend,
        policy,
    }
}

pub(crate) const ROOT: u64 = 1;

impl Rig {
    pub(crate) fn lookup(&self, parent: u64, name: &str) -> u64 {
        self.fs
            .lookup(&owner(), parent, name.as_bytes())
            .expect("lookup")
            .ino
    }

    /// The inode of a path, looked up component by component.
    pub(crate) fn ino(&self, path: &str) -> u64 {
        path.split('/')
            .fold(ROOT, |parent, name| self.lookup(parent, name))
    }

    pub(crate) fn open(&self, path: &str, write: bool) -> u64 {
        let ino = self.ino(path);
        self.fs
            .open(
                &owner(),
                ino,
                OpenFlags {
                    write,
                    truncate: false,
                },
            )
            .expect("open")
            .fh
    }

    pub(crate) fn read_all(&self, fh: u64, len: u32) -> Vec<u8> {
        self.fs
            .read(&owner(), fh, 0, len)
            .expect("read")
            .as_slice()
            .to_vec()
    }

    pub(crate) fn attr(&self, path: &str) -> Attr {
        self.fs.getattr(&owner(), self.ino(path)).expect("getattr")
    }
}

/// The test policy's verdicts and the real policy's classes, mapped as the daemon maps them: for
/// the tests that look at what a copy of a secret is made as (A9).
pub(crate) struct Real {
    verdicts: Steered,
    policy: crypthix_policy::rules::Policy,
}

impl Real {
    pub(crate) fn new(verdicts: Steered, policy: crypthix_policy::rules::Policy) -> Self {
        Self { verdicts, policy }
    }
}

impl Decision for Real {
    fn decide(&self, caller: &Caller, path: &[u8], operation: Operation) -> Verdict {
        self.verdicts.decide(caller, path, operation)
    }

    fn class_of(&self, path: &[u8]) -> PathClass {
        use crypthix_policy::rules::{NormalPath, PathClass as Class};
        match NormalPath::parse(path).map(|p| self.policy.class_of(&p)) {
            Ok(Class::Ordinary | Class::Uncompressed) => PathClass::Ordinary,
            _ => PathClass::Secret,
        }
    }
}
