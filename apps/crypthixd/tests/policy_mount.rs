//! The mount's decisions end to end, as the mount process makes them: real processes resolved
//! from their process IDs, the policy deciding, the handlers answering what the kernel would be
//! answered, and the vault reached over the channel to the key holder's side. No kernel mount:
//! that runs in the virtual machine at the end of a phase.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_fs::backend::{Change, Child as Entry, FsBackend, NodeKind, Stat};
use crypthix_fs::decision::Caller;
use crypthix_fs::errno::Errno;
use crypthix_fs::handlers::{FsConfig, FsCore, OpenFlags};
use crypthix_fs::remote::{RemoteBackend, serve};
use crypthix_policy::identity::Resolver;
use crypthix_policy::rules::Policy;
use crypthixd::decider::{AskedDecision, answer};
use crypthixd::mount::LIMITS;
use crypthixd::policy::PolicyDecision;

const ROOT: u64 = 1;

/// A vault of two files and their folder, read only, that counts the reads of content.
struct Files {
    files: BTreeMap<&'static [u8], &'static [u8]>,
    reads: Arc<AtomicUsize>,
}

impl FsBackend for Files {
    fn stat(&self, path: &[u8]) -> Result<Option<Stat>, Errno> {
        let dir = Stat {
            kind: NodeKind::Dir,
            size: 0,
            secret: false,
            mode: None,
            mtime_ns: None,
        };
        if path.is_empty() || path == b"docs" {
            return Ok(Some(dir));
        }
        Ok(self.files.get(path).map(|data| Stat {
            kind: NodeKind::File,
            size: data.len() as u64,
            secret: path.ends_with(b".env"),
            mode: Some(0o600),
            mtime_ns: Some(1),
        }))
    }

    fn children(&self, dir: &[u8], after: Option<&[u8]>, max: usize) -> Result<Vec<Entry>, Errno> {
        let names: Vec<Entry> = match dir {
            b"" => vec![Entry {
                name: b"docs".to_vec(),
                kind: NodeKind::Dir,
            }],
            b"docs" => self
                .files
                .keys()
                .map(|path| Entry {
                    name: path[5..].to_vec(),
                    kind: NodeKind::File,
                })
                .collect(),
            _ => return Err(Errno::ENOENT),
        };
        Ok(names
            .into_iter()
            .filter(|c| after.is_none_or(|a| c.name.as_slice() > a))
            .take(max)
            .collect())
    }

    fn read(&self, path: &[u8], offset: u64, len: usize) -> Result<SecretBuf, Errno> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let data = self.files.get(path).ok_or(Errno::ENOENT)?;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let end = start.saturating_add(len).min(data.len());
        SecretBuf::try_copy_from(&data[start..end]).map_err(|_| Errno::ENOMEM)
    }

    fn readlink(&self, _: &[u8]) -> Result<Vec<u8>, Errno> {
        Err(Errno::EINVAL)
    }

    fn commit(&self, _: Vec<Change<'_>>) -> Result<(), Errno> {
        Err(Errno::EIO)
    }
}

struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A `sleep` with a known environment, so the runner's own variables do not flag its launch,
/// once it runs `sleep` and not this test (a resolution in the middle of `exec` is refused).
fn sleeper() -> Reaped {
    let child = Command::new("sleep")
        .arg("30")
        .env_clear()
        .env("PATH", "/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("starts");
    let own = std::fs::read_link("/proc/self/exe").expect("own exe");
    for _ in 0..2000 {
        let link = std::fs::read_link(format!("/proc/{}/exe", child.id())).ok();
        if link.is_some_and(|link| link != own) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    Reaped(child)
}

fn me(pid: u32) -> Caller {
    Caller {
        pid,
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    }
}

#[test]
fn a_program_the_policy_names_is_served_and_another_is_refused_in_the_answer() {
    let allowed = sleeper();
    let identity = Resolver::new()
        .expect("resolver")
        .resolve(allowed.0.id())
        .expect("resolves");
    // `sleep` is given an operand, which the launch check cannot read: a rule may still name
    // it by a system path (M-17), where it is root's and closed to writers, as on most hosts.
    let exe = String::from_utf8(identity.exe_path.clone()).expect("a path in UTF-8");
    let Ok(policy) = Policy::parse(
        format!("version = 1\n[[rule]]\npath = \"**\"\nallow = [\"{exe}\"]\n").as_bytes(),
    ) else {
        let _ = writeln!(
            std::io::stderr(),
            "skipped: {exe} is not a place a rule may name"
        );
        return;
    };
    if !identity.exe_protected {
        let _ = writeln!(
            std::io::stderr(),
            "skipped: {exe} is not root's and closed to writers"
        );
        return;
    }
    let reads = Arc::new(AtomicUsize::new(0));
    let backend = Files {
        files: BTreeMap::from([
            (&b"docs/a.txt"[..], &b"alpha"[..]),
            (&b"docs/.env"[..], &b"SECRET=1"[..]),
        ]),
        reads: Arc::clone(&reads),
    };
    let (mount_end, holder_end) = UnixStream::pair().expect("pair");
    let holder = std::thread::spawn(move || serve(&holder_end, &backend, &LIMITS));
    // The policy decides in the decider, over the mount's channel to it, as in the daemon.
    // The test may itself run inside a coding agent, whose tree would make the sleeper an agent
    // too: the plain rules are what this test is about (the agent tree has tests of its own).
    let decision = PolicyDecision::new(policy.without_agents_for_tests()).expect("decision");
    let (asked, decider_end) = UnixStream::pair().expect("pair");
    std::thread::spawn(move || answer(&decider_end, &decision));
    let fs = FsCore::new(
        RemoteBackend::new(mount_end),
        AskedDecision::over(asked),
        FsConfig {
            owner_uid: me(0).uid,
            owner_gid: me(0).gid,
            block: 4096,
            staging_bytes: 1 << 20,
            max_file: 1 << 20,
            clock: || 1,
            group: crypthix_fs::handlers::GroupCommit::OFF,
        },
    );

    // The program the rule names reads what it is given, secret files included.
    let granted = me(allowed.0.id());
    let docs = fs.lookup(&granted, ROOT, b"docs").expect("looked up").ino;
    for (name, bytes) in [(&b"a.txt"[..], &b"alpha"[..]), (b".env", b"SECRET=1")] {
        let ino = fs.lookup(&granted, docs, name).expect("looked up").ino;
        let fh = fs
            .open(&granted, ino, OpenFlags::default())
            .expect("opens")
            .fh;
        assert_eq!(
            fs.read(&granted, fh, 0, 64).expect("reads").as_slice(),
            bytes
        );
        fs.release(fh).expect("released");
    }
    let file = fs.lookup(&granted, docs, b"a.txt").expect("looked up").ino;
    let before = reads.load(Ordering::SeqCst);

    // This test's own process is named by no rule: `ask`, which is a refusal for every call
    // that does not hold a request open (a prompt is opened only by an `open` the mount waits
    // on). A refused lookup and attribute read look like a missing entry, a refused open is
    // `EACCES`, the root's listing leaves the folder out, and the vault is not read for it.
    let other = me(std::process::id());
    assert_eq!(
        fs.lookup(&other, ROOT, b"docs").map(|_| ()),
        Err(Errno::ENOENT)
    );
    assert_eq!(fs.getattr(&other, docs).map(|_| ()), Err(Errno::ENOENT));
    assert_eq!(
        fs.open(&other, file, OpenFlags::default()).map(|_| ()),
        Err(Errno::EACCES)
    );
    let listing = fs.opendir(&other, ROOT).expect("the root is listed");
    let names: Vec<Vec<u8>> = fs
        .readdir(&other, listing, 0, 16)
        .expect("lists")
        .into_iter()
        .map(|item| item.name)
        .collect();
    assert_eq!(names, [b".".to_vec(), b"..".to_vec()]);
    assert_eq!(reads.load(Ordering::SeqCst), before, "the vault was read");

    // A caller that is gone by the time it is decided is refused.
    let mut gone = Command::new("true").spawn().expect("starts");
    let pid = gone.id();
    gone.wait().expect("reaped");
    assert_eq!(fs.getattr(&me(pid), docs).map(|_| ()), Err(Errno::ENOENT));
    drop(fs);
    assert!(holder.join().expect("joins").is_ok());
}
