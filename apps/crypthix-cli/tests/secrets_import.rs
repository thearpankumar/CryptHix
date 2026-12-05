//! `crypthix secrets import` (U2): a secret file moves into the vault as a secret-class object,
//! is read back and checked, and only then overwritten and removed; whatever stops the work at
//! any step leaves the plaintext or a verified copy, never neither (M-44's rule for the disk).
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use common::{PASSPHRASE, pass, run, target_dir, text, vault, vault_folder};
use crypthix_cli::error::CliError;
use crypthix_cli::secrets_import::{
    BATCH_BYTES, BATCH_FILES, MAX_IMPORT_BYTES, OVERWRITE_WARNING, Outcome, Step, Target, import,
};
use crypthix_cli::session::{Opened, Trust, open_vault, parse_hex16};
use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_core::write::Change;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, RealFs, VaultDir, WriterLock};
use crypthix_testkit::{Fault, FaultBackend, ReadLie};
use crypthix_types::id::VaultId;
use crypthix_vault::read::{FileRead, read_file_of};

const NOW: u64 = 1_700_000_000;

/// A vault opened in this process with the writer lock.
struct Held {
    backend: LocalBackend<RealFs>,
    fs: RealFs,
    opened: Opened,
    // Dropped last: the lock goes after everything that reads or writes.
    lock: WriterLock,
    _dir: VaultDir,
}

fn open(store: &Path) -> Held {
    let folder = vault_folder(store);
    let id = parse_hex16(folder.file_name().and_then(|n| n.to_str()).expect("name")).expect("id");
    let dir = VaultDir::open(&folder).expect("opens");
    let lock = dir.lock_writer().expect("lock");
    let backend = dir.backend();
    let fs = RealFs::new(folder);
    let secret = Passphrase::new_normalized(PASSPHRASE.to_owned()).expect("passphrase");
    let opened = open_vault(
        &backend,
        &fs,
        &VaultId::try_from_bytes(id).expect("vault id"),
        &Credential::Passphrase(&secret),
        &Trust::Strict,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    Held {
        backend,
        fs,
        opened,
        lock,
        _dir: dir,
    }
}

impl Held {
    fn run(
        &mut self,
        root: &Path,
        files: &[PathBuf],
    ) -> (Result<Outcome, CliError>, String, String) {
        self.run_with(root, files, &mut |_| Ok(()))
    }

    fn run_with(
        &mut self,
        root: &Path,
        files: &[PathBuf],
        hook: &mut dyn FnMut(Step) -> Result<(), CliError>,
    ) -> (Result<Outcome, CliError>, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut target = Target {
            backend: &self.backend,
            fs: &self.fs,
            opened: &mut self.opened,
            lock: &self.lock,
        };
        let result = import(&mut target, root, files, NOW, hook, &mut out, &mut err);
        (
            result,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    fn seq(&self) -> u64 {
        self.opened.root.root_seq().get()
    }

    /// What the vault holds at `path`, read through every check, with its class.
    fn get(&self, path: &str) -> Option<(Vec<u8>, FileRead)> {
        let mut sink = Vec::new();
        match read_file_of(
            &self.backend,
            &self.opened.ctx,
            &self.opened.root,
            path,
            &mut sink,
        ) {
            Ok(read) => Some((sink, read)),
            Err(CliError::NotFound(_)) => None,
            Err(other) => panic!("{other}"),
        }
    }

    fn put_ordinary(&mut self, path: &str, bytes: &'static [u8]) {
        let change = Change::PutFile {
            fs_attrs: None,
            path: IndexPath::try_new(path.as_bytes()).expect("path"),
            class: ObjectClass::Ordinary,
            source: Box::new(bytes),
        };
        let landed = crypthix_cli::flow::commit(
            &self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            [change],
            NOW,
        )
        .expect("commits");
        self.opened.root = landed.root;
        self.opened.state = Some(landed.state);
        self.opened.log_tail = landed.log_tail;
    }
}

fn folder(name: &str) -> PathBuf {
    target_dir(name)
}

fn write(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).expect("writes");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode");
}

const KEY: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETBYTES-0123456789\n-----END OPENSSH PRIVATE KEY-----\n";

#[test]
fn a_secret_file_moves_into_the_vault_and_leaves_the_disk() {
    let store = vault("import-one");
    let mut held = open(&store);
    let home = folder("import-one-home");
    fs::create_dir_all(home.join(".ssh")).expect("mkdir");
    let key = home.join(".ssh/id_ed25519");
    write(&key, KEY, 0o600);
    let before = held.seq();

    let (result, out, err) = held.run(&home, std::slice::from_ref(&key));
    assert_eq!(
        result.expect("imports"),
        Outcome {
            imported: 1,
            refused: 0
        }
    );
    assert!(!key.exists(), "the plaintext is gone");
    assert_eq!(held.seq(), before + 1, "one commit");
    let (bytes, read) = held.get(".ssh/id_ed25519").expect("in the vault");
    assert_eq!(bytes, KEY);
    assert_eq!(
        read.class,
        ObjectClass::Secret,
        "secret class, whatever the name"
    );
    assert_eq!(read.length, KEY.len() as u64);

    // The warning says what an overwrite cannot do, and nothing printed holds the secret or
    // names a path.
    for needle in ["SSD", "copy-on-write", "backups", "git history"] {
        assert!(
            out.contains(needle) || err.contains(needle),
            "{needle}: {out} {err}"
        );
    }
    assert!(out.contains(OVERWRITE_WARNING.trim()) || err.contains(OVERWRITE_WARNING.trim()));
    for shown in [&out, &err] {
        assert!(
            !shown.contains("SECRETBYTES") && !shown.contains("id_ed25519"),
            "{shown}"
        );
        assert!(!shown.contains(home.to_str().expect("utf8")), "{shown}");
    }
}

#[test]
fn the_vault_keeps_the_mode_of_a_key_so_that_ssh_accepts_it() {
    let store = vault("import-mode");
    let mut held = open(&store);
    let home = folder("import-mode-home");
    let key = home.join("id_rsa");
    write(&key, KEY, 0o400);
    let (result, ..) = held.run(&home, std::slice::from_ref(&key));
    assert_eq!(result.expect("a read-only file imports").imported, 1);
    assert!(!key.exists());
    // The mode is in the manifest (fs_attrs, format spec 11), where the mount reads it from.
    assert_eq!(held.get("id_rsa").expect("there").1.mode, Some(0o400));
}

#[test]
fn the_plaintext_is_overwritten_before_it_is_removed() {
    let store = vault("import-overwrite");
    let mut held = open(&store);
    let home = folder("import-overwrite-home");
    let key = home.join("k.pem");
    write(&key, KEY, 0o600);
    let mut seen = Vec::new();
    let (result, ..) = held.run_with(&home, std::slice::from_ref(&key), &mut |step| {
        match step {
            Step::Overwritten => {
                let now = fs::read(&key).expect("still there");
                assert_eq!(now.len(), KEY.len());
                assert!(now.iter().all(|b| *b == 0), "zeros, not the key");
            }
            Step::OverwriteHalf => {
                let now = fs::read(&key).expect("still there");
                assert!(now[..KEY.len() / 2].iter().all(|b| *b == 0));
                assert_eq!(&now[KEY.len() / 2..], &KEY[KEY.len() / 2..]);
            }
            Step::Removed => assert!(!key.exists()),
            Step::Committed | Step::ReadBack => assert_eq!(fs::read(&key).expect("there"), KEY),
            Step::Prepared => {}
        }
        seen.push(step);
        Ok(())
    });
    result.expect("imports");
    assert_eq!(
        seen,
        [
            Step::Prepared,
            Step::Committed,
            Step::ReadBack,
            Step::OverwriteHalf,
            Step::Overwritten,
            Step::Removed
        ]
    );
}

fn refused(held: &mut Held, root: &Path, files: &[PathBuf], why: &str) {
    let before = held.seq();
    let (result, _, err) = held.run(root, files);
    let outcome = result.unwrap_or_else(|e| panic!("{why}: {e}"));
    assert_eq!(outcome.imported, 0, "{why}");
    assert_eq!(outcome.refused, files.len(), "{why}: {err}");
    assert_eq!(held.seq(), before, "{why}: nothing was committed");
    for line in err.lines() {
        assert!(
            !line.contains(root.to_str().expect("utf8")),
            "{why}: {line}"
        );
    }
}

#[test]
fn a_link_a_special_file_and_a_foreign_or_oversized_file_are_refused_and_untouched() {
    let store = vault("import-refuse");
    let mut held = open(&store);
    let home = folder("import-refuse-home");

    // A symbolic link, to a file the user owns.
    let real = home.join("real.env");
    write(&real, b"A=1\n", 0o600);
    let link = home.join("link.env");
    symlink(&real, &link).expect("symlink");
    refused(
        &mut held,
        &home,
        std::slice::from_ref(&link),
        "a symbolic link",
    );
    assert!(link.symlink_metadata().expect("link").is_symlink());
    assert_eq!(fs::read(&real).expect("real"), b"A=1\n");

    // A folder, a FIFO and a device.
    let dir = home.join("dir.env");
    fs::create_dir(&dir).expect("dir");
    refused(&mut held, &home, std::slice::from_ref(&dir), "a folder");
    let fifo = home.join("pipe.env");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("mkfifo");
    refused(&mut held, &home, std::slice::from_ref(&fifo), "a FIFO");
    assert!(fifo.exists());
    refused(
        &mut held,
        Path::new("/dev"),
        &[PathBuf::from("/dev/null")],
        "a device",
    );

    // A file another user owns: root's own, readable by everyone.
    assert_ne!(
        fs::metadata("/etc/passwd").expect("meta").uid(),
        rustix::process::geteuid().as_raw()
    );
    refused(
        &mut held,
        Path::new("/etc"),
        &[PathBuf::from("/etc/passwd")],
        "another user's file",
    );

    // A file that is one byte over the limit; the limit itself is taken.
    let big = home.join("big.env");
    write(
        &big,
        &vec![b'x'; usize::try_from(MAX_IMPORT_BYTES).expect("small") + 1],
        0o600,
    );
    refused(
        &mut held,
        &home,
        std::slice::from_ref(&big),
        "one byte over the size limit",
    );
    assert_eq!(fs::metadata(&big).expect("big").len(), MAX_IMPORT_BYTES + 1);

    // A file with a second name keeps its plaintext under that name.
    let first = home.join("first.env");
    write(&first, b"B=2\n", 0o600);
    fs::hard_link(&first, home.join("second.env")).expect("hard link");
    refused(
        &mut held,
        &home,
        std::slice::from_ref(&first),
        "a file with a second name",
    );

    // A file whose size is not what it holds (a file of /proc says 0): it changed or lies.
    refused(
        &mut held,
        Path::new("/proc/self"),
        &[PathBuf::from("/proc/self/status")],
        "a size that lies",
    );
}

#[test]
fn a_file_of_exactly_the_limit_and_an_empty_file_are_taken() {
    let store = vault("import-limit");
    let mut held = open(&store);
    let home = folder("import-limit-home");
    let exact = home.join("exact.key");
    let body = vec![7_u8; usize::try_from(MAX_IMPORT_BYTES).expect("small")];
    write(&exact, &body, 0o600);
    let empty = home.join("empty.env");
    write(&empty, b"", 0o600);
    let (result, ..) = held.run(&home, &[exact.clone(), empty.clone()]);
    assert_eq!(result.expect("imports").imported, 2);
    assert_eq!(held.get("exact.key").expect("there").0, body);
    assert_eq!(held.get("empty.env").expect("there").0, b"");
    assert!(!exact.exists() && !empty.exists());
}

#[test]
fn a_path_outside_the_root_or_with_dots_or_twice_is_refused() {
    let store = vault("import-paths");
    let mut held = open(&store);
    let home = folder("import-paths-home");
    let other = folder("import-paths-other");
    let outside = other.join("x.env");
    write(&outside, b"A=1\n", 0o600);
    refused(
        &mut held,
        &home,
        std::slice::from_ref(&outside),
        "outside the root",
    );
    assert!(outside.exists());
    let inside = home.join("sub/../x.env");
    fs::create_dir_all(home.join("sub")).expect("dir");
    write(&home.join("x.env"), b"A=1\n", 0o600);
    refused(&mut held, &home, &[inside], "a path with ..");
    assert!(home.join("x.env").exists());
    let missing = home.join("nothing.env");
    refused(&mut held, &home, &[missing], "no such file");
    // The same file named twice is one import and one refusal.
    let (result, ..) = held.run(&home, &[home.join("x.env"), home.join("x.env")]);
    let outcome = result.expect("runs");
    assert_eq!((outcome.imported, outcome.refused), (1, 1));
    assert!(!home.join("x.env").exists());
}

#[test]
fn a_vault_path_that_exists_decides_between_finishing_and_refusing() {
    let store = vault("import-existing");
    let mut held = open(&store);
    let home = folder("import-existing-home");

    // Same bytes as a secret: a finished import whose removal did not happen. The file goes, and
    // nothing is committed.
    let same = home.join("same.env");
    write(&same, b"A=1\n", 0o600);
    let (result, ..) = held.run(&home, std::slice::from_ref(&same));
    result.expect("first import");
    write(&same, b"A=1\n", 0o600);
    let seq = held.seq();
    let (result, ..) = held.run(&home, std::slice::from_ref(&same));
    assert_eq!(result.expect("runs").imported, 1);
    assert_eq!(held.seq(), seq, "nothing new to store");
    assert!(!same.exists());

    // Other bytes: refused and left alone, so a half-overwritten file never replaces the copy.
    write(&same, b"A=2\n", 0o600);
    refused(
        &mut held,
        &home,
        std::slice::from_ref(&same),
        "different bytes",
    );
    assert_eq!(fs::read(&same).expect("kept"), b"A=2\n");
    // Zeros and the stored bytes, in any mix, are what an overwrite that stopped leaves: it is
    // finished, since the vault holds every byte that matters.
    write(&same, b"A\0\0\n", 0o600);
    let (result, ..) = held.run(&home, std::slice::from_ref(&same));
    assert_eq!(result.expect("runs").imported, 1);
    assert!(!same.exists());
    assert_eq!(held.get("same.env").expect("kept").0, b"A=1\n");

    // The same bytes at a path of the ordinary class: not a secret yet, so refused too.
    held.put_ordinary("plain.env", b"P=1\n");
    let plain = home.join("plain.env");
    write(&plain, b"P=1\n", 0o600);
    refused(
        &mut held,
        &home,
        std::slice::from_ref(&plain),
        "an ordinary object",
    );
    assert!(plain.exists());
}

/// The invariant after the work stopped at a step, and what a second run does.
#[test]
fn the_work_stopped_at_any_step_leaves_the_plaintext_or_a_verified_copy() {
    let steps = [
        Step::Prepared,
        Step::Committed,
        Step::ReadBack,
        Step::OverwriteHalf,
        Step::Overwritten,
        Step::Removed,
    ];
    for stop in steps {
        let store = vault(&format!("import-crash-{stop:?}"));
        let home = folder(&format!("import-crash-home-{stop:?}"));
        let key = home.join("id_ed25519");
        write(&key, KEY, 0o600);
        {
            let mut held = open(&store);
            let (result, ..) = held.run_with(&home, std::slice::from_ref(&key), &mut |step| {
                if step == stop {
                    Err(CliError::Failed("the process died here".to_owned()))
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err(), "{stop:?}");
        }
        // A restart: open the vault again, as the next command does.
        let mut held = open(&store);
        let vault_copy = held.get("id_ed25519");
        let on_disk = fs::read(&key).ok();
        match (&vault_copy, &on_disk) {
            (Some((bytes, read)), _) => {
                assert_eq!(bytes, KEY, "{stop:?}: the copy in the vault is the key");
                assert_eq!(read.class, ObjectClass::Secret, "{stop:?}");
            }
            (None, Some(disk)) => assert_eq!(disk, KEY, "{stop:?}: no copy, so the file is whole"),
            (None, None) => panic!("{stop:?}: the key is nowhere"),
        }
        if on_disk.as_deref().is_some_and(|disk| disk != KEY) {
            assert!(
                vault_copy.is_some(),
                "{stop:?}: a damaged file needs the copy"
            );
        }
        // Run it again. A whole file finishes; a half-overwritten one is refused and left; a
        // removed one is not there.
        let (result, ..) = held.run(&home, std::slice::from_ref(&key));
        let outcome = result.unwrap_or_else(|e| panic!("{stop:?}: {e}"));
        match stop {
            Step::Removed => assert_eq!(outcome.refused, 1, "{stop:?}: nothing to open"),
            _ => assert_eq!(
                outcome,
                Outcome {
                    imported: 1,
                    refused: 0
                },
                "{stop:?}"
            ),
        }
        assert_eq!(held.get("id_ed25519").expect("kept").0, KEY, "{stop:?}");
        assert!(!key.exists(), "{stop:?}");
    }
}

#[test]
fn a_commit_that_fails_removes_nothing() {
    let store = vault("import-commit-fails");
    let mut held = open(&store);
    let home = folder("import-commit-fails-home");
    held.put_ordinary("a", b"a file where a folder is needed");
    let key = home.join("a/b.env");
    fs::create_dir_all(home.join("a")).expect("dir");
    write(&key, b"K=1\n", 0o600);
    let before = held.seq();
    let (result, ..) = held.run(&home, std::slice::from_ref(&key));
    let error = result.expect_err("the commit is refused, not skipped");
    assert!(!error.to_string().contains("K=1"), "{error}");
    assert_eq!(held.seq(), before);
    assert_eq!(fs::read(&key).expect("kept"), b"K=1\n");
}

/// Imports `count` files of `size` bytes each and returns the number of roots it made.
fn roots_made_for(name: &str, count: usize, size: usize) -> u64 {
    let store = vault(name);
    let mut held = open(&store);
    let home = folder(&format!("{name}-home"));
    let files: Vec<PathBuf> = (0..count)
        .map(|n| {
            let path = home.join(format!("s{n}.env"));
            let mut bytes = format!("N={n}\n").into_bytes();
            bytes.resize(size, b'x');
            write(&path, &bytes, 0o600);
            path
        })
        .collect();
    let before = held.seq();
    let (result, ..) = held.run(&home, &files);
    assert_eq!(result.expect("imports").imported, count);
    for (n, path) in files.iter().enumerate() {
        assert!(!path.exists());
        let (bytes, _) = held.get(&format!("s{n}.env")).expect("there");
        assert!(bytes.starts_with(format!("N={n}\n").as_bytes()));
        assert_eq!(bytes.len(), size);
    }
    held.seq() - before
}

#[test]
fn a_batch_ends_at_exactly_the_file_count_limit() {
    // One commit for the limit, a second for the file above it.
    assert_eq!(roots_made_for("import-count-at", BATCH_FILES, 8), 1);
    assert_eq!(roots_made_for("import-count-over", BATCH_FILES + 1, 8), 2);
}

#[test]
fn a_batch_ends_at_exactly_the_byte_limit() {
    let size = usize::try_from(MAX_IMPORT_BYTES).expect("fits");
    let files = usize::try_from(BATCH_BYTES / MAX_IMPORT_BYTES).expect("fits");
    // The batch ends at the file that reaches the limit; the next file starts another.
    assert_eq!(roots_made_for("import-bytes-at", files, size), 1);
    assert_eq!(roots_made_for("import-bytes-over", files + 1, size), 2);
}

#[test]
fn a_file_changed_in_place_after_it_was_read_is_not_zeroed() {
    let store = vault("import-changed");
    let mut held = open(&store);
    let home = folder("import-changed-home");
    let key = home.join("credentials");
    write(&key, KEY, 0o600);
    let newer: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----\nREFRESHED-1-0123456789\n-----END OPENSSH PRIVATE KEY-----\n";
    assert_eq!(newer.len(), KEY.len(), "the same inode and size");
    let (result, _, err) = held.run_with(&home, std::slice::from_ref(&key), &mut |step| {
        if step == Step::ReadBack {
            // A token refresh: the same file, the same inode, other bytes.
            let mut file = fs::OpenOptions::new()
                .write(true)
                .open(&key)
                .expect("opens");
            std::io::Write::write_all(&mut file, newer).expect("writes");
        }
        Ok(())
    });
    let error = result.expect_err("the import stops");
    assert!(
        error.to_string().contains("changed after it was read"),
        "{error}"
    );
    assert_eq!(
        fs::read(&key).expect("kept"),
        newer,
        "the newer bytes are not zeroed or removed"
    );
    assert!(!err.contains("REFRESHED"), "{err}");
}

#[test]
fn a_vault_that_does_not_read_back_as_the_file_removes_nothing() {
    let lies = [
        ReadLie::Flip,
        ReadLie::Short,
        ReadLie::Empty,
        ReadLie::Missing,
        ReadLie::Fail,
        ReadLie::Stale,
        ReadLie::Replay,
    ];
    // A run that tells no lie shows how many reads the commit made; the read-back is the next.
    let reads_before_read_back = |name: &str, fault: Fault| {
        let store = vault(name);
        let mut held = open(&store);
        let home = folder(&format!("{name}-home"));
        let key = home.join("id_ed25519");
        write(&key, KEY, 0o600);
        let faulty = FaultBackend::new(LocalBackend::new(RealFs::new(vault_folder(&store))), fault);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut at = None;
        let mut target = Target {
            backend: &faulty,
            fs: &held.fs,
            opened: &mut held.opened,
            lock: &held.lock,
        };
        let result = import(
            &mut target,
            &home,
            std::slice::from_ref(&key),
            NOW,
            &mut |step| {
                if step == Step::Committed && at.is_none() {
                    at = Some(faulty.reads());
                }
                Ok(())
            },
            &mut out,
            &mut err,
        );
        (result, at.expect("committed"), faulty.applied(), key, held)
    };
    let (result, reads, ..) = reads_before_read_back("import-lie-count", Fault::None);
    assert_eq!(result.expect("imports").imported, 1);
    for lie in lies {
        let (result, _, applied, key, held) =
            reads_before_read_back(&format!("import-lie-{lie:?}"), Fault::ReadLieAt(reads, lie));
        assert!(applied, "{lie:?}: the lie was told at the read-back");
        assert!(result.is_err(), "{lie:?}: the import stops");
        assert_eq!(
            fs::read(&key).expect("kept"),
            KEY,
            "{lie:?}: nothing was removed"
        );
        assert_eq!(
            held.get("id_ed25519").expect("the copy is there").0,
            KEY,
            "{lie:?}"
        );
    }
}

#[test]
fn the_program_imports_directly_and_never_asks_the_daemon() {
    let store = vault("import-process");
    let home = folder("import-process-home");
    let key = home.join(".env");
    write(&key, b"TOKEN=abc123\n", 0o600);
    let root = format!("--root={}", home.display());
    let bogus = home.join("no-daemon.sock");
    let ran = run(
        &store,
        &[
            "--socket",
            bogus.to_str().expect("utf8"),
            "secrets",
            "import",
            &root,
            key.to_str().expect("utf8"),
        ],
        &pass(),
    );
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(!key.exists());
    let out = home.join("back.env");
    let got = run(
        &store,
        &["get", ".env", out.to_str().expect("utf8")],
        &pass(),
    );
    assert_eq!(got.code, 0, "{}", got.err);
    assert_eq!(fs::read(&out).expect("reads"), b"TOKEN=abc123\n");
    for shown in [text(&ran), ran.err.clone()] {
        assert!(!shown.contains("abc123"), "{shown}");
    }

    // A refusal exits 1 and leaves the file.
    let link = home.join("link.env");
    symlink(&out, &link).expect("symlink");
    let ran = run(
        &store,
        &["secrets", "import", &root, link.to_str().expect("utf8")],
        &pass(),
    );
    assert_eq!(ran.code, 1, "{}", ran.err);
    assert!(link.symlink_metadata().is_ok());

    // Usage mistakes exit 2 before the passphrase is asked.
    for args in [
        &["secrets"][..],
        &["secrets", "import"],
        &["secrets", "export", "a"],
        &["secrets", "import", "--unknown", "a"],
    ] {
        let ran = run(&store, args, "");
        assert_eq!(ran.code, 2, "{args:?}: {}", ran.err);
    }
}
