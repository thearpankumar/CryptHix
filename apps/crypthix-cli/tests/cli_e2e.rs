//! The `crypthix` program run as a process against a store folder under the cargo target
//! folder: exit codes, output and files. Every command unlocks with Argon2id, so only a few
//! commands run at a time (see `common::run`).
#![cfg(target_os = "linux")]

mod common;

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::{BIN, PASSPHRASE, init, pass, run, target_dir, template, text, vault, vault_folder};

#[test]
fn init_put_get_verify_status_round_trip() {
    // `init` through the program, with its calibration, and the sheet it showed opens the vault.
    let store = target_dir("round");
    let (made, sheet) = init(&store, PASSPHRASE, PASSPHRASE, &[]);
    assert_eq!(made.code, 0, "{}", made.err);
    let sheet = sheet.expect("the sheet was shown");
    let by_sheet = run(&store, &["--recovery", "status"], &format!("{sheet}\n"));
    assert_eq!(by_sheet.code, 0, "{}", by_sheet.err);
    let src = store.join("input.bin");
    let data: Vec<u8> = (0..3_000_000_u32)
        .map(|i| u8::try_from(i.wrapping_mul(2_654_435_761) >> 24).expect("byte"))
        .collect();
    std::fs::write(&src, &data).expect("writes");
    let put = run(
        &store,
        &["put", src.to_str().expect("utf8"), "docs/input.bin"],
        &pass(),
    );
    assert_eq!(put.code, 0, "{}", put.err);
    assert!(text(&put).contains("committed root 2"));
    let out = store.join("output.bin");
    let get = run(
        &store,
        &["get", "docs/input.bin", out.to_str().expect("utf8")],
        &pass(),
    );
    assert_eq!(get.code, 0, "{}", get.err);
    assert_eq!(std::fs::read(&out).expect("reads"), data);
    let verify = run(&store, &["verify"], &pass());
    assert_eq!(verify.code, 0, "{}", verify.err);
    assert!(
        text(&verify).contains("verified root 2"),
        "{}",
        text(&verify)
    );
    let status = run(&store, &["status"], &pass());
    assert_eq!(status.code, 0, "{}", status.err);
    let shown = text(&status);
    for needle in [
        "hardening mode: degraded",
        "secure memory:",
        "core dumps: disabled",
        "device state: root 2",
        "files and folders: 2",
    ] {
        assert!(shown.contains(needle), "{needle} not in {shown}");
    }
    // Nothing secret is in anything the program printed.
    for run in [&put, &get, &verify, &status] {
        assert!(!text(run).contains("sparrow") && !run.err.contains("sparrow"));
    }
}

#[test]
fn a_wrong_passphrase_fails_and_prints_nothing_secret() {
    let store = vault("wrong");
    let r = run(&store, &["status"], "not the passphrase at all\n");
    assert_eq!(r.code, 1);
    assert!(!r.err.contains("not the passphrase"));
}

#[test]
fn the_recovery_share_alone_opens_the_vault() {
    let store = vault("recovery");
    let r = run(
        &store,
        &["--recovery", "status"],
        &format!("{}\n", template().1),
    );
    assert_eq!(r.code, 0, "{}", r.err);
}

#[test]
fn a_failed_get_leaves_no_file_and_no_temporary_file() {
    let store = vault("failedget");
    let src = store.join("in.bin");
    std::fs::write(&src, vec![3_u8; 200_000]).expect("writes");
    assert_eq!(
        run(&store, &["put", src.to_str().expect("utf8"), "f"], &pass()).code,
        0
    );
    // Damage every shard: the read must fail, and nothing may be left under the name.
    for entry in walk(&vault_folder(&store).join("store/shards")) {
        let mut bytes = std::fs::read(&entry).expect("reads");
        let at = bytes.len() / 2;
        bytes[at] ^= 0xff;
        std::fs::write(&entry, bytes).expect("damages");
    }
    let out_dir = target_dir("failedget-out");
    let out = out_dir.join("f.out");
    let r = run(&store, &["get", "f", out.to_str().expect("utf8")], &pass());
    assert_eq!(r.code, 3, "{}", r.err);
    assert!(r.err.contains("ShardHash"), "{}", r.err);
    assert!(!out.exists(), "a partial file was left under the name");
    assert_eq!(
        std::fs::read_dir(&out_dir).expect("reads").count(),
        0,
        "a temporary file was left"
    );
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).expect("reads").flatten() {
        if entry.file_type().expect("type").is_dir() {
            files.extend(walk(&entry.path()));
        } else {
            files.push(entry.path());
        }
    }
    files
}

#[test]
fn verify_reports_damage_in_every_part_of_a_shard_as_shard_hash_with_exit_code_3() {
    // A shard is named by its own hash (T-47), so a changed byte anywhere in it, in its header,
    // its body or its trailer, is `ShardHash` and never another error, before anything is
    // decoded.
    for (name, place) in [
        ("header", Place::First),
        ("body", Place::Middle),
        ("trailer", Place::Last),
    ] {
        let store = vault(&format!("damage-{name}"));
        let src = store.join("in.bin");
        std::fs::write(&src, vec![1_u8; 100_000]).expect("writes");
        assert_eq!(
            run(&store, &["put", src.to_str().expect("utf8"), "f"], &pass()).code,
            0
        );
        assert_eq!(run(&store, &["verify"], &pass()).code, 0, "{name}: before");
        for shard in walk(&vault_folder(&store).join("store/shards")) {
            let mut bytes = std::fs::read(&shard).expect("reads");
            let at = match place {
                Place::First => 10,
                Place::Middle => bytes.len() / 2,
                Place::Last => bytes.len() - 1,
            };
            bytes[at] ^= 1;
            std::fs::write(&shard, bytes).expect("damages");
        }
        let r = run(&store, &["verify"], &pass());
        assert_eq!(r.code, 3, "{name}: {}", r.err);
        assert!(r.err.contains("ShardHash"), "{name}: {}", r.err);
        assert!(!r.err.contains("Backend"), "{name}: {}", r.err);
    }
}

#[derive(Clone, Copy)]
enum Place {
    First,
    Middle,
    Last,
}

#[test]
fn rotate_changes_the_epoch_and_says_a_root_rotation_is_not_offered() {
    let store = vault("rotate");
    let src = store.join("in.bin");
    std::fs::write(&src, vec![9_u8; 50_000]).expect("writes");
    assert_eq!(
        run(&store, &["put", src.to_str().expect("utf8"), "f"], &pass()).code,
        0
    );
    let r = run(&store, &["rotate"], &pass());
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(text(&r).contains("rotated to epoch 2"), "{}", text(&r));
    assert!(text(&r).contains("E8"), "{}", text(&r));
    let status = text(&run(&store, &["status"], &pass()));
    assert!(status.contains("active epoch: 2"), "{status}");
    let out = store.join("out.bin");
    assert_eq!(
        run(&store, &["get", "f", out.to_str().expect("utf8")], &pass()).code,
        0
    );
    assert_eq!(std::fs::read(&out).expect("reads"), vec![9_u8; 50_000]);
    let root = run(&store, &["rotate", "--root"], "");
    assert_eq!(root.code, 2);
    assert!(
        root.err.contains("E8") && root.err.contains("not offered"),
        "{}",
        root.err
    );
}

#[test]
fn the_recovery_share_is_never_written_to_a_file_and_a_weak_passphrase_is_refused() {
    let store = target_dir("refuse");
    let file = File::create(store.join("stdout.txt")).expect("creates");
    // A good passphrase twice, so that only the refusal stops `init`: without it the sheet would
    // be printed into the file.
    let mut child = Command::new(BIN)
        .arg("--store")
        .arg(&store)
        .arg("init")
        .stdin(Stdio::piped())
        .stdout(file)
        .stderr(Stdio::piped())
        .spawn()
        .expect("starts");
    // The program refuses before it reads a line, so on a fast machine its end of the pipe is
    // already closed: a broken pipe is what refusing early looks like, and the exit code and the
    // text below say whether it refused for the right reason.
    let written = child
        .stdin
        .take()
        .expect("stdin")
        .write_all(format!("{PASSPHRASE}\n{PASSPHRASE}\n").as_bytes());
    if let Err(error) = written {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "{error}");
    }
    let status = child.wait_with_output().expect("waits");
    assert!(String::from_utf8_lossy(&status.stderr).contains("standard output is a file"));
    assert_eq!(status.status.code(), Some(1));
    assert_eq!(std::fs::read(store.join("stdout.txt")).expect("reads"), b"");
    assert_eq!(vault_dirs(&store), Vec::<PathBuf>::new());
    let (weak, _) = init(&store, "password1234", "password1234", &[]);
    assert_eq!(weak.code, 1);
    assert!(weak.err.contains("too weak"), "{}", weak.err);
    let (differ, _) = init(&store, PASSPHRASE, "something else entirely!!", &[]);
    assert_eq!(differ.code, 1);
    assert!(
        vault_dirs(&store).is_empty(),
        "no vault and no staging folder may remain"
    );
}

fn vault_dirs(store: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(store)
        .expect("reads")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect()
}

#[test]
fn a_rolled_back_store_and_a_lost_state_are_refused_with_exit_code_3() {
    let store = vault("rollback");
    let src = store.join("in.bin");
    std::fs::write(&src, vec![2_u8; 1000]).expect("writes");
    assert_eq!(
        run(&store, &["put", src.to_str().expect("utf8"), "f"], &pass()).code,
        0
    );
    let folder = vault_folder(&store);
    std::fs::remove_file(folder.join("store/roots/00000000000000000002.chx")).expect("removes");
    let r = run(&store, &["status"], &pass());
    assert_eq!(r.code, 3);
    assert!(r.err.contains("Rollback"), "{}", r.err);
    let store2 = vault("lost");
    std::fs::remove_file(vault_folder(&store2).join("device/state.chx")).expect("removes");
    let r = run(&store2, &["status"], &pass());
    assert_eq!(r.code, 3);
    assert!(r.err.contains("StateLost"), "{}", r.err);
    let ok = run(&store2, &["--retrust", "status"], &pass());
    assert_eq!(ok.code, 0, "{}", ok.err);
    // The re-trust is logged where it can be: on standard error, with the root it trusted.
    assert!(ok.err.contains("re-trusted root 1 (hash "), "{}", ok.err);
    let healthy = run(&store2, &["--retrust", "status"], &pass());
    assert_eq!(healthy.code, 0, "{}", healthy.err);
    assert!(
        healthy.err.contains("nothing was re-trusted"),
        "{}",
        healthy.err
    );
    assert_eq!(run(&store2, &["status"], &pass()).code, 0);
}

#[test]
fn get_refuses_to_replace_a_file_without_force() {
    let store = vault("force");
    let src = store.join("in.bin");
    std::fs::write(&src, b"hello").expect("writes");
    assert_eq!(
        run(&store, &["put", src.to_str().expect("utf8"), "f"], &pass()).code,
        0
    );
    let out = store.join("out");
    std::fs::write(&out, b"mine").expect("writes");
    let r = run(&store, &["get", "f", out.to_str().expect("utf8")], &pass());
    assert_eq!(r.code, 1);
    assert_eq!(std::fs::read(&out).expect("reads"), b"mine");
    assert_eq!(
        run(
            &store,
            &["get", "--force", "f", out.to_str().expect("utf8")],
            &pass()
        )
        .code,
        0
    );
    assert_eq!(std::fs::read(&out).expect("reads"), b"hello");
}

#[test]
fn a_second_writer_is_refused_while_the_lock_is_held() {
    let store = vault("lock");
    let dir = crypthix_store::VaultDir::open(&vault_folder(&store)).expect("opens");
    let held = dir.lock_writer().expect("locks");
    let src = store.join("in.bin");
    std::fs::write(&src, b"x").expect("writes");
    let r = run(&store, &["put", src.to_str().expect("utf8"), "f"], &pass());
    assert_eq!(r.code, 1);
    assert!(r.err.contains("Held"), "{}", r.err);
    drop(held);
}

#[test]
fn a_state_one_root_behind_is_caught_up_by_the_next_reader() {
    let store = vault("catchup");
    let state = vault_folder(&store).join("device/state.chx");
    let old = std::fs::read(&state).expect("the state of root 1");
    let src = store.join("in.bin");
    std::fs::write(&src, b"x").expect("writes");
    assert_eq!(
        run(&store, &["put", src.to_str().expect("utf8"), "f"], &pass()).code,
        0
    );
    let newer = std::fs::read(&state).expect("the state of root 2");
    assert_ne!(old, newer);
    // A crash between the root and the state leaves exactly this: the stored state is one root
    // behind (a valid older copy of the file stands for it).
    std::fs::write(&state, &old).expect("puts the old state back");
    let first = run(&store, &["status"], &pass());
    assert_eq!(first.code, 0, "{}", first.err);
    assert!(
        text(&first).contains("device state: root 1"),
        "{}",
        text(&first)
    );
    assert_eq!(
        std::fs::read(&state).expect("reads"),
        newer,
        "the reader moved the state to the root it accepted"
    );
    assert!(text(&run(&store, &["status"], &pass())).contains("device state: root 2"));
}

#[test]
fn a_reader_whose_state_another_process_moved_on_meanwhile_skips_the_catch_up() {
    let store = vault("catchup-race");
    let folder = vault_folder(&store);
    let state = folder.join("device/state.chx");
    let first = std::fs::read(&state).expect("the state of root 1");
    let src = store.join("in.bin");
    std::fs::write(&src, b"x").expect("writes");
    for name in ["f", "g"] {
        let put = run(&store, &["put", src.to_str().expect("utf8"), name], &pass());
        assert_eq!(put.code, 0, "{}", put.err);
    }
    let newest = std::fs::read(&state).expect("the state of root 3");
    // Root 3 is hidden and the state put back to root 1, so a reader sees root 2 and a state
    // two roots behind it.
    let roots = folder.join("store/roots");
    let mut names: Vec<_> = std::fs::read_dir(&roots)
        .expect("lists")
        .map(|e| e.expect("entry").file_name())
        .collect();
    names.sort();
    assert_eq!(names.len(), 3, "{names:?}");
    let hidden = store.join("hidden-root");
    std::fs::rename(roots.join(&names[2]), &hidden).expect("hides root 3");
    std::fs::write(&state, &first).expect("puts the old state back");
    // This test is the other process: it holds the writer lock while the reader starts, and
    // moves the state on (and shows root 3) before it lets go.
    let dir = crypthix_store::VaultDir::open(&folder).expect("opens");
    let held = dir.lock_writer().expect("locks");
    let _slot = common::command_slot();
    let watch = rustix::fs::inotify::init(
        rustix::fs::inotify::CreateFlags::CLOEXEC | rustix::fs::inotify::CreateFlags::NONBLOCK,
    )
    .expect("makes a watch");
    rustix::fs::inotify::add_watch(
        &watch,
        folder.join("device/lock"),
        rustix::fs::inotify::WatchFlags::OPEN,
    )
    .expect("watches the lock file");
    let mut child = Command::new(BIN)
        .arg("--store")
        .arg(&store)
        .arg("status")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starts");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(pass().as_bytes())
        .expect("writes");
    // The reader opens the lock file for the first time when it has read the state and finds
    // itself behind (a read takes no lock before): that open is the signal that it waits for the
    // lock with the old state in hand. A reader that ends first read the state too late and the
    // test fails instead of passing without the race.
    let mut event = [0u8; 512];
    let waited = std::time::Instant::now();
    loop {
        match rustix::io::read(&watch, &mut event) {
            Ok(read) if read > 0 => break,
            Ok(_) | Err(rustix::io::Errno::AGAIN) => {}
            Err(error) => panic!("reading the watch: {error}"),
        }
        if let Some(status) = child.try_wait().expect("polls") {
            panic!("the reader ended ({status}) without waiting for the writer lock");
        }
        assert!(
            waited.elapsed() < std::time::Duration::from_secs(120),
            "the reader never waited for the writer lock"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    std::fs::rename(&hidden, roots.join(&names[2])).expect("shows root 3");
    std::fs::write(&state, &newest).expect("the other process moves the state on");
    drop(held);
    let out = child.wait_with_output().expect("waits");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert_eq!(
        std::fs::read(&state).expect("reads"),
        newest,
        "the reader left the newer state alone"
    );
}

#[test]
fn the_vault_can_be_named_in_crockford_base32_with_its_check_symbol() {
    use crypthix_types::id::crockford;

    let store = vault("crockford");
    let folder = vault_folder(&store);
    let hex = folder.file_name().and_then(|n| n.to_str()).expect("name");
    let bytes: [u8; 16] = (0..16)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
        .collect::<Vec<u8>>()
        .try_into()
        .expect("16 bytes");
    let text = crockford::encode(&bytes);
    // Nothing else is in the store folder, so the name must be what selects it: a second vault
    // that the name does not pick would make "the only one" ambiguous.
    for name in [text.clone(), text.to_lowercase(), hex.to_owned()] {
        let r = run(&store, &["--vault", &name, "status"], &pass());
        assert_eq!(r.code, 0, "{name}: {}", r.err);
        assert!(text_of(&r).contains(&format!("vault: {text}")), "{name}");
    }
    // One symbol wrong: the check symbol refuses it as a usage error, before any passphrase.
    let mut wrong = text.clone().into_bytes();
    wrong[5] = if wrong[5] == b'7' { b'8' } else { b'7' };
    let wrong = String::from_utf8(wrong).expect("ascii");
    let r = run(&store, &["--vault", &wrong, "status"], "");
    assert_eq!(r.code, 2, "{}", r.err);
}

fn text_of(run: &common::Run) -> String {
    text(run)
}

#[test]
fn a_fifo_as_the_source_is_refused_and_does_not_hang() {
    let store = vault("fifo");
    let fifo = store.join("pipe");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .expect("makes a FIFO");
    let mut child = Command::new(BIN)
        .arg("--store")
        .arg(&store)
        .args(["put", fifo.to_str().expect("utf8"), "f"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starts");
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("polls") {
            break status;
        }
        if started.elapsed() > std::time::Duration::from_secs(20) {
            child.kill().expect("kills");
            child.wait().expect("waits");
            panic!("put hangs on a FIFO");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(2), "a usage error: not a regular file");
}

#[test]
fn init_makes_the_store_folder_private_and_a_passphrase_is_one_whatever_its_form() {
    use std::os::unix::fs::PermissionsExt;

    let base = target_dir("private");
    let store = base.join("outer/inner");
    // The composed and the decomposed accent, and a full-width letter, are one passphrase
    // (FS-41: NFKC by the writer and by the reader).
    let nfc = "violet \u{e9} kettle sparrow mosaic";
    let (made, _) = init(&store, nfc, nfc, &[]);
    assert_eq!(made.code, 0, "{}", made.err);
    for folder in [base.join("outer"), store.clone()] {
        let bits = std::fs::metadata(&folder)
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(bits & 0o777, 0o700, "{folder:?}");
    }
    for typed in [
        "violet e\u{301} kettle sparrow mosaic",
        "\u{ff56}iolet \u{e9} kettle sparrow mosaic",
    ] {
        let r = run(&store, &["status"], &format!("{typed}\n"));
        assert_eq!(r.code, 0, "{typed:?}: {}", r.err);
    }
    let r = run(&store, &["status"], "violet e kettle sparrow mosaic\n");
    assert_eq!(r.code, 1, "an unaccented e is another passphrase");
    // The writer normalizes as well: made from the decomposed form, opened with the composed.
    let other = base.join("second");
    let nfd = "violet e\u{301} kettle sparrow mosaic";
    let (made, _) = init(&other, nfd, nfd, &[]);
    assert_eq!(made.code, 0, "{}", made.err);
    let r = run(&other, &["status"], &format!("{nfc}\n"));
    assert_eq!(r.code, 0, "{}", r.err);
}

#[test]
fn a_generated_passphrase_opens_the_vault_it_was_made_for() {
    let store = target_dir("generated");
    let (made, _) = init(&store, "", "", &["--generate-passphrase"]);
    assert_eq!(made.code, 0, "{}", made.err);
    let shown = text(&made);
    let line = shown
        .lines()
        .find(|l| l.starts_with("Generated passphrase (shown once): "))
        .expect("the passphrase is shown once");
    let phrase = line.trim_start_matches("Generated passphrase (shown once): ");
    let groups: Vec<&str> = phrase.split('-').collect();
    assert_eq!(groups.len(), 5, "{phrase}");
    assert!(groups.iter().all(|g| g.len() == 4), "{phrase}");
    let r = run(&store, &["status"], &format!("{phrase}\n"));
    assert_eq!(r.code, 0, "{}", r.err);
}

fn segments(store: &Path) -> Vec<PathBuf> {
    let mut files = walk(&vault_folder(store).join("store/log"));
    files.sort();
    files
}

#[test]
fn log_lists_the_entries_and_verify_checks_the_whole_chain() {
    // E12: init writes entry 1 and every put appends one in its own commit; no path is in the log.
    let store = vault("log-list");
    let src = store.join("in.bin");
    std::fs::write(&src, b"secret contents").expect("writes");
    let put = run(
        &store,
        &["put", src.to_str().expect("utf8"), "private/plans.txt"],
        &pass(),
    );
    assert_eq!(put.code, 0, "{}", put.err);
    let listed = run(&store, &["log"], &pass());
    assert_eq!(listed.code, 0, "{}", listed.err);
    let shown = text(&listed);
    assert!(shown.contains("Put"), "{shown}");
    assert!(
        !shown.contains("plans") && !shown.contains("private"),
        "{shown}"
    );
    let verified = run(&store, &["log", "--verify"], &pass());
    assert_eq!(verified.code, 0, "{}", verified.err);
    assert!(text(&verified).contains("entries"), "{}", text(&verified));
    assert_eq!(segments(&store).len(), 2, "one segment for each commit");
}

#[test]
fn log_verify_names_the_first_bad_entry_with_exit_code_3() {
    let store = vault("log-bad");
    let src = store.join("in.bin");
    std::fs::write(&src, b"one").expect("writes");
    for name in ["a", "b"] {
        assert_eq!(
            run(&store, &["put", src.to_str().expect("utf8"), name], &pass()).code,
            0
        );
    }
    // Entry 2 lies below the head (entry 3): only the whole-chain verify can see it.
    let middle = segments(&store)[1].clone();
    let mut bytes = std::fs::read(&middle).expect("reads");
    let at = bytes.len() / 2;
    bytes[at] ^= 1;
    std::fs::write(&middle, bytes).expect("damages");
    let r = run(&store, &["log", "--verify"], &pass());
    assert_eq!(r.code, 3, "{}", r.err);
    assert!(r.err.contains("entry 2"), "{}", r.err);
}

#[test]
fn log_all_prints_each_line_as_it_walks_and_a_damaged_chain_shows_the_newer_entries_first() {
    let store = vault("log-all");
    let src = store.join("in.bin");
    std::fs::write(&src, b"one").expect("writes");
    for name in ["a", "b", "c"] {
        assert_eq!(
            run(&store, &["put", src.to_str().expect("utf8"), name], &pass()).code,
            0
        );
    }
    let all = run(&store, &["log", "--all"], &pass());
    assert_eq!(all.code, 0, "{}", all.err);
    let shown = text(&all);
    assert_eq!(
        shown.lines().count(),
        5,
        "four entries and the summary: {shown}"
    );
    // Newest first, and the default list holds the same lines (there are fewer than 20).
    assert!(shown.starts_with("4 root 4 "), "{shown}");
    assert_eq!(text(&run(&store, &["log"], &pass())), shown);
    // Entry 2 damaged: the walk has printed entries 4 and 3 when it reaches it, and ends with
    // exit code 3 naming the entry; the plain list prints nothing, since it prints after the check.
    let middle = segments(&store)[1].clone();
    let mut bytes = std::fs::read(&middle).expect("reads");
    let at = bytes.len() / 2;
    bytes[at] ^= 1;
    std::fs::write(&middle, bytes).expect("damages");
    let r = run(&store, &["log", "--all"], &pass());
    assert_eq!(r.code, 3, "{}", r.err);
    assert!(r.err.contains("entry 2"), "{}", r.err);
    let shown = text(&r);
    assert_eq!(shown.lines().count(), 2, "{shown}");
    assert!(shown.starts_with("4 root 4 "), "{shown}");
    let plain = run(&store, &["log"], &pass());
    assert_eq!((plain.code, text(&plain).as_str()), (3, ""));
}

#[test]
fn a_log_with_its_newest_segment_removed_is_a_rollback_with_exit_code_3() {
    let store = vault("log-cut");
    let src = store.join("in.bin");
    std::fs::write(&src, b"one").expect("writes");
    assert_eq!(
        run(&store, &["put", src.to_str().expect("utf8"), "a"], &pass()).code,
        0
    );
    std::fs::remove_file(segments(&store).last().expect("segment")).expect("removes");
    let r = run(&store, &["log", "--verify"], &pass());
    assert_eq!(r.code, 3, "{}", r.err);
    assert!(r.err.contains("Rollback"), "{}", r.err);
}
