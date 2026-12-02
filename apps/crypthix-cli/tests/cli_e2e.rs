//! The `crypthix` program run as a process against a store folder under the cargo target
//! folder: exit codes, output and files. Every command unlocks with Argon2id at the calibrated
//! cost, so the commands run one at a time.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

const PASSPHRASE: &str = "correct horse battery staple";
const BIN: &str = env!("CARGO_BIN_EXE_crypthix");

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
static TEMPLATE: OnceLock<(PathBuf, String)> = OnceLock::new();

struct Run {
    code: i32,
    out: Vec<u8>,
    err: String,
}

fn target_dir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("e2e-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("makes the folder");
    dir
}

fn run(store: &Path, args: &[&str], stdin: &str) -> Run {
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut child = Command::new(BIN)
        .arg("--store")
        .arg(store)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starts");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin.as_bytes())
        .expect("writes");
    let output = child.wait_with_output().expect("waits");
    Run {
        code: output.status.code().expect("exit code"),
        out: output.stdout,
        err: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn text(run: &Run) -> String {
    String::from_utf8_lossy(&run.out).into_owned()
}

/// Runs `init` interactively: the recovery share is read from the output and typed back.
fn init(store: &Path, first: &str, second: &str, extra: &[&str]) -> (Run, Option<String>) {
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut child = Command::new(BIN)
        .arg("--store")
        .arg(store)
        .arg("init")
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starts");
    let mut stdin = child.stdin.take().expect("stdin");
    if extra.is_empty() {
        stdin
            .write_all(format!("{first}\n{second}\n").as_bytes())
            .expect("writes");
    }
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut seen = String::new();
    let mut sheet = None;
    let mut line = String::new();
    while reader.read_line(&mut line).expect("reads") > 0 {
        seen.push_str(&line);
        if line.starts_with("created:") {
            let mut words = Vec::new();
            for _ in 0..6 {
                let mut next = String::new();
                reader.read_line(&mut next).expect("reads");
                seen.push_str(&next);
                words.push(next.trim().to_owned());
            }
            let text = words.join(" ");
            stdin
                .write_all(format!("{text}\n").as_bytes())
                .expect("types it back");
            sheet = Some(text);
        }
        line.clear();
    }
    drop(stdin);
    let status = child.wait().expect("waits");
    let mut err = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().expect("stderr"), &mut err)
        .expect("stderr");
    (
        Run {
            code: status.code().expect("code"),
            out: seen.into_bytes(),
            err,
        },
        sheet,
    )
}

fn template() -> &'static (PathBuf, String) {
    TEMPLATE.get_or_init(|| {
        let store = target_dir("template");
        let (made, sheet) = init(&store, PASSPHRASE, PASSPHRASE, &[]);
        assert_eq!(made.code, 0, "init: {}", made.err);
        (store, sheet.expect("the sheet was shown"))
    })
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for entry in std::fs::read_dir(from).expect("reads") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copies");
        }
    }
}

/// A private copy of the template vault.
fn vault(name: &str) -> PathBuf {
    let store = target_dir(name);
    copy_dir(&template().0, &store);
    store
}

fn vault_folder(store: &Path) -> PathBuf {
    std::fs::read_dir(store)
        .expect("reads")
        .flatten()
        .map(|e| e.path())
        .find(|p| p.join("store").is_dir())
        .expect("a vault folder")
}

fn pass() -> String {
    format!("{PASSPHRASE}\n")
}

#[test]
fn init_put_get_verify_status_round_trip() {
    let store = vault("round");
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
        assert!(!text(run).contains("horse") && !run.err.contains("horse"));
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
    assert_ne!(r.code, 0);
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
fn verify_reports_damage_with_the_exact_error_and_exit_code_3() {
    let store = vault("damage");
    let src = store.join("in.bin");
    std::fs::write(&src, vec![1_u8; 100_000]).expect("writes");
    assert_eq!(
        run(&store, &["put", src.to_str().expect("utf8"), "f"], &pass()).code,
        0
    );
    // The shards of the first root are garbage now, so damage one byte of every shard: the walk
    // reads the ones the newest root references.
    for shard in walk(&vault_folder(&store).join("store/shards")) {
        let mut bytes = std::fs::read(&shard).expect("reads");
        bytes[10] ^= 1;
        std::fs::write(&shard, bytes).expect("damages");
    }
    let r = run(&store, &["verify"], &pass());
    assert_eq!(r.code, 3, "{}", r.err);
    assert!(
        r.err.contains("ShardHash") || r.err.contains("Backend") || r.err.contains("Decrypt"),
        "{}",
        r.err
    );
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
    let status = Command::new(BIN)
        .arg("--store")
        .arg(&store)
        .arg("init")
        .stdin(Stdio::piped())
        .stdout(file)
        .stderr(Stdio::piped())
        .spawn()
        .expect("starts")
        .wait_with_output()
        .expect("waits");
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

use std::fs::File;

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
