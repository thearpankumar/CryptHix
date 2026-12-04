//! Helpers shared by the process tests.
#![allow(dead_code, reason = "each test file uses some of the helpers")]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

pub(crate) const PASSPHRASE: &str = "violet kettle sparrow mosaic lantern";
pub(crate) const BIN: &str = env!("CARGO_BIN_EXE_crypthix");

pub(crate) static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
pub(crate) static TEMPLATE: OnceLock<(PathBuf, String)> = OnceLock::new();

pub(crate) struct Run {
    pub(crate) code: i32,
    pub(crate) out: Vec<u8>,
    pub(crate) err: String,
}

pub(crate) fn target_dir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::var_os("CRYPTHIX_PERF_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")), PathBuf::from)
        .join(format!("e2e-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("makes the folder");
    dir
}

pub(crate) fn run(store: &Path, args: &[&str], stdin: &str) -> Run {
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
    // A command that refuses before it reads stdin closes the pipe first; its exit code says why.
    if let Err(e) = child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin.as_bytes())
    {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "writes: {e}");
    }
    let output = child.wait_with_output().expect("waits");
    Run {
        code: output.status.code().expect("exit code"),
        out: output.stdout,
        err: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

pub(crate) fn text(run: &Run) -> String {
    String::from_utf8_lossy(&run.out).into_owned()
}

/// Runs `init` interactively: the recovery share is read from the output and typed back.
pub(crate) fn init(
    store: &Path,
    first: &str,
    second: &str,
    extra: &[&str],
) -> (Run, Option<String>) {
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

pub(crate) fn template() -> &'static (PathBuf, String) {
    TEMPLATE.get_or_init(|| {
        let store = target_dir("template");
        let (made, sheet) = init(&store, PASSPHRASE, PASSPHRASE, &[]);
        assert_eq!(made.code, 0, "init: {}", made.err);
        (store, sheet.expect("the sheet was shown"))
    })
}

pub(crate) fn copy_dir(from: &Path, to: &Path) {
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
pub(crate) fn vault(name: &str) -> PathBuf {
    let store = target_dir(name);
    copy_dir(&template().0, &store);
    store
}

pub(crate) fn vault_folder(store: &Path) -> PathBuf {
    std::fs::read_dir(store)
        .expect("reads")
        .flatten()
        .map(|e| e.path())
        .find(|p| p.join("store").is_dir())
        .expect("a vault folder")
}

pub(crate) fn pass() -> String {
    format!("{PASSPHRASE}\n")
}

/// Lowercase hex of 16 bytes.
pub(crate) fn hex16(bytes: &[u8; 16]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
