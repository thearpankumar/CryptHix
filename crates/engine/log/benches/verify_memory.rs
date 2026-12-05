//! Measurement (E12 target 3): verifying a log of 100,000 entries takes at most 64 MiB of memory,
//! because the chain is streamed one segment at a time and never loaded whole. Run with
//! `cargo bench -p crypthix-log --bench verify_memory` (release build, Linux).
//!
//! The log is built on disk by this process through the production append and the local
//! backend. A second process, started fresh from this executable, verifies it: its resident set
//! at the start is the baseline, the kernel's peak counter is reset, the chain is verified, and
//! the growth of the peak above the baseline is the memory of the check. A separate process
//! keeps pages that the setup freed from hiding what the verifier holds. The target is 64 MiB;
//! a verifier that streams holds about one segment of 4,000 entries, so the bench also fails
//! above 16 MiB, which no verifier that decoded the whole log could stay under.
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]
#![cfg(target_os = "linux")]

mod common;

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::Command;

use crypthix_store::VaultDir;
use crypthix_types::id::{LogEntryId, LogHead, LogSeq};

const LIMIT_KIB: u64 = 64 * 1024;
const STREAMING_KIB: u64 = 16 * 1024;
const CHILD: &str = "CRYPTHIX_LOG_BENCH_CHILD";

fn status_kib(field: &str) -> u64 {
    fs::read_to_string("/proc/self/status")
        .expect("status")
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .expect("the field")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn unhex(text: &str) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    for (at, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * at..2 * at + 2], 16).expect("hex");
    }
    bytes
}

/// The second process: `CRYPTHIX_LOG_BENCH_CHILD=<folder>:<seq>:<hash hex>`.
fn child(spec: &str) {
    let mut parts = spec.splitn(3, ':');
    let folder = PathBuf::from(parts.next().expect("folder"));
    let seq: u64 = parts.next().expect("seq").parse().expect("number");
    let hash = unhex(parts.next().expect("hash"));
    let head = LogHead {
        seq: LogSeq::try_new(seq).expect("seq"),
        hash: LogEntryId::try_from_bytes(hash).expect("hash"),
    };
    let material = common::Material::new();
    let dir = VaultDir::open(&folder).expect("dir");
    let backend = dir.backend();
    let lookup = material.lookup();
    let log = material.log(&backend, &lookup);
    // "5" resets the peak resident set (`VmHWM`) of this process to its current size.
    fs::write("/proc/self/clear_refs", "5").expect("the peak counter is reset");
    let before = status_kib("VmRSS:");
    let report = log
        .verify_chain(head, None, &mut |_| {})
        .expect("the chain verifies");
    let grown = status_kib("VmHWM:").saturating_sub(before);
    assert_eq!(report.entries, common::ENTRIES, "every entry was checked");
    println!("{grown} {before} {}", report.entries);
}

fn make_folder() -> PathBuf {
    let folder =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("logmem-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .expect("folder");
    folder
}

fn main() {
    if let Ok(spec) = std::env::var(CHILD) {
        child(&spec);
        return;
    }
    let folder: PathBuf = make_folder();
    let head = {
        let dir = VaultDir::create(&folder).expect("dir");
        let backend = dir.backend();
        common::Material::new().build(&backend)
    };
    let exe = std::env::current_exe().expect("this executable");
    let spec = format!(
        "{}:{}:{}",
        folder.display(),
        head.seq.get(),
        hex(head.hash.as_bytes())
    );
    let output = Command::new(exe)
        .env(CHILD, spec)
        .output()
        .expect("starts the verifier");
    let _ = fs::remove_dir_all(&folder);
    assert!(
        output.status.success(),
        "the verifier failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let said = String::from_utf8(output.stdout).expect("text");
    let mut numbers = said
        .split_whitespace()
        .map(|n| n.parse::<u64>().expect("number"));
    let (grown, before, entries) = (
        numbers.next().expect("growth"),
        numbers.next().expect("baseline"),
        numbers.next().expect("entries"),
    );
    println!(
        "verified {entries} entries in a fresh process: peak {grown} KiB above {before} KiB at the start (target at most {LIMIT_KIB} KiB, and at most {STREAMING_KIB} KiB for a verifier that streams)"
    );
    if grown > LIMIT_KIB {
        println!("target 3 MISSED");
        std::process::exit(1);
    }
    if grown > STREAMING_KIB {
        println!("target 3 met, but the verifier holds more than one segment: not streaming");
        std::process::exit(1);
    }
    println!("target 3 met");
}
