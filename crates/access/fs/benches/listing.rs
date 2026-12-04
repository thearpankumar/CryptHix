//! Measurement: listing a folder of 10,000 entries takes at most 500 ms through the handlers
//! (A1 target 4): the listing is made when the directory is opened, from what the policy lets the
//! caller see. Run with `cargo bench -p crypthix-fs --bench listing` (release build); prints the
//! measurement and exits non-zero when the target is missed.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Instant;

use common::{Everything, config, fill, make, open, owner};
use crypthix_fs::handlers::FsCore;
use crypthix_fs::vault_backend::VaultBackend;

const TARGET_MILLIS: u128 = 500;

fn main() {
    let (path, id) = make("listing");
    let mut vault = open(&path, &id);
    fill(&mut vault, "big", 10_000);
    let fs = FsCore::new(
        VaultBackend::new(Arc::new(Mutex::new(Some(vault))), || common::NOW),
        Everything,
        config(),
    );
    let who = owner();
    let dir = fs.lookup(&who, 1, b"big").expect("dir").ino;
    let mut best = u128::MAX;
    for _ in 0..3 {
        let started = Instant::now();
        let handle = fs.opendir(&who, dir).expect("opendir");
        let mut seen = 0;
        let mut cookie = 0;
        loop {
            let page = fs.readdir(&who, handle, cookie, 1024).expect("readdir");
            let Some(last) = page.last() else { break };
            cookie = last.next;
            seen += page.len();
        }
        fs.releasedir(handle);
        let took = started.elapsed().as_millis();
        assert_eq!(seen, 10_002, "10,000 entries and the two dots");
        best = best.min(took);
    }
    println!("listing 10,000 entries: {best} ms (best of 3)");
    if best > TARGET_MILLIS {
        println!("MISSED: at most {TARGET_MILLIS} ms");
        std::process::exit(1);
    }
}
