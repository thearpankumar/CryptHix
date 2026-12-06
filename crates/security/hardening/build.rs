//! Builds the BPF-LSM programs (O4) with clang when the `bpf-lsm` feature is on.
//!
//! The object is built here and never committed: a committed binary would be a blob nobody can
//! read, and the source is 400 lines of C that `clang -target bpf -O2 -g` turns into the same
//! object for the same clang, wherever the checkout lies (`-fdebug-prefix-map` keeps the
//! absolute path of the checkout out of the debug information; ADV-16, W12). A missing clang is
//! an error that says what to install; the default build, and a build for any system but Linux,
//! does not run clang at all.
#![expect(
    clippy::print_stderr,
    reason = "a build script talks to Cargo through standard output"
)]

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=bpf/guard.bpf.c");
    println!("cargo:rerun-if-changed=bpf/guard.h");
    println!("cargo:rerun-if-env-changed=CLANG");
    if std::env::var_os("CARGO_FEATURE_BPF_LSM").is_none()
        || std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux")
    {
        return;
    }
    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR");
    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".to_owned());
    let out =
        PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR")).join("guard.bpf.o");
    let status = Command::new(&clang)
        .arg(format!("-fdebug-prefix-map={manifest}=."))
        .args([
            "-target",
            "bpf",
            "-O2",
            "-g",
            "-Wall",
            "-Werror",
            "-c",
            "bpf/guard.bpf.c",
            "-o",
        ])
        .arg(&out)
        .status();
    match status {
        Ok(status) if status.success() => {}
        Ok(status) => {
            eprintln!("error: {clang} failed to build bpf/guard.bpf.c ({status})");
            std::process::exit(1);
        }
        Err(error) => {
            eprintln!(
                "error: the `bpf-lsm` feature builds its BPF programs with clang, and `{clang}` \
                 could not be run ({error}). Install clang (Debian and Ubuntu: `apt install clang`; \
                 Arch: `pacman -S clang`) or set CLANG to its path."
            );
            std::process::exit(1);
        }
    }
}
