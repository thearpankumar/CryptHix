//! Tells the unit tests where the vendored `zstd.h` is, which `zstd-sys` copies out of its own
//! source and reports as `DEP_ZSTD_INCLUDE` (`links = "zstd"`), so the declarations in
//! `secure_mem::zstd_ffi` can be checked against the header of the libzstd that is linked.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=DEP_ZSTD_INCLUDE");
    let include = std::env::var("DEP_ZSTD_INCLUDE")
        .expect("zstd-sys reports the directory of its zstd.h, which crypthix-crypto depends on");
    println!("cargo:rustc-env=CRYPTHIX_ZSTD_HEADER={include}/zstd.h");
}
