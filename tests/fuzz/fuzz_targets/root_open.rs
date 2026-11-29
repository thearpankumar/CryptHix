//! Fuzz target `root_open`: see `crypthix_fuzz_harness::root_open`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::root_open(data));
