//! Fuzz target `key_file_open`: see `crypthix_fuzz_harness::key_file_open`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::key_file_open(data));
