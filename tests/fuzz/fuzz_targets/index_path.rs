//! Fuzz target `index_path`: see `crypthix_fuzz_harness::index_path`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::index_path(data));
