//! Fuzz target `index_entry`: see `crypthix_fuzz_harness::index_entry`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::index_entry(data));
