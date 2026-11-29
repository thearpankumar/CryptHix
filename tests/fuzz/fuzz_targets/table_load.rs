//! Fuzz target `table_load`: see `crypthix_fuzz_harness::table_load`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::table_load(data));
