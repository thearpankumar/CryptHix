//! Fuzz target `table_structure`: see `crypthix_fuzz_harness::table_structure`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::table_structure(data));
