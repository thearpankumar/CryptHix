//! Fuzz target `admin_details`: see `crypthix_fuzz_harness::admin_details`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::admin_details(data));
