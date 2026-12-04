//! Fuzz target `helper_request`: see `crypthix_fuzz_harness::helper_request`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::helper_request(data));
