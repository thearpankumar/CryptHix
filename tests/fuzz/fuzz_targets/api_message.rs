//! Fuzz target `api_message`: see `crypthix_fuzz_harness::api_message`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::api_message(data));
