//! Fuzz target `logind_message`: see `crypthix_fuzz_harness::logind_message`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::logind_message(data));
