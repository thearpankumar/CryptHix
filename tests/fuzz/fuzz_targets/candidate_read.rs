//! Fuzz target `candidate_read`: see `crypthix_fuzz_harness::candidate_read`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::candidate_read(data));
