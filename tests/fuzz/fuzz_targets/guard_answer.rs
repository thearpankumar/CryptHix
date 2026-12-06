//! Fuzz target `guard_answer`: see `crypthix_fuzz_harness::guard_answer`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::guard_answer(data));
