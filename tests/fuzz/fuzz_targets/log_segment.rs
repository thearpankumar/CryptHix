//! Fuzz target `log_segment`: see `crypthix_fuzz_harness::log_segment`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::log_segment(data));
