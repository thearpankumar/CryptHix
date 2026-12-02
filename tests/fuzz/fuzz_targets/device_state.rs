//! Fuzz target `device_state`: see `crypthix_fuzz_harness::device_state`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::device_state(data));
