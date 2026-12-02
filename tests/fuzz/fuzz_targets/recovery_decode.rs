//! Fuzz target `recovery_decode`: see `crypthix_fuzz_harness::recovery_decode`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::recovery_decode(data));
