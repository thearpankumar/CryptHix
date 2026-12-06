//! Fuzz target `notice_decode`: see `crypthix_fuzz_harness::notice_decode`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::notice_decode(data));
