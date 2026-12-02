//! Fuzz target `slot_parse`: see `crypthix_fuzz_harness::slot_parse`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::slot_parse(data));
