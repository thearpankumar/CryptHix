//! Fuzz target `proc_text`: see `crypthix_fuzz_harness::proc_text`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::proc_text(data));
