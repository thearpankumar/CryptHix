//! Fuzz target `webhook_text`: see `crypthix_fuzz_harness::webhook_text`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::webhook_text(data));
