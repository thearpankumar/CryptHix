//! Fuzz target `pack_header`: see `crypthix_fuzz_harness::pack_header`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::pack_header(data));
