//! Fuzz target `snapshot_open`: see `crypthix_fuzz_harness::snapshot_open`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::snapshot_open(data));
