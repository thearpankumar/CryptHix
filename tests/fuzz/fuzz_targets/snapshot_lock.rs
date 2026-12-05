//! Fuzz target `snapshot_lock`: see `crypthix_fuzz_harness::snapshot_lock`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::snapshot_lock(data));
