//! Fuzz target `guard_toml`: see `crypthix_fuzz_harness::guard_toml`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::guard_toml(data));
