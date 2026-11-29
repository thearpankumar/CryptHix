//! Fuzz target `vault_read`: see `crypthix_fuzz_harness::vault_read`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::vault_read(data));
