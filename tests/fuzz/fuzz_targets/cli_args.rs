//! Fuzz target `cli_args`: see `crypthix_fuzz_harness::cli_args`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::cli_args(data));
