//! Fuzz target `notifier_link`: see `crypthix_fuzz_harness::notifier_link`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::notifier_link(data));
