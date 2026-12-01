// SPDX-License-Identifier: MIT OR Apache-2.0
//! libFuzzer entry point: `cargo fuzz run differential` (see `README.md`).
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    parnote_fuzz::run(data);
});
