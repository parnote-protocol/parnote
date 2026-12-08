// SPDX-License-Identifier: AGPL-3.0-or-later
//! Fuzzes the IPC framing and envelope parsing: the incremental decoder fed
//! in input-chosen chunk sizes, the blocking reader, the strict JSON parser
//! and the request envelope validator. Nothing may panic, and the decoder
//! must never buffer more than one maximum frame plus one push.

#![no_main]

use libfuzzer_sys::fuzz_target;
use parnote_walletd::frame::{self, Decoder, HEADER_LEN, MAX_FRAME};
use parnote_walletd::proto;

fuzz_target!(|data: &[u8]| {
    let Some((&step, body)) = data.split_first() else {
        return;
    };
    let step = 1 + (step as usize % 64);
    let mut d = Decoder::new();
    for chunk in body.chunks(step) {
        if d.push(chunk).is_err() {
            break;
        }
        while let Ok(Some(f)) = d.next_frame() {
            assert!(!f.is_empty() && f.len() <= MAX_FRAME);
            if let Ok(obj) = frame::parse_object(&f) {
                let _ = proto::parse_request(obj);
            }
        }
        assert!(d.buffered() <= HEADER_LEN + MAX_FRAME + step);
    }
    let _ = d.finish();
    let mut cur = std::io::Cursor::new(body);
    while let Ok(Some(f)) = frame::read_frame(&mut cur) {
        let _ = frame::parse_object(&f);
    }
    if let Ok(obj) = frame::parse_object(body) {
        let _ = proto::parse_request(obj);
    }
});
