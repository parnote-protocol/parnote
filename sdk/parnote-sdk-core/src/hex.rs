// SPDX-License-Identifier: MIT OR Apache-2.0
//! Lower-case hex helpers (including a `const` decoder for pinned constants).

use alloc::{string::String, vec::Vec};

use crate::error::{Error, Result, err};

/// Lower-case hex encoding.
pub fn encode(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

fn nib(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Hex decoding (either case).
pub fn decode(s: &str) -> Result<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(err!(Encoding, "odd hex length {}", b.len()));
    }
    b.chunks(2)
        .map(|p| match (nib(p[0]), nib(p[1])) {
            (Some(h), Some(l)) => Ok((h << 4) | l),
            _ => Err(Error::Encoding("bad hex digit".into())),
        })
        .collect()
}

/// Decodes exactly `N` bytes.
pub fn decode_n<const N: usize>(s: &str) -> Result<[u8; N]> {
    decode(s)?.try_into().map_err(|v: Vec<u8>| err!(Encoding, "expected {N} bytes, got {}", v.len()))
}

/// `const` 32-byte decoder for pinned constants (panics at compile time on bad input).
pub const fn h32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    assert!(b.len() == 64, "h32 needs 64 hex digits");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (cnib(b[2 * i]) << 4) | cnib(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn cnib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("lower-case hex only"),
    }
}
