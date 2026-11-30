// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared helpers for the `parnote-escrow-ed25519` host tests.

#![allow(dead_code)]

use serde_json::Value;

/// `rng.pick(&[...])` with arguments that themselves draw from `rng`.
#[allow(unused_macros)]
macro_rules! pick {
    ($rng:expr, [$($x:expr),* $(,)?]) => {{
        let xs = [$($x),*];
        $rng.pick(&xs)
    }};
}

pub const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/vectors/v3_test_vectors.json");

pub fn read_json(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))).expect("json")
}

pub fn vectors() -> Value {
    let v = read_json(VECTORS);
    assert_eq!(v["status"], "FROZEN");
    v
}

pub fn family(name: &str) -> Vec<Value> {
    let v = vectors();
    let out: Vec<Value> = v["vectors"].as_array().unwrap().iter().filter(|x| x["family"] == name).cloned().collect();
    assert!(!out.is_empty(), "no vectors for family {name}");
    out
}

pub fn hex_str(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

pub fn hex(s: &Value) -> Vec<u8> {
    hex_str(s.as_str().expect("hex string"))
}

pub fn h32(s: &Value) -> [u8; 32] {
    hex(s).try_into().expect("32 bytes")
}

pub fn h16(s: &Value) -> [u8; 16] {
    hex(s).try_into().expect("16 bytes")
}

pub fn dec_u64(s: &Value) -> u64 {
    s.as_str().expect("decimal string").parse().expect("u64")
}

pub fn dec_i64(s: &Value) -> i64 {
    s.as_str().expect("decimal string").parse().expect("i64")
}

pub fn tag16(s: &str) -> [u8; 16] {
    let mut t = [0u8; 16];
    t[..s.len()].copy_from_slice(s.as_bytes());
    t
}

/// SplitMix64: a dependency-free deterministic generator for randomized tests.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
    pub fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
}
