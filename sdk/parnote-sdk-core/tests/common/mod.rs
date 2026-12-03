// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared helpers of the integration tests.
#![allow(dead_code)]

use std::sync::OnceLock;

use serde_json::Value;

pub const VECTORS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/v3_test_vectors.json");

/// The frozen spec vectors (read-only).
pub fn doc() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| serde_json::from_str(&std::fs::read_to_string(VECTORS_PATH).expect("read vectors")).expect("json"))
}

pub fn family(name: &str) -> Vec<&'static Value> {
    let v: Vec<&Value> = doc()["vectors"].as_array().unwrap().iter().filter(|v| v["family"] == name).collect();
    assert!(!v.is_empty(), "family {name} is empty");
    v
}

pub fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing string {k} in {v}"))
}

pub fn bytes(v: &Value, k: &str) -> Vec<u8> {
    parnote_sdk_core::hex::decode(s(v, k)).unwrap()
}

pub fn b32(v: &Value, k: &str) -> [u8; 32] {
    bytes(v, k).try_into().unwrap()
}

pub fn b16(v: &Value, k: &str) -> [u8; 16] {
    bytes(v, k).try_into().unwrap()
}

pub fn u64s(v: &Value, k: &str) -> u64 {
    s(v, k).parse().unwrap()
}

pub fn i64s(v: &Value, k: &str) -> i64 {
    s(v, k).parse().unwrap()
}

pub fn boolean(v: &Value, k: &str) -> bool {
    v[k].as_bool().unwrap_or_else(|| panic!("missing bool {k}"))
}

pub fn hx(b: &[u8]) -> String {
    parnote_sdk_core::hex::encode(b)
}

/// Deterministic CSPRNG for tests (ChaCha-like from SHA-256 counter mode;
/// marked `CryptoRng` because it is seeded from a fixed secret per test and
/// only ever used for test fixtures).
#[derive(Clone, Debug)]
pub struct TestRng {
    seed: [u8; 32],
    ctr: u64,
    buf: Vec<u8>,
}

impl TestRng {
    pub fn new(label: &str) -> Self {
        use sha2::{Digest, Sha256};
        TestRng { seed: Sha256::digest(label.as_bytes()).into(), ctr: 0, buf: Vec::new() }
    }
}

impl rand_core::RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        use sha2::{Digest, Sha256};
        for d in dest.iter_mut() {
            if self.buf.is_empty() {
                let h = Sha256::new().chain_update(self.seed).chain_update(self.ctr.to_le_bytes()).finalize();
                self.ctr += 1;
                self.buf = h.to_vec();
            }
            *d = self.buf.remove(0);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for TestRng {}

/// An RNG that returns fixed bytes (then zeros): drives `encryption::encrypt`
/// with a chosen ephemeral key for deterministic vectors, without the
/// `test-vectors` feature.
#[derive(Clone, Debug)]
pub struct FixedRng(pub Vec<u8>);

impl rand_core::RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for d in dest.iter_mut() {
            *d = if self.0.is_empty() { 0 } else { self.0.remove(0) };
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for FixedRng {}

/// `encryption::encrypt` with a fixed ephemeral secret (vectors only).
pub fn encrypt_esk(
    esk: &[u8; 32],
    view_pub: &[u8; 32],
    amount: u64,
    blind: &[u8; 32],
) -> parnote_sdk_core::Result<[u8; 89]> {
    parnote_sdk_core::note::encryption::encrypt(&mut FixedRng(esk.to_vec()), view_pub, amount, blind)
}
