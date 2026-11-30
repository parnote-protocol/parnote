// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared helpers for the `parnote-pool` host tests.

#![allow(dead_code)]

use parnote_pool::vk::VerifyingKey;
use serde_json::Value;

pub const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/vectors/v3_test_vectors.json");
pub const DEVNET_VK_JSON: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../../circuits/keys/devnet_test_only/verification_key.json");
pub const DEVNET_PROOF_FIXTURE: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/devnet_test_only_proof.json");

pub fn read_json(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))).expect("json")
}

pub fn family(name: &str) -> Vec<Value> {
    let v = read_json(VECTORS);
    assert_eq!(v["status"], "FROZEN");
    let out: Vec<Value> = v["vectors"].as_array().unwrap().iter().filter(|x| x["family"] == name).cloned().collect();
    assert!(!out.is_empty(), "no vectors for family {name}");
    out
}

pub fn hex(s: &Value) -> Vec<u8> {
    hex_str(s.as_str().expect("hex string"))
}

pub fn hex_str(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

pub fn h32(s: &Value) -> [u8; 32] {
    hex(s).try_into().expect("32 bytes")
}

pub fn dec_u64(s: &Value) -> u64 {
    s.as_str().expect("decimal string").parse().expect("u64")
}

pub fn dec_i64(s: &Value) -> i64 {
    s.as_str().expect("decimal string").parse().expect("i64")
}

/// Decimal string to 32-byte big-endian (independent of the Python generator).
pub fn dec_be32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for c in s.bytes() {
        assert!(c.is_ascii_digit(), "decimal digit expected");
        let mut carry = (c - b'0') as u32;
        for b in out.iter_mut().rev() {
            let v = *b as u32 * 10 + carry;
            *b = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0, "decimal value exceeds 256 bits");
    }
    out
}

fn g1(v: &Value) -> [u8; 64] {
    let a = v.as_array().unwrap();
    assert_eq!(a[2], "1");
    let mut o = [0u8; 64];
    o[..32].copy_from_slice(&dec_be32(a[0].as_str().unwrap()));
    o[32..].copy_from_slice(&dec_be32(a[1].as_str().unwrap()));
    o
}

fn g2(v: &Value) -> [u8; 128] {
    let a = v.as_array().unwrap();
    assert_eq!(a[2], serde_json::json!(["1", "0"]));
    let s = |i: usize, j: usize| dec_be32(a[i][j].as_str().unwrap());
    let mut o = [0u8; 128];
    o[..32].copy_from_slice(&s(0, 1));
    o[32..64].copy_from_slice(&s(0, 0));
    o[64..96].copy_from_slice(&s(1, 1));
    o[96..].copy_from_slice(&s(1, 0));
    o
}

/// snarkjs `verification_key.json` to the alt_bn128 syscall encoding.
pub fn vk_from_snarkjs(v: &Value) -> VerifyingKey {
    assert_eq!(v["protocol"], "groth16");
    assert_eq!(v["curve"], "bn128");
    assert_eq!(v["nPublic"], 7);
    let ic: Vec<[u8; 64]> = v["IC"].as_array().unwrap().iter().map(g1).collect();
    VerifyingKey {
        alpha_g1: g1(&v["vk_alpha_1"]),
        beta_g2: g2(&v["vk_beta_2"]),
        gamma_g2: g2(&v["vk_gamma_2"]),
        delta_g2: g2(&v["vk_delta_2"]),
        ic: ic.try_into().expect("8 IC points"),
    }
}

/// `x + r` as 32 bytes big-endian (wrapping above 2^256 is not needed for the
/// inputs used here, which are all `< 2^254 - r`).
pub fn add_r(x: &[u8; 32]) -> [u8; 32] {
    let r = parnote_pool::constants::R_BN254_BE;
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let s = x[i] as u16 + r[i] as u16 + carry;
        out[i] = s as u8;
        carry = s >> 8;
    }
    assert_eq!(carry, 0);
    out
}
