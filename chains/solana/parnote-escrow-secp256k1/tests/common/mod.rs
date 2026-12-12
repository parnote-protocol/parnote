// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared helpers of the host tests (included with `mod common;`).
#![allow(dead_code)]

use k256::{
    AffinePoint, FieldBytes, ProjectivePoint, Scalar,
    elliptic_curve::{
        bigint::Reduce,
        point::AffineCoordinates,
        sec1::{FromSec1Point, ToSec1Point},
    },
};
use serde_json::Value;

pub fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/vectors/escrow_secp256k1_v2_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

pub fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn h32(v: &Value) -> [u8; 32] {
    hex(v.as_str().unwrap()).try_into().unwrap()
}

pub fn h33(v: &Value) -> [u8; 33] {
    hex(v.as_str().unwrap()).try_into().unwrap()
}

/// `b mod N` as a k256 scalar.
pub fn red(b: &[u8; 32]) -> Scalar {
    <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(*b))
}

pub fn sbytes(s: &Scalar) -> [u8; 32] {
    s.to_bytes().as_slice().try_into().unwrap()
}

/// `s * G`, compressed (33 B) and uncompressed `x || y` (64 B).
pub fn point(s: &Scalar) -> ([u8; 33], [u8; 64]) {
    let a = (ProjectivePoint::GENERATOR * s).to_affine();
    let c: [u8; 33] = a.to_sec1_point(true).as_bytes().try_into().unwrap();
    let u: [u8; 64] = a.to_sec1_point(false).as_bytes()[1..].try_into().unwrap();
    (c, u)
}

pub fn decompress(c: &[u8; 33]) -> AffinePoint {
    AffinePoint::from_sec1_bytes(c).expect("valid point")
}

pub fn xonly(a: &AffinePoint) -> [u8; 32] {
    a.x().as_slice().try_into().unwrap()
}

pub fn y_odd(a: &AffinePoint) -> bool {
    bool::from(a.y_is_odd())
}

/// Deterministic xorshift generator.
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn bytes32(&mut self) -> [u8; 32] {
        let mut b = [0u8; 32];
        for c in b.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_be_bytes());
        }
        b
    }
}
