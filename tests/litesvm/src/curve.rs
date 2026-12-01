// SPDX-License-Identifier: MIT OR Apache-2.0
//! Ed25519 helpers written against `ESCROW_ED25519.md` Sections 4 and 9, using
//! `curve25519-dalek` (independent of the program's syscall-based checks).

use std::sync::OnceLock;

use curve25519_dalek::{
    constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION},
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::Identity,
};
use serde_json::Value;
use sha3::{Digest, Keccak256};

use crate::{hex, hex32};

/// `l`, little-endian (`spec/vectors` `constants.ed25519_l_le_hex`).
pub const L_LE: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

/// `p = 2^255 - 19`, little-endian.
fn p_le() -> [u8; 32] {
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
}

/// `a < b` for 32-byte little-endian integers.
pub fn lt_le(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

fn decompress(b: &[u8; 32]) -> Option<EdwardsPoint> {
    CompressedEdwardsY(*b).decompress()
}

/// `escrow_point_check` (Section 4.1), checks 1 to 5 in order.
pub fn point_check(b: &[u8; 32]) -> bool {
    let mut y = *b;
    y[31] &= 0x7f;
    // 1. y < p.
    if !lt_le(&y, &p_le()) {
        return false;
    }
    // 2. Decodes on the curve.
    let Some(pt) = decompress(b) else {
        return false;
    };
    // 3. Not a -0 encoding: (y == 1 || y == p - 1) with the sign bit set.
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut p_minus_1 = p_le();
    p_minus_1[0] -= 1;
    if (y == one || y == p_minus_1) && b[31] & 0x80 != 0 {
        return false;
    }
    // 4. Not the identity; 5. prime-order subgroup.
    pt != EdwardsPoint::identity() && pt.is_torsion_free()
}

/// `1 <= s <= l - 1` for a little-endian scalar (Section 4.3).
pub fn scalar_canonical(s: &[u8; 32]) -> bool {
    *s != [0u8; 32] && lt_le(s, &hex32(L_LE))
}

/// `s * G` (compressed) for a canonical scalar.
pub fn mul_base(s: &[u8; 32]) -> [u8; 32] {
    (ED25519_BASEPOINT_POINT * Scalar::from_bytes_mod_order(*s)).compress().to_bytes()
}

/// `s * P` (compressed) for a valid point (plain multiplication, no cofactor).
pub fn mul(s: &[u8; 32], p: &[u8; 32]) -> [u8; 32] {
    (decompress(p).expect("valid point") * Scalar::from_bytes_mod_order(*s)).compress().to_bytes()
}

/// `-P` (compressed) for a valid point.
pub fn neg(p: &[u8; 32]) -> [u8; 32] {
    (-decompress(p).expect("valid point")).compress().to_bytes()
}

/// `P + Q` (compressed) for valid points.
pub fn add(p: &[u8; 32], q: &[u8; 32]) -> [u8; 32] {
    (decompress(p).expect("valid point") + decompress(q).expect("valid point")).compress().to_bytes()
}

pub fn identity() -> [u8; 32] {
    EdwardsPoint::identity().compress().to_bytes()
}

/// The 8 points of `E[8]` (index 0 is the identity).
pub fn torsion_points() -> [[u8; 32]; 8] {
    EIGHT_TORSION.map(|p| p.compress().to_bytes())
}

/// `H_s(x) = sc_reduce32(Keccak256(x))` (Section 9.1).
pub fn h_s(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    let d: [u8; 32] = h.finalize().into();
    Scalar::from_bytes_mod_order(d).to_bytes()
}

/// Swap scalars of Section 9.2: `(s, u)` for a role (`"sa"`/`"ua"` or `"sb"`/`"ub"`).
pub fn swap_scalars(alice: bool, seed: &[u8; 32], program_id: &[u8; 32], salt: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let (ts, tu): (&[u8], &[u8]) =
        if alice { (b"parnote-sa-v3", b"parnote-ua-v3") } else { (b"parnote-sb-v3", b"parnote-ub-v3") };
    (h_s(&[ts, seed, program_id, salt]), h_s(&[tu, seed, program_id, salt]))
}

/// `(a + b) mod l` for little-endian scalars.
pub fn scalar_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    (Scalar::from_bytes_mod_order(*a) + Scalar::from_bytes_mod_order(*b)).to_bytes()
}

/// `a + b` as 256-bit little-endian integers (wrapping; used for `s + l` aliases).
pub fn add_le(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut c = 0u16;
    for i in 0..32 {
        let s = a[i] as u16 + b[i] as u16 + c;
        out[i] = s as u8;
        c = s >> 8;
    }
    out
}

/// One `ed25519_point_check` vector of `spec/vectors/v3_test_vectors.json`.
#[derive(Clone, Debug)]
pub struct PointVector {
    pub id: String,
    pub point: [u8; 32],
    pub accept: bool,
}

pub const VECTORS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/v3_test_vectors.json");

/// The frozen vector file (read-only).
pub fn vectors() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| {
        let text = std::fs::read_to_string(VECTORS_PATH).unwrap_or_else(|e| panic!("read {VECTORS_PATH}: {e}"));
        serde_json::from_str(&text).expect("vectors JSON")
    })
}

/// All 42 `ed25519_point_check` vectors.
pub fn point_vectors() -> Vec<PointVector> {
    vectors()["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .filter(|v| v["family"] == "ed25519_point_check")
        .map(|v| {
            let input = &v["input"];
            let point_hex = ["point_hex", "encoding_hex", "P_hex", "bytes_hex"]
                .iter()
                .find_map(|k| input[*k].as_str())
                .unwrap_or_else(|| panic!("no point field in {}", v["id"]));
            let exp = &v["expected"];
            let accept = ["accept", "escrow_point_check", "valid", "verdict"]
                .iter()
                .find_map(|k| match &exp[*k] {
                    Value::Bool(b) => Some(*b),
                    Value::String(s) => Some(s == "accept" || s == "ACCEPT" || s == "true"),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("no verdict in {}", v["id"]));
            PointVector {
                id: v["id"].as_str().expect("id").to_string(),
                point: hex(point_hex).try_into().expect("32"),
                accept,
            }
        })
        .collect()
}
