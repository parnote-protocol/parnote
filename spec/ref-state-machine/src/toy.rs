// SPDX-License-Identifier: CC0-1.0
//! Non-cryptographic stand-ins used only by the property tests.
//!
//! These are deliberately NOT secure. They model the algebra the state machines rely
//! on (a prime-order group with an 8-torsion flag; collision-resistant-looking hashes),
//! so state-transition properties can be checked exhaustively without crypto crates.

use crate::escrow::EscrowGroup;
use crate::pool::{AccountKeys, PoolCrypto, TransactInput};

/// Prime q = 2^31 - 1 standing in for the Ed25519 group order l.
pub const Q: u64 = 2_147_483_647;

/// A point is its discrete log modulo `Q`, plus an optional torsion component and a
/// "non-canonical encoding" marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToyPoint {
    pub dlog: u64,
    pub torsion: u8,
    pub noncanonical: bool,
}

impl ToyPoint {
    pub fn new(dlog: u64) -> Self {
        ToyPoint { dlog: dlog % Q, torsion: 0, noncanonical: false }
    }
}

pub struct ToyGroup;

impl EscrowGroup for ToyGroup {
    type Point = ToyPoint;
    type Scalar = u64;
    fn point_check(&self, p: &ToyPoint) -> bool {
        !p.noncanonical && p.torsion == 0 && p.dlog % Q != 0
    }
    fn add(&self, a: &ToyPoint, b: &ToyPoint) -> ToyPoint {
        ToyPoint { dlog: (a.dlog + b.dlog) % Q, torsion: (a.torsion + b.torsion) % 8, noncanonical: false }
    }
    fn neg(&self, a: &ToyPoint) -> ToyPoint {
        ToyPoint { dlog: (Q - a.dlog % Q) % Q, torsion: (8 - a.torsion % 8) % 8, noncanonical: false }
    }
    fn is_identity(&self, a: &ToyPoint) -> bool {
        a.dlog % Q == 0 && a.torsion == 0
    }
    fn scalar_canonical(&self, s: &u64) -> bool {
        *s >= 1 && *s < Q
    }
    fn mul_base(&self, s: &u64) -> ToyPoint {
        ToyPoint::new(*s)
    }
}

fn mix(parts: &[&[u8]]) -> [u8; 32] {
    // FNV-1a style 4-lane mixing; output top byte cleared so it is always < r.
    let mut lanes = [0xcbf2_9ce4_8422_2325u64, 0x8422_2325_cbf2_9ce4, 0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321];
    for (n, p) in parts.iter().enumerate() {
        for (i, b) in p.iter().enumerate() {
            let l = (i + n) % 4;
            lanes[l] ^= *b as u64;
            lanes[l] = lanes[l].wrapping_mul(0x0000_0100_0000_01b3).rotate_left(5) ^ lanes[(l + 1) % 4];
        }
        lanes[n % 4] ^= p.len() as u64;
    }
    for _ in 0..4 {
        for l in 0..4 {
            lanes[l] = lanes[l].wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ lanes[(l + 3) % 4].rotate_right(17);
        }
    }
    let mut out = [0u8; 32];
    for l in 0..4 {
        out[8 * l..8 * l + 8].copy_from_slice(&lanes[l].to_be_bytes());
    }
    out[0] &= 0x1f;
    out
}

/// Toy pool crypto: proofs are "valid" iff `proof[0] == 1`.
pub struct ToyPoolCrypto;

impl PoolCrypto for ToyPoolCrypto {
    fn hash2(&self, l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        mix(&[b"h2", l, r])
    }
    fn ext_hash(&self, i: &TransactInput, k: &AccountKeys) -> [u8; 32] {
        let mut h = mix(&[b"ext", &[i.flags], &k.depositor.0.to_le_bytes(), &k.recipient.0.to_le_bytes(), &i.ct]);
        h[0] = 0; // Truncate248_MSB: top byte zero
        h
    }
    fn verify_groth16(&self, proof: &[u8; 128], _publics: &[[u8; 32]; 7]) -> bool {
        proof[0] == 1
    }
    fn sync_step(&self, acc: &[u8; 32], inserted: u8, i: &TransactInput) -> [u8; 32] {
        mix(&[b"sync", acc, &[inserted], &i.cm_0, &i.cm_1, &i.nf_0, &i.nf_1, &i.ct])
    }
}
