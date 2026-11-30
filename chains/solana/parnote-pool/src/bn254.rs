// SPDX-License-Identifier: MIT OR Apache-2.0
//! alt_bn128 operations used by the Groth16 verifier.
//!
//! On SBPF these are the raw `sol_alt_bn128_group_op` and
//! `sol_alt_bn128_compression` syscalls (no heap). On host targets they are
//! the validator's own implementations from `solana-bn254`, so host tests see
//! the syscall semantics, including the acceptance of scalars `>= r` by the
//! G1 multiplication (the KS1 `nf + r` finding, which is why the pool checks
//! canonical inputs first).

/// `ALT_BN128_G1_ADD_BE`.
pub const OP_G1_ADD_BE: u64 = 0;
/// `ALT_BN128_G1_MUL_BE`.
pub const OP_G1_MUL_BE: u64 = 2;
/// `ALT_BN128_PAIRING_BE`.
pub const OP_PAIRING_BE: u64 = 3;
/// `ALT_BN128_G1_DECOMPRESS_BE`.
pub const OP_G1_DECOMPRESS_BE: u64 = 1;
/// `ALT_BN128_G2_DECOMPRESS_BE`.
pub const OP_G2_DECOMPRESS_BE: u64 = 3;

/// Number of `(G1, G2)` pairs in the Groth16 pairing check.
pub const PAIRING_PAIRS: usize = 4;
/// Size of one pairing element: 64-byte G1 plus 128-byte G2.
pub const PAIRING_ELEMENT_LEN: usize = 192;

#[cfg(target_os = "solana")]
#[allow(unsafe_code)]
mod imp {
    use pinocchio::syscalls::{sol_alt_bn128_compression, sol_alt_bn128_group_op};

    #[inline(always)]
    fn group_op<const I: usize, const O: usize>(op: u64, input: &[u8; I]) -> Option<[u8; O]> {
        let mut out = [0u8; O];
        // SAFETY: `input` and `out` are valid buffers of the sizes passed; the
        // syscall writes at most `O` bytes for these operations.
        let rc = unsafe { sol_alt_bn128_group_op(op, input.as_ptr(), I as u64, out.as_mut_ptr()) };
        if rc == 0 { Some(out) } else { None }
    }

    #[inline(always)]
    fn compression<const I: usize, const O: usize>(op: u64, input: &[u8; I]) -> Option<[u8; O]> {
        let mut out = [0u8; O];
        // SAFETY: as above, for the compression syscall.
        let rc = unsafe { sol_alt_bn128_compression(op, input.as_ptr(), I as u64, out.as_mut_ptr()) };
        if rc == 0 { Some(out) } else { None }
    }

    pub fn g1_decompress(p: &[u8; 32]) -> Option<[u8; 64]> {
        compression(super::OP_G1_DECOMPRESS_BE, p)
    }
    pub fn g2_decompress(p: &[u8; 64]) -> Option<[u8; 128]> {
        compression(super::OP_G2_DECOMPRESS_BE, p)
    }
    pub fn g1_add(input: &[u8; 128]) -> Option<[u8; 64]> {
        group_op(super::OP_G1_ADD_BE, input)
    }
    pub fn g1_mul(input: &[u8; 96]) -> Option<[u8; 64]> {
        group_op(super::OP_G1_MUL_BE, input)
    }
    pub fn pairing(input: &[u8; super::PAIRING_PAIRS * super::PAIRING_ELEMENT_LEN]) -> Option<[u8; 32]> {
        group_op(super::OP_PAIRING_BE, input)
    }
}

#[cfg(not(target_os = "solana"))]
mod imp {
    use solana_bn254::{
        compression::prelude::{alt_bn128_g1_decompress_be, alt_bn128_g2_decompress_be},
        prelude::{alt_bn128_g1_addition_be, alt_bn128_g1_multiplication_be, alt_bn128_pairing_be},
    };

    fn exact<const O: usize>(v: Result<impl AsRef<[u8]>, impl Sized>) -> Option<[u8; O]> {
        v.ok()?.as_ref().try_into().ok()
    }

    pub fn g1_decompress(p: &[u8; 32]) -> Option<[u8; 64]> {
        alt_bn128_g1_decompress_be(p).ok()
    }
    pub fn g2_decompress(p: &[u8; 64]) -> Option<[u8; 128]> {
        alt_bn128_g2_decompress_be(p).ok()
    }
    pub fn g1_add(input: &[u8; 128]) -> Option<[u8; 64]> {
        exact(alt_bn128_g1_addition_be(input))
    }
    pub fn g1_mul(input: &[u8; 96]) -> Option<[u8; 64]> {
        exact(alt_bn128_g1_multiplication_be(input))
    }
    pub fn pairing(input: &[u8; super::PAIRING_PAIRS * super::PAIRING_ELEMENT_LEN]) -> Option<[u8; 32]> {
        exact(alt_bn128_pairing_be(input))
    }
}

pub use imp::{g1_add, g1_decompress, g1_mul, g2_decompress, pairing};
