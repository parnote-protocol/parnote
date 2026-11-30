// SPDX-License-Identifier: MIT OR Apache-2.0
//! Production cryptography: `Poseidon(2)`, the sync accumulator, and the
//! [`ChainCrypto`] implementation of [`PoolCrypto`].
//!
//! `sol_poseidon` on SBPF; on host targets the validator's own implementation
//! (`solana-poseidon`, `light-poseidon`), so host tests exercise the exact
//! semantics of the syscall (BN254 x5, `t = 3`, big-endian 32-byte inputs `< r`).

use parnote_cpi::{ExtHashInputs, SYNC_TAG, TransactView, ext_hash_from_inputs, hash::sha256v};

use crate::{
    constants::TREE_DEPTH,
    error::PoolError,
    groth16,
    state::{PoolCrypto, TransactKeys},
    vk::VerifyingKey,
};

/// Decodes 64 hex characters at compile time.
pub const fn hex32(s: &str) -> [u8; 32] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("hex32: lowercase hex expected"),
        }
    }
    let b = s.as_bytes();
    assert!(b.len() == 64, "hex32: 64 hex characters expected");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// Empty-subtree roots: `zeros[0] = 0`, `zeros[k + 1] = Poseidon(zeros[k], zeros[k])`;
/// `zeros[32]` is the empty root (vectors `merkle.zero_subtrees`).
pub const ZEROS: [[u8; 32]; TREE_DEPTH + 1] = [
    hex32("0000000000000000000000000000000000000000000000000000000000000000"),
    hex32("2098f5fb9e239eab3ceac3f27b81e481dc3124d55ffed523a839ee8446b64864"),
    hex32("1069673dcdb12263df301a6ff584a7ec261a44cb9dc68df067a4774460b1f1e1"),
    hex32("18f43331537ee2af2e3d758d50f72106467c6eea50371dd528d57eb2b856d238"),
    hex32("07f9d837cb17b0d36320ffe93ba52345f1b728571a568265caac97559dbc952a"),
    hex32("2b94cf5e8746b3f5c9631f4c5df32907a699c58c94b2ad4d7b5cec1639183f55"),
    hex32("2dee93c5a666459646ea7d22cca9e1bcfed71e6951b953611d11dda32ea09d78"),
    hex32("078295e5a22b84e982cf601eb639597b8b0515a88cb5ac7fa8a4aabe3c87349d"),
    hex32("2fa5e5f18f6027a6501bec864564472a616b2e274a41211a444cbe3a99f3cc61"),
    hex32("0e884376d0d8fd21ecb780389e941f66e45e7acce3e228ab3e2156a614fcd747"),
    hex32("1b7201da72494f1e28717ad1a52eb469f95892f957713533de6175e5da190af2"),
    hex32("1f8d8822725e36385200c0b201249819a6e6e1e4650808b5bebc6bface7d7636"),
    hex32("2c5d82f66c914bafb9701589ba8cfcfb6162b0a12acf88a8d0879a0471b5f85a"),
    hex32("14c54148a0940bb820957f5adf3fa1134ef5c4aaa113f4646458f270e0bfbfd0"),
    hex32("190d33b12f986f961e10c0ee44d8b9af11be25588cad89d416118e4bf4ebe80c"),
    hex32("22f98aa9ce704152ac17354914ad73ed1167ae6596af510aa5b3649325e06c92"),
    hex32("2a7c7c9b6ce5880b9f6f228d72bf6a575a526f29c66ecceef8b753d38bba7323"),
    hex32("2e8186e558698ec1c67af9c14d463ffc470043c9c2988b954d75dd643f36b992"),
    hex32("0f57c5571e9a4eab49e2c8cf050dae948aef6ead647392273546249d1c1ff10f"),
    hex32("1830ee67b5fb554ad5f63d4388800e1cfe78e310697d46e43c9ce36134f72cca"),
    hex32("2134e76ac5d21aab186c2be1dd8f84ee880a1e46eaf712f9d371b6df22191f3e"),
    hex32("19df90ec844ebc4ffeebd866f33859b0c051d8c958ee3aa88f8f8df3db91a5b1"),
    hex32("18cca2a66b5c0787981e69aefd84852d74af0e93ef4912b4648c05f722efe52b"),
    hex32("2388909415230d1b4d1304d2d54f473a628338f2efad83fadf05644549d2538d"),
    hex32("27171fb4a97b6cc0e9e8f543b5294de866a2af2c9c8d0b1d96e673e4529ed540"),
    hex32("2ff6650540f629fd5711a0bc74fc0d28dcb230b9392583e5f8d59696dde6ae21"),
    hex32("120c58f143d491e95902f7f5277778a2e0ad5168f6add75669932630ce611518"),
    hex32("1f21feb70d3f21b07bf853d5e5db03071ec495a0a565a21da2d665d279483795"),
    hex32("24be905fa71335e14c638cc0f66a8623a826e768068a9e968bb1a1dde18a72d2"),
    hex32("0f8666b62ed17491c50ceadead57d4cd597ef3821d65c328744c74e553dac26d"),
    hex32("0918d46bf52d98b034413f4a1a1c41594e7a7a3f6ae08cb43d1a2a230e1959ef"),
    hex32("1bbeb01b4c479ecde76917645e404dfa2e26f90d0afc5a65128513ad375c5ff2"),
    hex32("2f68a1c58e257e42a17a6c61dff5551ed560b9922ab119d5ac8e184c9734ead9"),
];

/// `Poseidon(2)(left, right)` over BN254 with circomlib `x5` parameters,
/// big-endian 32-byte inputs and output (Section 9).
#[cfg(target_os = "solana")]
#[allow(unsafe_code)]
pub fn poseidon2(left: &[u8; 32], right: &[u8; 32]) -> Result<[u8; 32], PoolError> {
    /// `solana_poseidon::Parameters::Bn254X5`.
    const PARAMETERS_BN254_X5: u64 = 0;
    /// `solana_poseidon::Endianness::BigEndian`.
    const ENDIANNESS_BIG_ENDIAN: u64 = 0;
    /// The `(addr, len)` pair the syscall ABI expects for each input, with a
    /// guaranteed layout (a Rust `&[u8]` fat pointer has no layout guarantee).
    #[repr(C)]
    struct SolBytes {
        addr: *const u8,
        len: u64,
    }
    let vals = [SolBytes { addr: left.as_ptr(), len: 32 }, SolBytes { addr: right.as_ptr(), len: 32 }];
    let mut out = [0u8; 32];
    // SAFETY: `vals` is an array of two `repr(C)` (pointer, length) pairs that
    // point into `left` and `right`, which outlive the call, and `out` is a
    // valid 32-byte output buffer.
    let rc = unsafe {
        pinocchio::syscalls::sol_poseidon(
            PARAMETERS_BN254_X5,
            ENDIANNESS_BIG_ENDIAN,
            vals.as_ptr() as *const u8,
            vals.len() as u64,
            out.as_mut_ptr(),
        )
    };
    if rc == 0 { Ok(out) } else { Err(PoolError::HashFailed) }
}

/// `Poseidon(2)(left, right)` (host: the validator's reference implementation).
#[cfg(not(target_os = "solana"))]
pub fn poseidon2(left: &[u8; 32], right: &[u8; 32]) -> Result<[u8; 32], PoolError> {
    use solana_poseidon::{Endianness, Parameters, hashv};
    hashv(Parameters::Bn254X5, Endianness::BigEndian, &[left, right])
        .map(|h| h.to_bytes())
        .map_err(|_| PoolError::HashFailed)
}

/// `SHA256("parnote-sync-v3" || acc || inserted_flag || cm_0 || cm_1 || nf_0 || nf_1 || ct_0 || ct_1)`
/// (Section 11).
pub fn sync_step(acc: &[u8; 32], inserted: u8, input: &TransactView<'_>) -> [u8; 32] {
    sha256v(&[SYNC_TAG, acc, &[inserted], input.cm_0, input.cm_1, input.nf_0, input.nf_1, input.ct])
}

/// Production [`PoolCrypto`]: syscalls on SBPF, reference implementations on host.
pub struct ChainCrypto<'a> {
    /// The `parnote-pool` program ID (enters `ext_hash`).
    pub program_id: &'a [u8; 32],
    /// The embedded verifying key.
    pub vk: &'a VerifyingKey,
}

impl PoolCrypto for ChainCrypto<'_> {
    #[inline]
    fn hash2(&self, left: &[u8; 32], right: &[u8; 32]) -> Result<[u8; 32], PoolError> {
        poseidon2(left, right)
    }

    #[inline]
    fn zeros(&self) -> &[[u8; 32]; TREE_DEPTH + 1] {
        &ZEROS
    }

    fn ext_hash(&self, input: &TransactView<'_>, keys: &TransactKeys<'_>) -> [u8; 32] {
        ext_hash_from_inputs(&ExtHashInputs {
            program_id: self.program_id,
            flags: input.flags,
            depositor: keys.depositor,
            recipient: keys.recipient,
            fee_recipient: keys.fee_recipient,
            adapter_data_hash: input.adapter_data_hash,
            public_in: input.public_in,
            public_out: input.public_out,
            fee: input.fee,
            ct_0: input.ct_0,
            ct_1: input.ct_1,
        })
    }

    #[inline]
    fn verify_groth16(&self, proof: &[u8; 128], publics: &[[u8; 32]; 7]) -> bool {
        groth16::verify(self.vk, proof, publics)
    }

    #[inline]
    fn sync_step(&self, acc: &[u8; 32], inserted: u8, input: &TransactView<'_>) -> [u8; 32] {
        sync_step(acc, inserted, input)
    }
}
