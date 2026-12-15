// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {VerifyingKey} from "./VerifyingKey.sol";

/// @title Groth16Verifier
/// @notice BN254 Groth16 verification of circuits/transact.circom through the
/// EIP-196 / EIP-197 precompiles 0x06 (ecAdd), 0x07 (ecMul) and 0x08
/// (ecPairing), per 01-SPEC-EVM-POOL.md Section 9.
abstract contract Groth16Verifier is VerifyingKey {
    /// @notice BN254 base-field modulus.
    uint256 internal constant P_BN254 = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47;

    uint16 internal constant ERR_NON_CANONICAL = 0x5009;
    uint16 internal constant ERR_INVALID_PROOF = 0x500E;

    /// @notice Verifies the proof at calldata offset `argsCd` (the head of a
    /// `TransactArgs` struct: proof words at +0x000..+0x100, then root, nf0,
    /// nf1, cm0, cm1 at +0x100..+0x1a0) against the seven public inputs
    /// `root, nf0, nf1, cm0, cm1, packed, ext`.
    /// @dev Returns 0 on success, 0x5009 if a proof word is >= P_BN254, and
    /// 0x500E for an infinity point, a precompile failure, a wrong return
    /// size or a pairing result other than exactly 1. The five calldata
    /// inputs MUST already be < R_BN254 (pool step 7). Gas: ecMul and ecAdd are
    /// skipped for every zero input. One 768-byte buffer at the free-memory
    /// pointer is used in place: vk_x is accumulated directly in the pair-2
    /// slot, so the pairing input needs no extra copy.
    function _verifyProof(uint256 argsCd, uint256 packed, uint256 ext) internal view virtual returns (uint256 code) {
        assembly ("memory-safe") {
            let b := mload(0x40)
            // 1. Proof words < P_BN254; 2. infinity rejection.
            let w0 := calldataload(argsCd)
            let w1 := calldataload(add(argsCd, 0x20))
            let w2 := calldataload(add(argsCd, 0x40))
            let w3 := calldataload(add(argsCd, 0x60))
            let w4 := calldataload(add(argsCd, 0x80))
            let w5 := calldataload(add(argsCd, 0xa0))
            let w6 := calldataload(add(argsCd, 0xc0))
            let w7 := calldataload(add(argsCd, 0xe0))
            let p := P_BN254
            let bad :=
                or(
                    or(or(iszero(lt(w0, p)), iszero(lt(w1, p))), or(iszero(lt(w2, p)), iszero(lt(w3, p)))),
                    or(or(iszero(lt(w4, p)), iszero(lt(w5, p))), or(iszero(lt(w6, p)), iszero(lt(w7, p))))
                )
            switch bad
            case 1 { code := ERR_NON_CANONICAL }
            default {
                let inf := or(or(iszero(or(w0, w1)), iszero(or(or(w2, w3), or(w4, w5)))), iszero(or(w6, w7)))
                switch inf
                case 1 { code := ERR_INVALID_PROOF }
                default {
                    // 3. vk_x = IC0 + sum input_i * IC[i + 1], accumulated at b+0x180.
                    //    ecMul input at b+0x1c0 (x, y, s) -> output b+0x1c0 (x, y);
                    //    then b+0x180..b+0x200 is exactly the ecAdd input (acc, mul).
                    let ok := 1
                    mstore(add(b, 0x180), IC0_X)
                    mstore(add(b, 0x1a0), IC0_Y)
                    function term(buf, okIn, x, y, s) -> okOut {
                        okOut := okIn
                        if s {
                            mstore(add(buf, 0x1c0), x)
                            mstore(add(buf, 0x1e0), y)
                            mstore(add(buf, 0x200), s)
                            let r1 := staticcall(gas(), 0x07, add(buf, 0x1c0), 0x60, add(buf, 0x1c0), 0x40)
                            okOut := and(okOut, and(r1, eq(returndatasize(), 0x40)))
                            let r2 := staticcall(gas(), 0x06, add(buf, 0x180), 0x80, add(buf, 0x180), 0x40)
                            okOut := and(okOut, and(r2, eq(returndatasize(), 0x40)))
                        }
                    }
                    ok := term(b, ok, IC1_X, IC1_Y, calldataload(add(argsCd, 0x100)))
                    ok := term(b, ok, IC2_X, IC2_Y, calldataload(add(argsCd, 0x120)))
                    ok := term(b, ok, IC3_X, IC3_Y, calldataload(add(argsCd, 0x140)))
                    ok := term(b, ok, IC4_X, IC4_Y, calldataload(add(argsCd, 0x160)))
                    ok := term(b, ok, IC5_X, IC5_Y, calldataload(add(argsCd, 0x180)))
                    ok := term(b, ok, IC6_X, IC6_Y, packed)
                    ok := term(b, ok, IC7_X, IC7_Y, ext)
                    // 4. Pairing input, four pairs of G1[64] || G2[128].
                    calldatacopy(b, argsCd, 0xc0) // negA, B (wire order already EIP-197)
                    mstore(add(b, 0x0c0), ALPHA_X)
                    mstore(add(b, 0x0e0), ALPHA_Y)
                    mstore(add(b, 0x100), BETA_X_IM)
                    mstore(add(b, 0x120), BETA_X_RE)
                    mstore(add(b, 0x140), BETA_Y_IM)
                    mstore(add(b, 0x160), BETA_Y_RE)
                    // b+0x180, b+0x1a0 hold vk_x.
                    mstore(add(b, 0x1c0), GAMMA_X_IM)
                    mstore(add(b, 0x1e0), GAMMA_X_RE)
                    mstore(add(b, 0x200), GAMMA_Y_IM)
                    mstore(add(b, 0x220), GAMMA_Y_RE)
                    calldatacopy(add(b, 0x240), add(argsCd, 0xc0), 0x40) // C
                    mstore(add(b, 0x280), DELTA_X_IM)
                    mstore(add(b, 0x2a0), DELTA_X_RE)
                    mstore(add(b, 0x2c0), DELTA_Y_IM)
                    mstore(add(b, 0x2e0), DELTA_Y_RE)
                    // 5. e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1.
                    let r := staticcall(gas(), 0x08, b, 0x300, b, 0x20)
                    ok := and(ok, and(r, eq(returndatasize(), 0x20)))
                    ok := and(ok, eq(mload(b), 1))
                    if iszero(ok) { code := ERR_INVALID_PROOF }
                }
            }
        }
    }
}
