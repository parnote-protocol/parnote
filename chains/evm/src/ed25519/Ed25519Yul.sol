// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

/// @title Ed25519Yul
/// @notice On-chain Ed25519 checks of 04-SPEC-EVM-ESCROW-ED25519.md Section 5:
/// `onCurve`, the cofactor-witness opening check `pointCheck` (8 * Q == P) and
/// the fixed-base 2-table t = 7 signed all-odd comb `mulBaseEq` (s * B == P).
/// Field arithmetic uses MULMOD and ADDMOD only; no precompile, no inversion,
/// no square root. The comb table is read from the `ParnoteEd25519Table` data
/// contract with one EXTCODECOPY of 12_288 bytes into free-memory scratch.
/// @dev Gas techniques (each verified against curve25519-dalek by the FFI tests):
/// - SWAR tooth extraction: the 7 bits at positions c + 19 t (t = 0..6) are
///   isolated with one AND and gathered with one MUL by
///   `SWAR_MAGIC = sum_u 2^(108 - 18 u)`; bit 19 t lands at 108 + t. Every
///   partial product sits at a distinct position 108 + 19 t - 18 u (gcd(19, 18)
///   = 1, |t - u| <= 6), so no carry occurs and nothing else falls in bits
///   [108, 115).
/// - Lazy reduction: MULMOD reduces any 256-bit operands, so sums of two
///   reduced values (< 2P < 2^256) and `a + (P - b)` feed MULMOD unreduced.
///   Only the doubled Z, A + B and F of the doubling use ADDMOD, where a plain
///   ADD could exceed 2^256.
/// - T3 is skipped on all 19 j = 1 mixed additions (each is followed by a
///   doubling, which does not read T, or by the final comparison) and in the
///   three witness doublings.
/// Every block is "memory-safe": scratch lives at and above the free memory
/// pointer, never below 0x80, so via-IR stack-to-memory spilling stays enabled.
library Ed25519Yul {
    uint256 internal constant P = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed;
    uint256 internal constant L = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed;
    uint256 internal constant D = 0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3;
    uint256 internal constant BX = 0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a;
    uint256 internal constant BY = 0x6666666666666666666666666666666666666666666666666666666666666658;
    uint256 internal constant NEG_BX = 0x5e96c92c3291ac013f5b1dce022923a396d3389f6ada584d36a9d29f70da2ad3;
    uint256 internal constant NEG_BY = 0x1999999999999999999999999999999999999999999999999999999999999995;
    /// @dev Table bytes and the data contract's runtime size (0x00 STOP + table).
    uint256 internal constant TABLE_LEN = 12_288;
    uint256 internal constant TABLE_RUNTIME_LEN = 12_289;
    /// @dev sum_{t=0..6} 2^(19 t): bit mask of one comb column.
    uint256 internal constant SWAR_MASK = 0x40000800010000200004000080001;
    /// @dev sum_{u=0..6} 2^(108 - 18 u): gathers bit 19 t of the masked column at bit 108 + t.
    uint256 internal constant SWAR_MAGIC = 0x1000040001000040001000040001;

    /// @notice -x^2 + y^2 == 1 + D x^2 y^2 (mod P). Requires x < P and y < P.
    function onCurve(uint256 x, uint256 y) internal pure returns (bool ok) {
        assembly ("memory-safe") {
            let xx := mulmod(x, x, P)
            let yy := mulmod(y, y, P)
            ok := eq(addmod(yy, sub(P, xx), P), addmod(1, mulmod(D, mulmod(xx, yy, P), P), P))
        }
    }

    /// @notice 8 * (qx, qy) in projective (X : Y : Z) by three doublings
    /// (dbl-2008-hwcd, a = -1, T not computed). Requires qx < P and qy < P.
    function mul8(uint256 qx, uint256 qy) internal pure returns (uint256 X, uint256 Y, uint256 Z) {
        assembly ("memory-safe") {
            function dbl(x1, y1, z1) -> x3, y3, z3 {
                let a := mulmod(x1, x1, P)
                let b := mulmod(y1, y1, P)
                let xpy := add(x1, y1)
                let ab := addmod(a, b, P)
                let h := sub(P, ab)
                let e := add(mulmod(xpy, xpy, P), h)
                let g := add(b, sub(P, a))
                let f := addmod(g, sub(P, mulmod(z1, add(z1, z1), P)), P)
                x3 := mulmod(e, f, P)
                y3 := mulmod(g, h, P)
                z3 := mulmod(f, g, P)
            }
            X, Y, Z := dbl(qx, qy, 1)
            X, Y, Z := dbl(X, Y, Z)
            X, Y, Z := dbl(X, Y, Z)
        }
    }

    /// @notice Opening check of Section 5.3. Returns 0 on success, 0x8004
    /// (invalid point: non-canonical, identity or off curve) or 0x8005
    /// (invalid witness: non-canonical, off curve, or 8 * Q != (x, y)).
    function pointCheckCode(uint256 x, uint256 y, uint256 qx, uint256 qy) internal pure returns (uint256) {
        if (x >= P || y >= P || y == 1 || !onCurve(x, y)) return 0x8004;
        if (qx >= P || qy >= P || !onCurve(qx, qy)) return 0x8005;
        (uint256 X, uint256 Y, uint256 Z) = mul8(qx, qy);
        if (Z == 0 || X != mulmod(Z, x, P) || Y != mulmod(Z, y, P)) return 0x8005;
        return 0;
    }

    /// @notice True iff 1 <= s < L, x < P, y < P and (x, y) == s * B (Section 5.4).
    /// @dev `table` MUST be the pinned `ParnoteEd25519Table` (the escrow
    /// constructors verify its size, first byte, SHA-256 and code hash).
    function mulBaseEq(address table, uint256 s, uint256 x, uint256 y) internal view returns (bool ok) {
        if (s == 0 || s >= L || x >= P || y >= P) return false;
        assembly ("memory-safe") {
            // T3 of the mixed addition is returned only when the caller needs it.
            function madd(x1, y1, z1, t1, ypx, ymx, t2d) -> x3, y3, z3, t3 {
                let a := mulmod(add(y1, sub(P, x1)), ymx, P)
                let b := mulmod(add(y1, x1), ypx, P)
                let c := mulmod(t1, t2d, P)
                let d2 := addmod(z1, z1, P)
                let e := add(b, sub(P, a))
                let f := add(d2, sub(P, c))
                let g := add(d2, c)
                let h := add(b, a)
                x3 := mulmod(e, f, P)
                y3 := mulmod(g, h, P)
                z3 := mulmod(f, g, P)
                t3 := mulmod(e, h, P)
            }
            function maddNoT(x1, y1, z1, t1, ypx, ymx, t2d) -> x3, y3, z3 {
                let a := mulmod(add(y1, sub(P, x1)), ymx, P)
                let b := mulmod(add(y1, x1), ypx, P)
                let c := mulmod(t1, t2d, P)
                let d2 := addmod(z1, z1, P)
                let f := add(d2, sub(P, c))
                let g := add(d2, c)
                x3 := mulmod(add(b, sub(P, a)), f, P)
                y3 := mulmod(g, add(b, a), P)
                z3 := mulmod(f, g, P)
            }
            function dblT(x1, y1, z1) -> x3, y3, z3, t3 {
                let a := mulmod(x1, x1, P)
                let b := mulmod(y1, y1, P)
                let xpy := add(x1, y1)
                let ab := addmod(a, b, P)
                let h := sub(P, ab)
                let e := add(mulmod(xpy, xpy, P), h)
                let g := add(b, sub(P, a))
                let f := addmod(g, sub(P, mulmod(z1, add(z1, z1), P)), P)
                x3 := mulmod(e, f, P)
                y3 := mulmod(g, h, P)
                z3 := mulmod(f, g, P)
                t3 := mulmod(e, h, P)
            }
            // Entry address of the column word w in table base `tb`, plus the sign.
            function entry(tb, w) -> e, neg {
                neg := iszero(shr(6, w))
                e := add(tb, mul(and(xor(w, mul(0x3f, neg)), 0x3f), 96))
            }
            function column(kj, c) -> w {
                w := and(shr(108, mul(and(shr(c, kj), SWAR_MASK), SWAR_MAGIC)), 0x7f)
            }

            let tb0 := mload(0x40)
            extcodecopy(table, tb0, 1, TABLE_LEN)
            let tb1 := add(tb0, 6144)
            // s1 = s (odd) or s + L (even); k = s1 >> 1 < 2^253. k1 carries bits
            // [133, 265) of k with the forced top digit b_265 at bit 132.
            let k0 := shr(1, add(s, mul(L, iszero(and(s, 1)))))
            let k1 := or(shr(133, k0), shl(132, 1))
            let X := 0
            let Y := 1
            let Z := 1
            let T := 0
            for { let c := 18 } 1 { c := sub(c, 1) } {
                let e, neg := entry(tb0, column(k0, c))
                let ypx := mload(e)
                let ymx := mload(add(e, 0x20))
                let t2d := mload(add(e, 0x40))
                if neg {
                    let tmp := ypx
                    ypx := ymx
                    ymx := tmp
                    t2d := sub(P, t2d)
                }
                X, Y, Z, T := madd(X, Y, Z, T, ypx, ymx, t2d)
                e, neg := entry(tb1, column(k1, c))
                ypx := mload(e)
                ymx := mload(add(e, 0x20))
                t2d := mload(add(e, 0x40))
                if neg {
                    let tmp := ypx
                    ypx := ymx
                    ymx := tmp
                    t2d := sub(P, t2d)
                }
                X, Y, Z := maddNoT(X, Y, Z, T, ypx, ymx, t2d)
                if iszero(c) { break }
                X, Y, Z, T := dblT(X, Y, Z)
            }
            ok := and(iszero(iszero(Z)), and(eq(X, mulmod(Z, x, P)), eq(Y, mulmod(Z, y, P))))
        }
    }

    /// @notice SHA-256 of the 12_288 table bytes of `table` (bytes [1, 12_289) of its code).
    function tableSha256(address table) internal view returns (bytes32 h) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            extcodecopy(table, m, 1, TABLE_LEN)
            // Bind the call first: Yul evaluates arguments right to left.
            let success := staticcall(gas(), 0x02, m, TABLE_LEN, m, 0x20)
            if iszero(and(success, eq(returndatasize(), 0x20))) { revert(0, 0) }
            h := mload(m)
        }
    }

    /// @notice First code byte of `table` (0x00 STOP for the data contract).
    function firstCodeByte(address table) internal view returns (uint256 b) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, not(0))
            extcodecopy(table, m, 0, 1)
            b := byte(0, mload(m))
        }
    }
}
