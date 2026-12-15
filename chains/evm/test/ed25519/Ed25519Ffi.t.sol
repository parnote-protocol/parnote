// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Ed25519Harness} from "../harness/Ed25519Harness.sol";
import {Ed25519Yul as E} from "../../src/ed25519/Ed25519Yul.sol";
import {Ed25519Constants as C} from "../../src/ed25519/Ed25519Constants.sol";

/// @notice EE-3, EE-5, EE-7: differential tests of `mulBaseEq` and `pointCheck` against
/// curve25519-dalek through FFI (tools/ed25519-ref) and against the independent
/// pure-Python generator (spec/vectors/evm_escrow_ed25519_v1_vectors.json).
/// Every case asserts equality with the reference answer; a single divergence fails.
contract Ed25519FfiTest is Test {
    string internal constant REF = "tools/ed25519-ref/target/release/ed25519-ref";
    Ed25519Harness internal h;
    uint256 internal checked;

    function setUp() public {
        string[] memory b = new string[](7);
        b[0] = "cargo";
        b[1] = "build";
        b[2] = "--release";
        b[3] = "--locked";
        b[4] = "--quiet";
        b[5] = "--manifest-path";
        b[6] = "tools/ed25519-ref/Cargo.toml";
        vm.ffi(b);
        address table = deployCode("ParnoteEd25519Table.sol:ParnoteEd25519Table");
        h = new Ed25519Harness(table);
    }

    function _ref(string memory cmd, string memory a1, string memory a2) internal returns (uint256[] memory w) {
        string[] memory c = new string[](bytes(a2).length == 0 ? (bytes(a1).length == 0 ? 2 : 3) : 4);
        c[0] = REF;
        c[1] = cmd;
        if (c.length > 2) c[2] = a1;
        if (c.length > 3) c[3] = a2;
        w = abi.decode(vm.ffi(c), (uint256[]));
    }

    /// @dev >= 1_000 random and the boundary scalars 0, 1, 2, L-2, L-1, L, L+1, 2^252,
    /// 2^253, 2^256-1 (plus 3, (L-1)/2, (L+1)/2, 2^252-1, 2L): mulBaseEq equals dalek on the
    /// honest point, and every mutated witness of an accepted case is rejected.
    function test_Ffi_MulBaseEq_1000RandomAndBoundary() public {
        uint256[] memory w = _ref("ffi-mulbase", "20261215", "1000");
        uint256 n = w.length / 4;
        assertGe(n, 1015, "records");
        uint256 accepted;
        for (uint256 i; i < n; ++i) {
            uint256 s = w[4 * i];
            uint256 x = w[4 * i + 1];
            uint256 y = w[4 * i + 2];
            bool exp = w[4 * i + 3] == 1;
            assertEq(h.mulBaseEq(s, x, y), exp, "divergence from dalek");
            if (exp) {
                ++accepted;
                // Mutated witnesses: negated x, x + P, y + 1, s + 1, s + L (where it fits).
                assertFalse(h.mulBaseEq(s, x == 0 ? 0 : E.P - x, y) && x != 0, "negated point");
                assertFalse(h.mulBaseEq(s, x + E.P, y), "x + P");
                assertFalse(h.mulBaseEq(s, x, addmod(y, 1, E.P)), "y + 1");
                if (s + 1 < E.L) assertFalse(h.mulBaseEq(s + 1, x, y), "s + 1");
                assertFalse(h.mulBaseEq(s + E.L, x, y), "s + L");
                checked += 5;
            }
            ++checked;
        }
        assertGe(accepted, 600, "accepted cases");
        emit log_named_uint("mulBaseEq cases compared with dalek (0 divergences)", checked);
    }

    /// @dev Honest witnesses Q and Q + T for T in E[8] are accepted; all 8 torsion points,
    /// the identity, mixed-order points, wrong, non-canonical and off-curve witnesses and
    /// points are rejected, exactly as the dalek reference says.
    function test_Ffi_PointCheck_TorsionMixedOffCurve() public {
        uint256[] memory w = _ref("ffi-pointcheck", "7", "120");
        uint256 n = w.length / 5;
        assertGe(n, 1300, "records");
        uint256 ok;
        for (uint256 i; i < n; ++i) {
            uint256 code = h.pointCheckCode(w[5 * i], w[5 * i + 1], w[5 * i + 2], w[5 * i + 3]);
            bool exp = w[5 * i + 4] == 1;
            assertEq(code == 0, exp, "divergence from dalek");
            if (exp) ++ok;
        }
        assertEq(ok, 240, "two honest witnesses per random point");
        emit log_named_uint("pointCheck cases compared with dalek (0 divergences)", n);
    }

    /// @dev All 8 torsion points: never accepted by pointCheck with any of the 8 torsion
    /// witnesses, never matched by mulBaseEq, and B + T is accepted only for T = O.
    function test_Ffi_TorsionMatrix() public {
        uint256[] memory t = _ref("ffi-torsion", "", "");
        assertEq(t.length, 16);
        for (uint256 i; i < 8; ++i) {
            assertTrue(h.onCurve(t[2 * i], t[2 * i + 1]), "torsion on curve");
            for (uint256 j; j < 8; ++j) {
                assertTrue(h.pointCheckCode(t[2 * i], t[2 * i + 1], t[2 * j], t[2 * j + 1]) != 0, "torsion rejected");
            }
            assertTrue(h.pointCheckCode(t[2 * i], t[2 * i + 1], C.QBX, C.QBY) != 0);
            for (uint256 s = 1; s < 9; ++s) {
                assertFalse(h.mulBaseEq(s, t[2 * i], t[2 * i + 1]), "torsion never matched");
            }
            assertFalse(h.mulBaseEq(E.L - 1, t[2 * i], t[2 * i + 1]));
        }
    }

    /// @dev Fuzzed scalar: dalek computes (s mod L) * B and its witness; mulBaseEq accepts
    /// iff 1 <= s < L and pointCheck accepts iff s mod L != 0.
    function testFuzz_Ffi_MulBaseEqAndPointCheck(uint256 s) public {
        uint256[] memory w = _ref("ffi-point", vm.toString(bytes32(s)), "");
        bool inRange = s != 0 && s < E.L;
        assertEq(h.mulBaseEq(s, w[0], w[1]), inRange);
        assertEq(h.pointCheckCode(w[0], w[1], w[2], w[3]) == 0, w[4] == 1);
        if (inRange) {
            assertFalse(h.mulBaseEq(s, w[0] + E.P, w[1]));
            assertFalse(h.mulBaseEq(s, w[0], w[1] + E.P));
        }
    }

    /// @dev Fuzzed in-range scalar: the honest point is accepted and a neighbouring scalar is not.
    function testFuzz_Ffi_MulBaseEqInRange(uint256 seed) public {
        uint256 s = bound(seed, 1, E.L - 1);
        uint256[] memory w = _ref("ffi-point", vm.toString(bytes32(s)), "");
        assertTrue(h.mulBaseEq(s, w[0], w[1]));
        assertFalse(h.mulBaseEq(s == E.L - 1 ? 1 : s + 1, w[0], w[1]));
        assertEq(h.pointCheckCode(w[0], w[1], w[2], w[3]), 0);
    }

    // ------------------------------------------------------------ Python vectors
    function _vectors() internal view returns (string memory) {
        return vm.readFile(string.concat(vm.projectRoot(), "/../../spec/vectors/evm_escrow_ed25519_v1_vectors.json"));
    }

    /// @dev mul_base_eq_evm and ed25519_point_check_evm rows of the pure-Python generator.
    function test_PythonVectors_MulBaseEqAndPointCheck() public view {
        string memory j = _vectors();
        for (uint256 i;; ++i) {
            string memory k = string.concat(".mul_base_eq_evm[", vm.toString(i), "]");
            if (!vm.keyExistsJson(j, k)) break;
            bool got = h.mulBaseEq(
                vm.parseJsonUint(j, string.concat(k, ".s")),
                vm.parseJsonUint(j, string.concat(k, ".x")),
                vm.parseJsonUint(j, string.concat(k, ".y"))
            );
            assertEq(got, vm.parseJsonBool(j, string.concat(k, ".expected")), k);
        }
        for (uint256 i;; ++i) {
            string memory k = string.concat(".ed25519_point_check_evm[", vm.toString(i), "]");
            if (!vm.keyExistsJson(j, k)) break;
            uint256 code = h.pointCheckCode(
                vm.parseJsonUint(j, string.concat(k, ".x")),
                vm.parseJsonUint(j, string.concat(k, ".y")),
                vm.parseJsonUint(j, string.concat(k, ".qx")),
                vm.parseJsonUint(j, string.concat(k, ".qy"))
            );
            assertEq(code, vm.parseJsonUint(j, string.concat(k, ".code")), k);
        }
    }

    /// @dev Step 4 of pointCheck is mandatory: the generator's off-curve witness Q makes three
    /// formula doublings land exactly on the on-curve order-4 point (sqrt(-1), 0), so steps
    /// 1-3 and 5-6 alone would accept a torsion point. onCurve(Q) rejects it with 0x8005.
    function test_InvalidCurveWitness_Step4Mandatory() public view {
        string memory j = _vectors();
        uint256 n;
        while (vm.keyExistsJson(j, string.concat(".ed25519_point_check_evm[", vm.toString(n), "]"))) {
            ++n;
        }
        string memory k = string.concat(".ed25519_point_check_evm[", vm.toString(n - 1), "]");
        uint256 x = vm.parseJsonUint(j, string.concat(k, ".x"));
        uint256 y = vm.parseJsonUint(j, string.concat(k, ".y"));
        uint256 qx = vm.parseJsonUint(j, string.concat(k, ".qx"));
        uint256 qy = vm.parseJsonUint(j, string.concat(k, ".qy"));
        assertEq(y, 0);
        assertEq(mulmod(x, x, E.P), E.P - 1, "x = sqrt(-1)");
        assertTrue(h.onCurve(x, y), "target on curve");
        assertFalse(h.onCurve(qx, qy), "witness off curve");
        (uint256 X, uint256 Y, uint256 Z) = h.mul8(qx, qy);
        assertTrue(Z != 0 && X == mulmod(Z, x, E.P) && Y == mulmod(Z, y, E.P), "8 * Q == target via formulas");
        assertEq(h.pointCheckCode(x, y, qx, qy), 0x8005);
    }

    /// @dev EE-7: the deployed table equals the generator output (SHA-256, code hash, size, STOP byte),
    /// and all 128 entries of the vectors equal the bytes read from the table contract.
    function test_TableBytesEqualGenerator() public {
        address t = h.TABLE();
        assertEq(t.code.length, 12_289);
        assertEq(uint8(t.code[0]), 0);
        assertEq(t.codehash, C.COMB_TABLE_CODEHASH);
        assertEq(h.tableSha256(), C.COMB_TABLE_SHA256);
        string memory j = _vectors();
        assertEq(vm.parseJsonBytes32(j, ".constants.COMB_TABLE_SHA256"), C.COMB_TABLE_SHA256);
        bytes memory code = t.code;
        for (uint256 i; i < 128; ++i) {
            string memory k = string.concat(".comb_table[", vm.toString(i), "]");
            uint256 off = 1 + 96 * i;
            uint256 ypx;
            uint256 ymx;
            uint256 t2d;
            assembly {
                ypx := mload(add(add(code, 32), off))
                ymx := mload(add(add(code, 64), off))
                t2d := mload(add(add(code, 96), off))
            }
            assertEq(ypx, vm.parseJsonUint(j, string.concat(k, ".ypx")));
            assertEq(ymx, vm.parseJsonUint(j, string.concat(k, ".ymx")));
            assertEq(t2d, vm.parseJsonUint(j, string.concat(k, ".t2d")));
            assertTrue(t2d != 0 && ypx < E.P && ymx < E.P && t2d < E.P);
        }
        // The full table also equals curve25519-dalek byte for byte.
        string[] memory c = new string[](2);
        c[0] = REF;
        c[1] = "table";
        bytes memory dalek = vm.ffi(c);
        assertEq(dalek.length, 12_288);
        assertEq(sha256(dalek), C.COMB_TABLE_SHA256);
    }
}
