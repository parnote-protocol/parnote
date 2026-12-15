// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.28;

import {EscrowBase} from "../utils/EscrowBase.sol";

/// @notice ES-21: the Solana `mul_base_eq` vectors (spec/vectors/escrow_secp256k1_v2_vectors.json)
/// are accepted and rejected identically by the EVM `mulBaseEq`; the SEC1 and affine encodings agree.
contract CrossVectorsTest is EscrowBase {
    string internal v;

    function setUp() public {
        _deployAll(true);
        v = vm.readFile(string.concat(vm.projectRoot(), "/../../spec/vectors/escrow_secp256k1_v2_vectors.json"));
    }

    function _h(string memory key) internal view returns (bytes memory) {
        return vm.parseBytes(string.concat("0x", vm.parseJsonString(v, key)));
    }

    function test_ES21_SolanaMulBaseEqPositive() public view {
        for (uint256 i; i < 64; ++i) {
            string memory k = string.concat(".mul_base_eq[", vm.toString(i), "]");
            if (!vm.keyExistsJson(v, k)) break;
            uint256 u = uint256(bytes32(_h(string.concat(k, ".u_hex"))));
            bytes memory xy = _h(string.concat(k, ".recovered_uncompressed_hex"));
            bytes memory sec1 = _h(string.concat(k, ".U_compressed_hex"));
            assertEq(xy.length, 64);
            uint256 x;
            uint256 y;
            assembly {
                x := mload(add(xy, 32))
                y := mload(add(xy, 64))
            }
            // SEC1 (0x02 | (y & 1)) || x equals the affine point.
            assertEq(uint8(sec1[0]), 2 + (y & 1));
            uint256 sx;
            assembly {
                sx := mload(add(sec1, 33))
            }
            assertEq(sx, x);
            address a = address(uint160(uint256(keccak256(xy))));
            assertTrue(escEth.mulBaseEq(bytes32(u), a));
            assertEq(a, vm.addr(u));
        }
    }

    function test_ES21_SolanaMulBaseEqNegative() public view {
        string[3] memory names = ["u_zero", "u_n", "u_max"];
        for (uint256 i; i < 8; ++i) {
            string memory k = string.concat(".mul_base_eq_negative[", vm.toString(i), "]");
            if (!vm.keyExistsJson(v, k)) break;
            string memory name = vm.parseJsonString(v, string.concat(k, ".name"));
            for (uint256 j; j < 3; ++j) {
                if (keccak256(bytes(name)) == keccak256(bytes(names[j]))) {
                    uint256 u = uint256(bytes32(_h(string.concat(k, ".u_hex"))));
                    assertFalse(escEth.mulBaseEq(bytes32(u), vm.addr(1)));
                    assertFalse(escEth.mulBaseEq(bytes32(u), address(0)));
                }
            }
        }
    }
}
